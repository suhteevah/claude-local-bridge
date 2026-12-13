"""GatedAccess — the single home of the approval-gating policy.

The product promise — *nothing touches disk without the owner's OK* — is owned
here: resolve the path, check the approval, audit, then act, behind one interface:

    browse(path, depth)   list the tree (audited; contents stay gated)
    read(path)            read a file (needs READ approval)
    write(request)        write a file (needs WRITE approval)
    request(req, wait)    ask the owner for access, optionally blocking

The MCP tools and HTTP routers are thin adapters over it: they translate
GatedAccessError into their own error dialect and add nothing else.
"""

from __future__ import annotations

import logging

from app.models.schemas import (
    AccessLevel, Approval, ApprovalRequest, AuditAction, FileNode,
    FileReadResponse, FileWriteRequest, FileWriteResponse,
)
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.file_service import FileService

logger = logging.getLogger("bridge.gated")


# ── Errors: machine-readable codes, so adapters translate without parsing ────


class GatedAccessError(Exception):
    """Base class for gate failures; carries a transport-neutral ``code``."""
    code = "gated_error"


class PathRejected(GatedAccessError):  # outside roots or blocked file type
    code = "path_rejected"


class ApprovalRequired(GatedAccessError):  # no active approval for this access
    code = "approval_required"

    def __init__(self, message: str, access: AccessLevel) -> None:
        super().__init__(message)
        self.access = access


class FileNotFound(GatedAccessError):  # target file does not exist
    code = "not_found"


class FileTooLarge(GatedAccessError):  # exceeds the configured maximum size
    code = "too_large"


class WriteDenied(GatedAccessError):  # filesystem refused the write
    code = "write_denied"


class DecisionTimeout(GatedAccessError):  # owner did not decide in time
    code = "timeout"


class GatedAccess:
    """Owns resolve → check approval → audit → act for every gated operation."""

    def __init__(self, files: FileService, approvals: ApprovalService,
                 audit: AuditService, notify_callback=None) -> None:
        self._files = files
        self._approvals = approvals
        self._audit = audit
        self._notify = notify_callback

    def browse(self, path: str | None = None, depth: int = 3) -> list[FileNode]:
        """List the tree. Browsing needs no approval, but it is audited."""
        depth = max(1, min(10, depth))

        def checker(p: str) -> bool:
            return self._approvals.is_approved(p, AccessLevel.READ)

        try:
            nodes = self._files.list_tree(
                root_path=path, max_depth=depth, approved_checker=checker
            )
        except PermissionError as e:
            raise PathRejected(str(e)) from e

        self._audit.log(AuditAction.LIST, path or "<all roots>")
        return nodes

    def read(self, path: str) -> FileReadResponse:
        """Read a file. Requires an active READ approval; DENIED is audited."""
        resolved = self._resolve(path)

        if not self._approvals.is_approved(resolved, AccessLevel.READ):
            self._audit.log(
                AuditAction.READ, resolved, detail="DENIED — no approval", success=False
            )
            raise ApprovalRequired(f"No active read approval for {path}.", AccessLevel.READ)

        try:
            result = self._files.read_file(path)
        except FileNotFoundError as e:
            raise FileNotFound(str(e)) from e
        except ValueError as e:
            raise FileTooLarge(str(e)) from e

        self._audit.log(AuditAction.READ, resolved)
        return result

    def write(self, req: FileWriteRequest) -> FileWriteResponse:
        """Write a file. Requires an active WRITE approval; DENIED is audited."""
        resolved = self._resolve(req.path)

        if not self._approvals.is_approved(resolved, AccessLevel.WRITE):
            self._audit.log(
                AuditAction.WRITE, resolved, detail="DENIED — no approval", success=False
            )
            raise ApprovalRequired(f"No active write approval for {req.path}.", AccessLevel.WRITE)

        try:
            result = self._files.write_file(req)
        except FileNotFoundError as e:
            raise FileNotFound(str(e)) from e
        except PermissionError as e:
            raise WriteDenied(str(e)) from e

        self._audit.log(
            AuditAction.WRITE, resolved, detail=f"{result.bytes_written} bytes"
        )
        return result

    async def request(self, req: ApprovalRequest, wait: bool = True,
                      timeout: float = 300) -> Approval:
        """Ask the owner for access: returns the covering approval immediately
        if one exists, otherwise registers, audits, notifies the owner and —
        with ``wait=True`` — blocks until decided or ``timeout``."""
        resolved = self._resolve(req.path)

        existing = self._approvals.get_approval_for(resolved, req.access)
        if existing:
            return existing

        approval = self._approvals.create_request(req, resolved)
        self._audit.log(AuditAction.APPROVAL_REQUESTED, resolved, detail=req.reason)

        if self._notify:
            try:
                await self._notify(approval)
            except Exception:
                # Best-effort: the request stays reachable via the pending list.
                logger.warning(
                    "owner notification failed; request %s stays pending", approval.id
                )

        if not wait:
            return approval

        try:
            return await self._approvals.wait_for_decision(
                approval.id, timeout=timeout
            )
        except TimeoutError as e:
            raise DecisionTimeout(
                f"Approval request timed out — the owner did not respond within {timeout:.0f}s") from e

    def _resolve(self, path: str) -> str:
        try:
            return str(self._files.resolve_and_validate(path))
        except PermissionError as e:
            raise PathRejected(str(e)) from e
