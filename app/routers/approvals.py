"""Approval management endpoints.

Claude requests access via GatedAccess.request(); the owner decides through
ApprovalService.decide() — the seam shared with the WebSocket handler.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from app.middleware.auth import require_token
from app.models.schemas import (Approval, ApprovalDecision, ApprovalRequest,
                                ApprovalStatus, AuditAction)
from app.routers.errors import to_http
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.gated_access import GatedAccess, GatedAccessError

router = APIRouter(prefix="/approvals", tags=["approvals"])

_gate: GatedAccess = None  # type: ignore
_approval_svc: ApprovalService = None  # type: ignore
_audit_svc: AuditService = None  # type: ignore


def init(
    gate: GatedAccess,
    approval_svc: ApprovalService,
    audit_svc: AuditService,
):
    global _gate, _approval_svc, _audit_svc
    _gate = gate
    _approval_svc = approval_svc
    _audit_svc = audit_svc


# ── Claude-facing (token-protected) ──────────────────────────────────────────

@router.post("/request", response_model=Approval, dependencies=[Depends(require_token)])
async def request_approval(req: ApprovalRequest, wait: bool = Query(True)):
    """Claude requests access to a file or directory.

    If wait=true (default), the call blocks until the user decides or timeout.
    If wait=false, returns immediately with status=PENDING.
    """
    try:
        return await _gate.request(req, wait=wait)
    except GatedAccessError as e:
        raise to_http(e)


# ── User-facing (local dashboard, no token needed for localhost) ─────────────

@router.get("/", response_model=list[Approval])
async def list_approvals(include_expired: bool = Query(False)):
    """List all approval records."""
    return _approval_svc.list_all(include_expired=include_expired)


@router.get("/pending", response_model=list[Approval])
async def list_pending():
    """List only pending approval requests awaiting user decision."""
    return [
        a for a in _approval_svc.list_all() if a.status == ApprovalStatus.PENDING
    ]


@router.post("/{approval_id}/decide", response_model=Approval)
async def decide_approval(approval_id: str, decision: ApprovalDecision):
    """User approves or denies an access request — via ApprovalService.decide(),
    the same seam the WebSocket handler uses."""
    try:
        return await _approval_svc.decide(approval_id, decision)
    except KeyError:
        raise HTTPException(status_code=404, detail="Approval not found")


@router.delete("/{approval_id}", response_model=Approval)
async def revoke_approval(approval_id: str):
    """Revoke an existing approval."""
    try:
        approval = _approval_svc.revoke(approval_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Approval not found")

    _audit_svc.log(AuditAction.APPROVAL_REVOKED, approval.resolved_path)
    return approval
