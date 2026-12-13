"""File access endpoints — thin adapters over GatedAccess.

Routes only translate: GatedAccessError in, HTTP status out. The policy lives
in app/services/gated_access.py.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.middleware.auth import require_token
from app.models.schemas import FileNode, FileReadResponse, FileWriteRequest, FileWriteResponse
from app.routers.errors import to_http
from app.services.gated_access import GatedAccess, GatedAccessError

router = APIRouter(prefix="/files", tags=["files"], dependencies=[Depends(require_token)])

_gate: GatedAccess = None  # type: ignore  (set at startup via init())


def init(gate: GatedAccess):
    global _gate
    _gate = gate


@router.get("/tree", response_model=list[FileNode])
async def list_tree(
    path: str | None = Query(None, description="Subdirectory to list (default: all roots)"),
    depth: int = Query(3, ge=1, le=10),
):
    """List the file tree. Nodes are annotated with approval status."""
    try:
        return _gate.browse(path=path, depth=depth)
    except GatedAccessError as e:
        raise to_http(e)


@router.get("/read", response_model=FileReadResponse)
async def read_file(path: str = Query(...)):
    """Read a file's contents. Requires an active READ approval."""
    try:
        return _gate.read(path)
    except GatedAccessError as e:
        raise to_http(e)


@router.put("/write", response_model=FileWriteResponse)
async def write_file(req: FileWriteRequest):
    """Write content to a file. Requires an active WRITE or READ_WRITE approval."""
    try:
        return _gate.write(req)
    except GatedAccessError as e:
        raise to_http(e, not_found_status=400)
