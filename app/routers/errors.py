"""Translate GatedAccessError into HTTPException — one mapping for all routes."""

from __future__ import annotations

from fastapi import HTTPException, status

from app.services.gated_access import ApprovalRequired, GatedAccessError

_BY_CODE = {
    "path_rejected": status.HTTP_403_FORBIDDEN,
    "approval_required": status.HTTP_403_FORBIDDEN,
    "not_found": status.HTTP_404_NOT_FOUND,
    "too_large": status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
    "write_denied": status.HTTP_400_BAD_REQUEST,
    "timeout": status.HTTP_408_REQUEST_TIMEOUT,
}


def to_http(exc: GatedAccessError, *,
            not_found_status: int = status.HTTP_404_NOT_FOUND) -> HTTPException:
    """Map a gate error to an HTTP error. ``not_found_status`` lets write
    report a missing target as 400 while read reports 404."""
    detail = str(exc)
    if isinstance(exc, ApprovalRequired):
        detail += " Request approval first via POST /approvals/request."
    if exc.code == "not_found":
        return HTTPException(status_code=not_found_status, detail=detail)
    return HTTPException(
        status_code=_BY_CODE.get(exc.code, status.HTTP_400_BAD_REQUEST), detail=detail
    )
