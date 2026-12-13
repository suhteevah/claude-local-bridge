"""WebSocket endpoint for real-time approval flow.

The local dashboard connects here to receive approval requests and send back
decisions without polling. Decisions go through ApprovalService.decide() —
the same seam as POST /approvals/{id}/decide.
"""

from __future__ import annotations

import json
from typing import Set

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.models.schemas import Approval, ApprovalDecision
from app.services.approval_service import ApprovalService

router = APIRouter(tags=["websocket"])

_approval_svc: ApprovalService = None  # type: ignore
_connected_clients: Set[WebSocket] = set()


def init(approval_svc: ApprovalService):
    global _approval_svc
    _approval_svc = approval_svc


async def _broadcast(payload: dict) -> None:
    """Send a JSON payload to all connected clients, dropping dead sockets."""
    text = json.dumps(payload)
    for ws in list(_connected_clients):
        try:
            await ws.send_text(text)
        except Exception:
            # Dead socket: drop it. (discard, not -=: augmented assignment
            # would make _connected_clients local → UnboundLocalError.)
            _connected_clients.discard(ws)


async def broadcast_approval_request(approval: Approval):
    """Push a new approval request to all connected dashboard clients."""
    await _broadcast({
        "type": "approval_request",
        "data": approval.model_dump(mode="json"),
    })


async def broadcast_decision(approval: Approval):
    """Push a resolved approval to all connected dashboard clients. Registered
    as ApprovalService's decision notifier: every client sees a decision
    however it was made (HTTP route or this WebSocket)."""
    await _broadcast({
        "type": "decision",
        "data": approval.model_dump(mode="json"),
    })


@router.websocket("/ws/approvals")
async def ws_approvals(ws: WebSocket):
    """WebSocket for the local approval dashboard.

    Receives: { "type": "decide", "approval_id": "...", "approved": true/false, "file_patterns": [], "ttl_minutes": null }
    Sends:    { "type": "approval_request", "data": { ...approval... } }
    """
    await ws.accept()
    _connected_clients.add(ws)

    try:
        while True:
            raw = await ws.receive_text()
            msg = json.loads(raw)

            if msg.get("type") == "decide":
                decision = ApprovalDecision(
                    approved=msg["approved"],
                    file_patterns=msg.get("file_patterns", []),
                    ttl_minutes=msg.get("ttl_minutes"),
                )
                try:
                    # Same decide() seam as POST /approvals/{id}/decide:
                    # resolve + audit + unblock waiters + notify clients.
                    result = await _approval_svc.decide(msg["approval_id"], decision)
                    await ws.send_text(json.dumps({
                        "type": "decision_result",
                        "data": result.model_dump(mode="json"),
                    }))
                except KeyError:
                    await ws.send_text(json.dumps({
                        "type": "error",
                        "detail": "Approval not found",
                    }))

    except WebSocketDisconnect:
        _connected_clients.discard(ws)
    except Exception:
        _connected_clients.discard(ws)
