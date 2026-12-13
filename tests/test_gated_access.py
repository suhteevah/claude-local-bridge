"""Tests for the collapsed gate: policy at one seam (GatedAccess), adapters
translating errors in their own dialect — incl. the WS-decide audit fix.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.middleware import auth as auth_mw
from app.models.schemas import (AccessLevel, ApprovalDecision, ApprovalRequest,
    ApprovalScope, ApprovalStatus, AuditAction, BridgeConfig, FileWriteRequest)
from app.routers import approvals as approvals_router, files as files_router, ws as ws_router
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.file_service import FileService
from app.services.gated_access import (ApprovalRequired, DecisionTimeout,
    FileNotFound, GatedAccess, PathRejected)

TOKEN = "***"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture()
def b(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # relative paths resolve against the root
    (tmp_path / "notes.md").write_text("hello world")
    config = BridgeConfig(workspace_roots=[str(tmp_path)], token=TOKEN)
    files = FileService(config)
    audit = AuditService()
    # Production wiring: main.py registers ws.broadcast_decision as the notifier.
    approvals = ApprovalService(audit=audit,
                                decision_notifier=ws_router.broadcast_decision)
    notified: list = []

    async def notify(approval):
        notified.append(approval)

    gate = GatedAccess(files, approvals, audit, notify_callback=notify)
    ws_router._connected_clients.clear()
    auth_mw.set_token(TOKEN)
    files_router.init(gate)
    approvals_router.init(gate, approvals, audit)
    ws_router.init(approvals)

    app = FastAPI()
    app.include_router(files_router.router)
    app.include_router(approvals_router.router)
    app.include_router(ws_router.router)
    return SimpleNamespace(
        app=app, client=TestClient(app), files=files, audit=audit,
        approvals=approvals, gate=gate, notified=notified, root=tmp_path,
    )


def approve(b, path, access=AccessLevel.READ):
    """Create an approval and decide it through the decide() seam."""
    async def _go():
        req = ApprovalRequest(
            path=path, scope=ApprovalScope.FILE, access=access, ttl_minutes=None
        )
        resolved = str(b.files.resolve_and_validate(path))
        approval = b.approvals.create_request(req, resolved)
        await b.approvals.decide(approval.id, ApprovalDecision(approved=True))
        return approval
    return asyncio.run(_go())


def new_request(b, path="notes.md"):
    """Register a pending request through the token-protected HTTP route."""
    r = b.client.post(
        "/approvals/request?wait=false", json={"path": path}, headers=HEADERS
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_denied_read_and_write_are_rejected_and_audited(b):
    with pytest.raises(ApprovalRequired):
        b.gate.read("notes.md")
    with pytest.raises(ApprovalRequired):
        b.gate.write(FileWriteRequest(path="notes.md", content="x"))
    denied = [e for e in b.audit.recent() if not e.success]
    assert [e.action for e in denied] == [AuditAction.READ, AuditAction.WRITE]
    assert all("DENIED" in e.detail for e in denied)


def test_read_approval_returns_content_but_not_write(b):
    approve(b, "notes.md")
    result = b.gate.read("notes.md")
    assert result.content == "hello world" and result.language == "markdown"
    with pytest.raises(ApprovalRequired):
        b.gate.write(FileWriteRequest(path="notes.md", content="x"))
    b.gate.browse(depth=1)  # browsing is audited too
    assert b.audit.recent()[-1].action == AuditAction.LIST


def test_write_with_read_write_approval_backs_up(b):
    approve(b, "notes.md", access=AccessLevel.READ_WRITE)
    result = b.gate.write(FileWriteRequest(path="notes.md", content="new"))
    assert result.bytes_written == 3
    assert (b.root / "notes.md.bak").exists()  # default backup=True
    approve(b, "ghost.md", access=AccessLevel.READ_WRITE)
    with pytest.raises(FileNotFound):
        b.gate.write(FileWriteRequest(path="ghost.md", content="x"))


def test_paths_outside_roots_or_blocked_are_rejected(b):
    (b.root / "secret.pem").write_text("test file, not a key")
    for bad in ("/etc/passwd", "secret.pem"):
        with pytest.raises(PathRejected):
            b.gate.read(bad)


def test_request_notifies_audits_then_short_circuits_when_approved(b):
    async def make_request():
        return await b.gate.request(
            ApprovalRequest(path="notes.md", reason="need it"), wait=False
        )

    first = asyncio.run(make_request())
    assert first.status == ApprovalStatus.PENDING
    entry = b.audit.recent()[-1]
    assert (entry.action, entry.detail) == (AuditAction.APPROVAL_REQUESTED, "need it")
    approved = approve(b, "notes.md")
    again = asyncio.run(make_request())
    assert again.id == approved.id  # the covering approval short-circuits
    assert b.notified == [first]  # no second request was registered


def test_request_timeout_raises(b):
    async def scenario():
        return await b.gate.request(
            ApprovalRequest(path="notes.md"), wait=True, timeout=0.05
        )
    with pytest.raises(DecisionTimeout):
        asyncio.run(scenario())


def test_decide_unblocks_waiter(b):
    async def scenario():
        task = asyncio.create_task(
            b.gate.request(ApprovalRequest(path="notes.md"), wait=True, timeout=5)
        )
        await asyncio.sleep(0.05)  # let the request register + notify
        await b.approvals.decide(b.notified[0].id, ApprovalDecision(approved=True))
        return await task
    assert asyncio.run(scenario()).status == ApprovalStatus.APPROVED


def test_decide_audits_both_outcomes_and_notifies(b):
    async def scenario():
        a1 = await b.gate.request(ApprovalRequest(path="notes.md"), wait=False)
        a2 = await b.gate.request(ApprovalRequest(path="other.md"), wait=False)
        await b.approvals.decide(a1.id, ApprovalDecision(approved=True))
        await b.approvals.decide(a2.id, ApprovalDecision(approved=False))
    asyncio.run(scenario())
    actions = [e.action for e in b.audit.recent()]
    assert AuditAction.APPROVAL_GRANTED in actions
    assert AuditAction.APPROVAL_DENIED in actions


def test_http_read_maps_gate_errors(b):
    r = b.client.get("/files/read", params={"path": "notes.md"}, headers=HEADERS)
    assert r.status_code == 403 and "read approval" in r.json()["detail"]
    entry = b.audit.recent()[-1]
    assert entry.action == AuditAction.READ and entry.success is False
    approve(b, "notes.md")
    ok = b.client.get("/files/read", params={"path": "notes.md"}, headers=HEADERS)
    assert ok.status_code == 200 and ok.json()["content"] == "hello world"
    approve(b, "ghost.md")
    missing = b.client.get("/files/read", params={"path": "ghost.md"}, headers=HEADERS)
    assert missing.status_code == 404


def test_http_write_denied_403_and_missing_400(b):
    denied = b.client.put(
        "/files/write", json={"path": "notes.md", "content": "x"}, headers=HEADERS
    )
    assert denied.status_code == 403
    approve(b, "ghost.md", access=AccessLevel.READ_WRITE)
    missing = b.client.put(
        "/files/write", json={"path": "ghost.md", "content": "x"}, headers=HEADERS
    )
    assert missing.status_code == 400


def test_http_decide_audits_granted(b):
    approval = new_request(b)
    r = b.client.post(f"/approvals/{approval['id']}/decide", json={"approved": True})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert AuditAction.APPROVAL_GRANTED in [e.action for e in b.audit.recent()]


def test_ws_decide_shares_the_seam_audits_and_broadcasts(b):
    approval = new_request(b)
    with b.client.websocket_connect("/ws/approvals") as ws:
        ws.send_json(
            {"type": "decide", "approval_id": approval["id"], "approved": True}
        )
        broadcast = ws.receive_json()  # decision notifier fires first
        reply = ws.receive_json()  # then the direct answer to the client
    assert broadcast["type"] == "decision"
    assert broadcast["data"]["status"] == "approved"
    assert reply["type"] == "decision_result"
    # Drift fix: a WS decision writes the audit entry the HTTP path wrote.
    assert AuditAction.APPROVAL_GRANTED in [e.action for e in b.audit.recent()]
    with b.client.websocket_connect("/ws/approvals") as ws2:
        ws2.send_json({"type": "decide", "approval_id": "nope", "approved": True})
        assert ws2.receive_json()["type"] == "error"
