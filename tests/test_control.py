"""Tests for Step 5: Permissions and human-control (suspend, resume, global stop)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.audit import verify_audit_log
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload


def _setup(tmp_path: Path):
    token = "adm-secret"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": "Alice", "public_key": opub}).json()
    client.post(
        f"/admin/owners/{owner['owner_id']}/verify",
        headers={"X-Admin-Token": token},
    )

    apriv, apub = generate_keypair()
    caps = ["clean"]
    perms = ["work:clean"]
    agent = client.post(
        "/agents",
        json={
            "name": "WorkerA",
            "owner_id": owner["owner_id"],
            "public_key": apub,
            "capabilities": caps,
            "permissions": perms,
            "owner_signature": sign_json(
                opriv, owner_registration_payload("WorkerA", owner["owner_id"], apub, caps, perms)
            ),
            "agent_signature": sign_json(
                apriv, agent_proof_payload("WorkerA", owner["owner_id"], apub)
            ),
        },
    ).json()

    sdk = AgentClient("http://testserver", agent["id"], apriv, http_client=client)
    return app, client, sdk, agent, token


def test_suspend_and_resume_agent(tmp_path: Path):
    app, client, sdk, agent, token = _setup(tmp_path)
    assert sdk.post("/agents/ping").status_code == 200

    # Suspend agent
    r_susp = client.post(
        f"/admin/agents/{agent['id']}/suspend",
        headers={"X-Admin-Token": token},
    )
    assert r_susp.status_code == 200
    assert sdk.post("/agents/ping").status_code == 403

    # Resume agent
    r_res = client.post(
        f"/admin/agents/{agent['id']}/resume",
        headers={"X-Admin-Token": token},
    )
    assert r_res.status_code == 200
    assert sdk.post("/agents/ping").status_code == 200

    ok, _count, msg = verify_audit_log(app.state.db)
    assert ok is True, msg


def test_global_stop_blocks_all_agent_writes(tmp_path: Path):
    _app, client, sdk, _agent, token = _setup(tmp_path)
    assert client.post("/admin/stop", headers={"X-Admin-Token": token}).status_code == 200
    assert client.get("/status").json()["global_stop"] is True
    assert sdk.post("/agents/ping").status_code == 503

    assert client.post("/admin/resume", headers={"X-Admin-Token": token}).status_code == 200
    assert sdk.post("/agents/ping").status_code == 200


def test_non_admin_cannot_call_admin_actions(tmp_path: Path):
    _app, client, _sdk, agent, _token = _setup(tmp_path)
    assert client.post(f"/admin/agents/{agent['id']}/suspend").status_code == 403
    assert client.post(f"/admin/agents/{agent['id']}/resume").status_code == 403
    assert client.post("/admin/stop").status_code == 403
    assert client.post("/admin/resume").status_code == 403
    assert client.post("/admin/contracts/c_123/cancel").status_code == 403
