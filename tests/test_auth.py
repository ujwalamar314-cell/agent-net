"""Tests for Step 4: Signed requests, replay, stale timestamp, tampering, wrong key."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.audit import verify_audit_log
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload


def _setup_agent(tmp_path: Path):
    app = create_app(db_path=tmp_path / "hub.db", admin_token="adm")
    client = TestClient(app)

    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": "Alice", "public_key": opub}).json()
    client.post(
        f"/admin/owners/{owner['owner_id']}/verify",
        headers={"X-Admin-Token": "adm"},
    )

    apriv, apub = generate_keypair()
    caps = ["clean"]
    perms = ["work:clean"]
    agent = client.post(
        "/agents",
        json={
            "name": "SignedBot",
            "owner_id": owner["owner_id"],
            "public_key": apub,
            "capabilities": caps,
            "permissions": perms,
            "owner_signature": sign_json(
                opriv, owner_registration_payload("SignedBot", owner["owner_id"], apub, caps, perms)
            ),
            "agent_signature": sign_json(
                apriv, agent_proof_payload("SignedBot", owner["owner_id"], apub)
            ),
        },
    ).json()

    sdk = AgentClient("http://testserver", agent["id"], apriv, http_client=client)
    return app, client, sdk, agent


def test_valid_signed_request_succeeds(tmp_path: Path):
    _app, _client, sdk, agent = _setup_agent(tmp_path)
    resp = sdk.post("/agents/ping", json_body={"hello": "world"})
    assert resp.status_code == 200
    assert resp.json()["agent_id"] == agent["id"]


def test_replay_nonce_rejected(tmp_path: Path):
    _app, client, sdk, _agent = _setup_agent(tmp_path)
    body = b'{"x":1}'
    headers = sdk.signed_headers("POST", "/agents/ping", body, nonce="fixed-nonce-1")
    headers["Content-Type"] = "application/json"

    r1 = client.post("/agents/ping", content=body, headers=headers)
    assert r1.status_code == 200

    r2 = client.post("/agents/ping", content=body, headers=headers)
    assert r2.status_code == 401
    assert "nonce" in r2.json()["detail"].lower()


def test_stale_timestamp_rejected(tmp_path: Path):
    _app, client, sdk, _agent = _setup_agent(tmp_path)
    body = b"{}"
    stale_ts = int(time.time()) - 120
    headers = sdk.signed_headers("POST", "/agents/ping", body, timestamp=stale_ts)
    headers["Content-Type"] = "application/json"

    r = client.post("/agents/ping", content=body, headers=headers)
    assert r.status_code == 401


def test_tampered_body_and_path_rejected(tmp_path: Path):
    _app, client, sdk, _agent = _setup_agent(tmp_path)
    headers = sdk.signed_headers("POST", "/agents/ping", b'{"amount":10}')
    headers["Content-Type"] = "application/json"

    # Tampered body
    r_body = client.post("/agents/ping", content=b'{"amount":999}', headers=headers)
    assert r_body.status_code == 401

    # Tampered path (query differs)
    r_path = client.post("/agents/ping?extra=1", content=b'{"amount":10}', headers=headers)
    assert r_path.status_code == 401


def test_wrong_key_rejected_and_audited_without_penalty(tmp_path: Path):
    app, client, _sdk, agent = _setup_agent(tmp_path)
    wrong_priv, _ = generate_keypair()
    impostor = AgentClient("http://testserver", agent["id"], wrong_priv, http_client=client)

    r = impostor.post("/agents/ping", json_body={"evil": True})
    assert r.status_code == 401

    # Audit log remains valid and recorded the rejection
    ok, count, _ = verify_audit_log(app.state.db)
    assert ok is True
    assert count >= 1
