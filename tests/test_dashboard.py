"""Tests for Step 17: Minimal dashboard, button APIs, and XSS escaping."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload


def test_dashboard_html_and_xss_safety(tmp_path: Path):
    token = "dash-adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    # Dashboard page loads and never uses innerHTML
    page = client.get("/")
    assert page.status_code == 200
    assert "AgentNet Control Dashboard" in page.text
    assert "textContent" in page.text
    assert "innerHTML" not in page.text

    # Register an agent whose name contains <script>
    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": "OwnerXSS", "public_key": opub}).json()
    client.post(f"/admin/owners/{owner['owner_id']}/verify", headers={"X-Admin-Token": token})

    apriv, apub = generate_keypair()
    xss_name = "<script>alert(1)</script>"
    caps, perms = ["clean"], ["work:clean"]
    reg = client.post(
        "/agents",
        json={
            "name": xss_name,
            "owner_id": owner["owner_id"],
            "public_key": apub,
            "capabilities": caps,
            "permissions": perms,
            "owner_signature": sign_json(
                opriv, owner_registration_payload(xss_name, owner["owner_id"], apub, caps, perms)
            ),
            "agent_signature": sign_json(apriv, agent_proof_payload(xss_name, owner["owner_id"], apub)),
        },
    )
    assert reg.status_code == 201
    aid = reg.json()["id"]

    # Button APIs: Suspend, Resume, Stop all, Resume all, Run sample task
    assert client.post(f"/admin/agents/{aid}/suspend", headers={"X-Admin-Token": token}).status_code == 200
    assert client.post(f"/admin/agents/{aid}/resume", headers={"X-Admin-Token": token}).status_code == 200
    assert client.post("/admin/stop", headers={"X-Admin-Token": token}).status_code == 200
    assert client.post("/admin/resume", headers={"X-Admin-Token": token}).status_code == 200
    assert client.post("/admin/jobs/sample", headers={"X-Admin-Token": token}).status_code == 201

    # Audit timeline newest first
    audit = client.get("/audit?limit=10").json()
    assert len(audit) >= 5
    seqs = [e["seq"] for e in audit]
    assert seqs == sorted(seqs, reverse=True)
