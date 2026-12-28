"""Tests for Step 6: Discovery eligibility, deterministic ranking, and audit."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload


def _create_agent(client: TestClient, owner_id: str, opriv: str, name: str, caps, perms):
    apriv, apub = generate_keypair()
    resp = client.post(
        "/agents",
        json={
            "name": name,
            "owner_id": owner_id,
            "public_key": apub,
            "capabilities": caps,
            "permissions": perms,
            "owner_signature": sign_json(
                opriv, owner_registration_payload(name, owner_id, apub, caps, perms)
            ),
            "agent_signature": sign_json(apriv, agent_proof_payload(name, owner_id, apub)),
        },
    )
    assert resp.status_code == 201
    return resp.json(), apriv


def test_discovery_excludes_ineligible_and_ranks_deterministically(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": "Alice", "public_key": opub}).json()
    client.post(f"/admin/owners/{owner['owner_id']}/verify", headers={"X-Admin-Token": token})

    caller, cpriv = _create_agent(
        client, owner["owner_id"], opriv, "LeadCleaner", ["clean", "analyze"], ["work:clean", "work:analyze", "delegate"]
    )
    a1, _ = _create_agent(client, owner["owner_id"], opriv, "AnalystOne", ["analyze"], ["work:analyze"])
    a2, _ = _create_agent(client, owner["owner_id"], opriv, "AnalystTwo", ["analyze"], ["work:analyze"])
    suspended, _ = _create_agent(client, owner["owner_id"], opriv, "SuspendedAnalyst", ["analyze"], ["work:analyze"])
    wrong_cap, _ = _create_agent(client, owner["owner_id"], opriv, "ReporterOnly", ["report"], ["work:report"])

    client.post(f"/admin/agents/{suspended['id']}/suspend", headers={"X-Admin-Token": token})

    sdk = AgentClient("http://testserver", caller["id"], cpriv, http_client=client)
    res = sdk.post("/discover", json_body={"capability": "analyze"})
    assert res.status_code == 200
    data = res.json()
    returned_ids = {c["agent_id"] for c in data["candidates"]}

    # Caller, suspended, and wrong_cap must not appear
    assert caller["id"] not in returned_ids
    assert suspended["id"] not in returned_ids
    assert wrong_cap["id"] not in returned_ids
    assert returned_ids == {a1["id"], a2["id"]}

    # Deterministic tie-breaking by agent_id ascending when rank_score is equal
    expected_first = min(a1["id"], a2["id"])
    assert data["winner"]["agent_id"] == expected_first

    # Repeat call gives exact same order
    res2 = sdk.post("/discover", json_body={"capability": "analyze"})
    assert [c["agent_id"] for c in res2.json()["candidates"]] == [
        c["agent_id"] for c in data["candidates"]
    ]

    # Audit log recorded discover
    with app.state.db.read_conn() as conn:
        row = conn.execute(
            "SELECT action, target, reason FROM audit WHERE action = 'discover' ORDER BY seq DESC LIMIT 1"
        ).fetchone()
    assert row is not None
    assert row["target"] == "analyze"
    assert expected_first in row["reason"]
