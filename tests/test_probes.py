"""Tests for Step 16: Mystery-shopper probes."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.rules import analyze_cleaned_rows


def _mk_agent(client: TestClient, token: str, name: str):
    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": f"Own_{name}", "public_key": opub}).json()
    client.post(f"/admin/owners/{owner['owner_id']}/verify", headers={"X-Admin-Token": token})
    apriv, apub = generate_keypair()
    caps, perms = ["analyze"], ["work:analyze"]
    agent = client.post(
        "/agents",
        json={
            "name": name,
            "owner_id": owner["owner_id"],
            "public_key": apub,
            "capabilities": caps,
            "permissions": perms,
            "owner_signature": sign_json(
                opriv, owner_registration_payload(name, owner["owner_id"], apub, caps, perms)
            ),
            "agent_signature": sign_json(apriv, agent_proof_payload(name, owner["owner_id"], apub)),
        },
    ).json()
    return agent, AgentClient("http://testserver", agent["id"], apriv, http_client=client)


def test_probe_indistinguishable_and_quarantines_bad_newcomer(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    good, g_sdk = _mk_agent(client, token, "GoodNewcomer")
    bad, b_sdk = _mk_agent(client, token, "BadNewcomer")

    # Send probe to GoodNewcomer and check inbox has no probe marker
    p1 = client.post(
        "/admin/probes",
        headers={"X-Admin-Token": token},
        json={"agent_id": good["id"], "seed": 100},
    )
    assert p1.status_code == 201
    inbox = g_sdk.get("/contracts/inbox").json()
    assert len(inbox) == 1
    assert "is_probe" not in inbox[0]
    assert "probe" not in str(inbox[0]).lower()

    cid = inbox[0]["contract_id"]
    g_sdk.post(f"/contracts/{cid}/accept")
    ans = analyze_cleaned_rows(inbox[0]["input"]["rows"])
    g_sdk.post(f"/contracts/{cid}/submit", json_body={"output": ans})
    # Pass adds 0.25 weight -> a=2.25, b=2 -> 225/4.25 = 52.9
    assert client.get(f"/agents/{good['id']}").json()["reputation"] == 52.9

    # BadNewcomer fails 3 probes -> quarantined by probes alone
    for s in (201, 202, 203):
        pr = client.post(
            "/admin/probes",
            headers={"X-Admin-Token": token},
            json={"agent_id": bad["id"], "seed": s},
        ).json()
        b_sdk.post(f"/contracts/{pr['contract_id']}/accept")
        b_sdk.post(f"/contracts/{pr['contract_id']}/submit", json_body={"output": {"bad": 1}})

    bad_prof = client.get(f"/agents/{bad['id']}").json()
    assert bad_prof["status"] == "quarantined"
    assert bad_prof["reputation"] == 15.4
