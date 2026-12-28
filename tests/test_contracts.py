"""Tests for Step 8: Contract state machine, permissions, retries, and expiry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import clean_sales_csv


def _register_owner_and_agent(client: TestClient, token: str, name: str, caps, perms):
    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": f"Owner_{name}", "public_key": opub}).json()
    client.post(f"/admin/owners/{owner['owner_id']}/verify", headers={"X-Admin-Token": token})

    apriv, apub = generate_keypair()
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


def test_contract_happy_path_and_illegal_transitions(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    c1, sdk1 = _register_owner_and_agent(client, token, "Cleaner1", ["clean"], ["work:clean", "delegate"])
    c2, sdk2 = _register_owner_and_agent(client, token, "Cleaner2", ["clean"], ["work:clean"])

    csv_text = generate_sales_csv(seed=1, num_valid=5)
    job = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": c1["id"]},
    )
    assert job.status_code == 201
    cid = job.json()["contract_id"]

    # Cannot submit before accepting
    assert sdk1.post(f"/contracts/{cid}/submit", json_body={"output": {"rows": []}}).status_code == 409

    # Another agent cannot accept or submit
    assert sdk2.post(f"/contracts/{cid}/accept").status_code == 403

    # Accept
    assert sdk1.post(f"/contracts/{cid}/accept").status_code == 200

    # Double accept fails
    assert sdk1.post(f"/contracts/{cid}/accept").status_code == 409

    # Another agent cannot submit
    assert sdk2.post(f"/contracts/{cid}/submit", json_body={"output": {"rows": []}}).status_code == 403

    # Valid submit
    cleaned = clean_sales_csv(csv_text)
    sub = sdk1.post(f"/contracts/{cid}/submit", json_body={"output": {"rows": cleaned}})
    assert sub.status_code == 200
    assert sub.json()["status"] == "VERIFIED"

    # Double submit fails
    assert sdk1.post(f"/contracts/{cid}/submit", json_body={"output": {"rows": cleaned}}).status_code == 409


def test_late_submit_and_cancelled_contract_rejected(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    c1, sdk1 = _register_owner_and_agent(client, token, "CleanerLate", ["clean"], ["work:clean"])
    csv_text = generate_sales_csv(seed=2, num_valid=4)

    job = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": c1["id"]},
    ).json()
    cid = job["contract_id"]
    assert sdk1.post(f"/contracts/{cid}/accept").status_code == 200

    # Force deadline into the past
    past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
    with app.state.db.write_tx() as conn:
        conn.execute("UPDATE contracts SET deadline = ? WHERE contract_id = ?", (past, cid))

    late = sdk1.post(
        f"/contracts/{cid}/submit",
        json_body={"output": {"rows": clean_sales_csv(csv_text)}},
    )
    assert late.status_code == 409
    assert client.get(f"/contracts/{cid}").json()["status"] == "EXPIRED"

    # Cancelled contract cannot be accepted or submitted
    job2 = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": c1["id"]},
    ).json()
    cid2 = job2["contract_id"]
    assert client.post(f"/admin/contracts/{cid2}/cancel", headers={"X-Admin-Token": token}).status_code == 200
    assert sdk1.post(f"/contracts/{cid2}/accept").status_code == 409


def test_max_three_attempts_and_retry_excludes_failed_worker(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    lead, lead_sdk = _register_owner_and_agent(client, token, "Lead", ["clean"], ["work:clean", "delegate"])
    w1, sdk1 = _register_owner_and_agent(client, token, "W1", ["analyze"], ["work:analyze"])
    w2, sdk2 = _register_owner_and_agent(client, token, "W2", ["analyze"], ["work:analyze"])
    w3, sdk3 = _register_owner_and_agent(client, token, "W3", ["analyze"], ["work:analyze"])

    csv_text = generate_sales_csv(seed=3, num_valid=4)
    cleaned = clean_sales_csv(csv_text)
    pjob = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": lead["id"]},
    ).json()
    lead_sdk.post(f"/contracts/{pjob['contract_id']}/accept")
    lead_sdk.post(f"/contracts/{pjob['contract_id']}/submit", json_body={"output": {"rows": cleaned}})
    job_id = pjob["job_id"]
    parent_cid = pjob["contract_id"]

    sdks = {w1["id"]: sdk1, w2["id"]: sdk2, w3["id"]: sdk3}
    seen_workers = []

    for attempt in range(1, 4):
        d = lead_sdk.post(
            "/contracts/delegate",
            json_body={"job_id": job_id, "parent_contract_id": parent_cid, "task_type": "analyze"},
        )
        assert d.status_code == 201
        ctr = d.json()
        assert ctr["attempt"] == attempt
        wid = ctr["worker_id"]
        assert wid not in seen_workers
        seen_workers.append(wid)
        sdks[wid].post(f"/contracts/{ctr['contract_id']}/accept")
        res = sdks[wid].post(f"/contracts/{ctr['contract_id']}/submit", json_body={"output": {"bad": 1}})
        assert res.json()["status"] == "FAILED"

    # 4th attempt must be rejected
    d4 = lead_sdk.post(
        "/contracts/delegate",
        json_body={"job_id": job_id, "parent_contract_id": parent_cid, "task_type": "analyze"},
    )
    assert d4.status_code == 409
    assert "maximum 3 attempts" in d4.json()["detail"].lower()
