"""Tests for Step 11: Reputation scoring, pair decay, whitewashing, and quarantine."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import clean_sales_csv


def _make_owner(client: TestClient, token: str, name: str, verify: bool = True):
    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": name, "public_key": opub}).json()
    if verify:
        client.post(
            f"/admin/owners/{owner['owner_id']}/verify",
            headers={"X-Admin-Token": token},
        )
    return owner["owner_id"], opriv


def _make_agent(client: TestClient, owner_id: str, opriv: str, name: str, caps, perms):
    apriv, apub = generate_keypair()
    agent = client.post(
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
    ).json()
    return agent, AgentClient("http://testserver", agent["id"], apriv, http_client=client)


def _run_clean_job(client: TestClient, token: str, worker_id: str, sdk: AgentClient, seed: int, succeed: bool):
    csv_text = generate_sales_csv(seed=seed, num_valid=4)
    job = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": worker_id},
    ).json()
    cid = job["contract_id"]
    assert sdk.post(f"/contracts/{cid}/accept").status_code == 200
    out = {"rows": clean_sales_csv(csv_text)} if succeed else {"rows": []}
    res = sdk.post(f"/contracts/{cid}/submit", json_body={"output": out})
    assert res.status_code == 200
    return cid


def test_worked_examples_and_quarantine(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    o1, opriv1 = _make_owner(client, token, "Owner1", verify=True)
    w1, sdk1 = _make_agent(client, o1, opriv1, "Worker1", ["clean"], ["work:clean"])

    # New = 50.0
    assert client.get(f"/agents/{w1['id']}").json()["reputation"] == 50.0

    # One success = 60.0
    _run_clean_job(client, token, w1["id"], sdk1, seed=1, succeed=True)
    assert client.get(f"/agents/{w1['id']}").json()["reputation"] == 60.0

    # One success + one failure = 37.5
    _run_clean_job(client, token, w1["id"], sdk1, seed=2, succeed=False)
    assert client.get(f"/agents/{w1['id']}").json()["reputation"] == 37.5

    # Separate agent with one failure = 28.6
    o2, opriv2 = _make_owner(client, token, "Owner2", verify=True)
    w2, sdk2 = _make_agent(client, o2, opriv2, "Worker2", ["clean"], ["work:clean"])
    _run_clean_job(client, token, w2["id"], sdk2, seed=3, succeed=False)
    assert client.get(f"/agents/{w2['id']}").json()["reputation"] == 28.6

    # 2 more failures -> 3 total -> quarantined
    _run_clean_job(client, token, w2["id"], sdk2, seed=4, succeed=False)
    _run_clean_job(client, token, w2["id"], sdk2, seed=5, succeed=False)
    prof2 = client.get(f"/agents/{w2['id']}").json()
    assert prof2["status"] == "quarantined"
    assert len(prof2["reputation_events"]) == 3

    # Quarantined agent is blocked until operator releases it
    assert sdk2.post("/agents/ping").status_code == 403
    assert client.post(f"/admin/agents/{w2['id']}/resume", headers={"X-Admin-Token": token}).status_code == 200
    assert client.get(f"/agents/{w2['id']}").json()["status"] == "active"


def test_pair_decay_same_owner_unverified_and_whitewashing(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    # Unverified owner gains 0 on success
    ou, opu = _make_owner(client, token, "Unverified", verify=False)
    au, sdku = _make_agent(client, ou, opu, "UnverifiedBot", ["clean"], ["work:clean"])
    _run_clean_job(client, token, au["id"], sdku, seed=10, succeed=True)
    assert client.get(f"/agents/{au['id']}").json()["reputation"] == 50.0

    # Same owner delegation gains 0 on success
    o1, op1 = _make_owner(client, token, "SameOwner", verify=True)
    req_a, req_sdk = _make_agent(client, o1, op1, "ReqSame", ["clean"], ["work:clean", "delegate"])
    wrk_a, wrk_sdk = _make_agent(client, o1, op1, "WrkSame", ["analyze"], ["work:analyze"])
    csv_11 = generate_sales_csv(seed=11, num_valid=3)
    cleaned = clean_sales_csv(csv_11)

    def _clean_parent(r_id: str, r_sdk: AgentClient) -> tuple[str, str]:
        pj = client.post(
            "/admin/jobs",
            headers={"X-Admin-Token": token},
            json={"task_type": "clean", "input": {"csv": csv_11}, "worker_id": r_id},
        ).json()
        r_sdk.post(f"/contracts/{pj['contract_id']}/accept")
        r_sdk.post(f"/contracts/{pj['contract_id']}/submit", json_body={"output": {"rows": cleaned}})
        return pj["job_id"], pj["contract_id"]

    j_s1, p_s1 = _clean_parent(req_a["id"], req_sdk)
    c_same = req_sdk.post(
        "/contracts/delegate",
        json_body={"job_id": j_s1, "parent_contract_id": p_s1, "task_type": "analyze", "worker_id": wrk_a["id"]},
    ).json()
    wrk_sdk.post(f"/contracts/{c_same['contract_id']}/accept")
    wrk_sdk.post(f"/contracts/{c_same['contract_id']}/submit", json_body={"output": {"total_revenue_cents": 0}})
    # Wait: submit valid output for same-owner test
    from agentnet.tasks.rules import analyze_cleaned_rows
    j_s2, p_s2 = _clean_parent(req_a["id"], req_sdk)
    c_same2 = req_sdk.post(
        "/contracts/delegate",
        json_body={"job_id": j_s2, "parent_contract_id": p_s2, "task_type": "analyze", "worker_id": wrk_a["id"]},
    ).json()
    wrk_sdk.post(f"/contracts/{c_same2['contract_id']}/accept")
    wrk_sdk.post(f"/contracts/{c_same2['contract_id']}/submit", json_body={"output": analyze_cleaned_rows(cleaned)})
    # WrkSame had 1 failure (b+=3) and 1 same-owner success (delta_a=0) -> a=2, b=5 -> 28.6
    assert client.get(f"/agents/{wrk_a['id']}").json()["reputation"] == 28.6

    # Whitewashing guard: a new agent under SameOwner inherits 0.5 * sibling failure weight (0.5 * 3 = 1.5)
    fresh_a, _ = _make_agent(client, o1, op1, "FreshSibling", ["clean"], ["work:clean"])
    # a=2, b=2 + 1.5 = 3.5 -> 200 / 5.5 = 36.4
    assert client.get(f"/agents/{fresh_a['id']}").json()["reputation"] == 36.4

    # Pair decay: 2nd success from same requester owner adds 0.7 instead of 1.0
    o2, op2 = _make_owner(client, token, "ReqOwner", verify=True)
    o3, op3 = _make_owner(client, token, "WrkOwner", verify=True)
    ra, rsdk = _make_agent(client, o2, op2, "ReqDec", ["clean"], ["work:clean", "delegate"])
    wa, wsdk = _make_agent(client, o3, op3, "WrkDec", ["analyze"], ["work:analyze"])
    for _idx in range(2):
        jd, pd = _clean_parent(ra["id"], rsdk)
        d = rsdk.post(
            "/contracts/delegate",
            json_body={"job_id": jd, "parent_contract_id": pd, "task_type": "analyze", "worker_id": wa["id"]},
        ).json()
        wsdk.post(f"/contracts/{d['contract_id']}/accept")
        wsdk.post(f"/contracts/{d['contract_id']}/submit", json_body={"output": analyze_cleaned_rows(cleaned)})
    # a = 2 + 1.0 + 0.7 = 3.7, b = 2 -> 370 / 5.7 = 64.9
    assert client.get(f"/agents/{wa['id']}").json()["reputation"] == 64.9
