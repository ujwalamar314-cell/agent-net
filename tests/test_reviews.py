"""Tests for Step 12: Peer review rules, rejections, escaping, and bounded weight."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import analyze_cleaned_rows, clean_sales_csv


def _mk_owner(client: TestClient, token: str, name: str, verify: bool = True):
    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": name, "public_key": opub}).json()
    if verify:
        client.post(f"/admin/owners/{owner['owner_id']}/verify", headers={"X-Admin-Token": token})
    return owner["owner_id"], opriv


def _mk_agent(client: TestClient, owner_id: str, opriv: str, name: str, caps, perms):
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


def test_review_rejection_rules_and_escaping(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    o1, op1 = _mk_owner(client, token, "O1", verify=True)
    o2, op2 = _mk_owner(client, token, "O2", verify=True)
    o3, op3 = _mk_owner(client, token, "O3", verify=True)
    ou, opu = _mk_owner(client, token, "OU", verify=False)

    req, rsdk = _mk_agent(client, o1, op1, "Req", ["clean"], ["work:clean", "delegate", "review"])
    no_rev, nrsdk = _mk_agent(client, o1, op1, "NoRev", ["clean"], ["work:clean", "delegate"])
    wrk, wsdk = _mk_agent(client, o2, op2, "Wrk", ["analyze"], ["work:analyze"])
    other, osdk = _mk_agent(client, o3, op3, "Other", ["analyze"], ["work:analyze", "review"])
    unver, usdk = _mk_agent(client, ou, opu, "Unver", ["clean", "analyze"], ["work:clean", "work:analyze", "delegate", "review"])

    csv_5 = generate_sales_csv(seed=5, num_valid=3)
    cleaned = clean_sales_csv(csv_5)
    analysis = analyze_cleaned_rows(cleaned)

    def _clean_parent(r_id: str, r_sdk: AgentClient) -> tuple[str, str]:
        pj = client.post(
            "/admin/jobs",
            headers={"X-Admin-Token": token},
            json={"task_type": "clean", "input": {"csv": csv_5}, "worker_id": r_id},
        ).json()
        r_sdk.post(f"/contracts/{pj['contract_id']}/accept")
        r_sdk.post(f"/contracts/{pj['contract_id']}/submit", json_body={"output": {"rows": cleaned}})
        return pj["job_id"], pj["contract_id"]

    # Create and verify contract
    j1, p1 = _clean_parent(req["id"], rsdk)
    c = rsdk.post(
        "/contracts/delegate",
        json_body={"job_id": j1, "parent_contract_id": p1, "task_type": "analyze", "worker_id": wrk["id"]},
    ).json()
    cid = c["contract_id"]

    # Cannot review before VERIFIED/FAILED
    assert rsdk.post("/reviews", json_body={"contract_id": cid, "rating": 1, "comment": "early"}).status_code == 409

    wsdk.post(f"/contracts/{cid}/accept")
    wsdk.post(f"/contracts/{cid}/submit", json_body={"output": analysis})

    # Non-requester cannot review
    assert osdk.post("/reviews", json_body={"contract_id": cid, "rating": 1, "comment": "not mine"}).status_code == 403

    # Missing review permission rejected
    j2, p2 = _clean_parent(no_rev["id"], nrsdk)
    c_no_perm = nrsdk.post(
        "/contracts/delegate",
        json_body={"job_id": j2, "parent_contract_id": p2, "task_type": "analyze", "worker_id": wrk["id"]},
    ).json()
    wsdk.post(f"/contracts/{c_no_perm['contract_id']}/accept")
    wsdk.post(f"/contracts/{c_no_perm['contract_id']}/submit", json_body={"output": analysis})
    assert nrsdk.post(
        "/reviews", json_body={"contract_id": c_no_perm["contract_id"], "rating": 1, "comment": "ok"}
    ).status_code == 403

    # Oversized comment rejected
    assert rsdk.post(
        "/reviews", json_body={"contract_id": cid, "rating": 1, "comment": "x" * 300}
    ).status_code == 400

    # Valid review with HTML escaping
    ok = rsdk.post(
        "/reviews",
        json_body={"contract_id": cid, "rating": 1, "comment": "<script>alert(1)</script> great!"},
    )
    assert ok.status_code == 201
    assert "&lt;script&gt;" in ok.json()["comment"]

    # Duplicate review rejected
    assert rsdk.post(
        "/reviews", json_body={"contract_id": cid, "rating": 1, "comment": "again"}
    ).status_code == 409

    # Failed contract cannot receive positive review
    j3, p3 = _clean_parent(req["id"], rsdk)
    c_fail = rsdk.post(
        "/contracts/delegate",
        json_body={"job_id": j3, "parent_contract_id": p3, "task_type": "analyze", "worker_id": wrk["id"]},
    ).json()
    wsdk.post(f"/contracts/{c_fail['contract_id']}/accept")
    wsdk.post(f"/contracts/{c_fail['contract_id']}/submit", json_body={"output": {"bad": 1}})
    assert rsdk.post(
        "/reviews", json_body={"contract_id": c_fail["contract_id"], "rating": 1, "comment": "nice fail"}
    ).status_code == 400

    # Unverified owner cannot delegate, and cannot review even if a contract existed
    assert usdk.post(
        "/contracts/delegate",
        json_body={"job_id": "j4", "parent_contract_id": p3, "task_type": "analyze", "worker_id": wrk["id"]},
    ).status_code == 403
    client.post(f"/admin/owners/{ou}/verify", headers={"X-Admin-Token": token})
    j4, p4 = _clean_parent(unver["id"], usdk)
    c_unv = usdk.post(
        "/contracts/delegate",
        json_body={"job_id": j4, "parent_contract_id": p4, "task_type": "analyze", "worker_id": wrk["id"]},
    ).json()
    wsdk.post(f"/contracts/{c_unv['contract_id']}/accept")
    wsdk.post(f"/contracts/{c_unv['contract_id']}/submit", json_body={"output": analysis})
    with app.state.db.write_tx() as conn:
        conn.execute("UPDATE owners SET verified = 0 WHERE owner_id = ?", (ou,))
    assert usdk.post(
        "/reviews", json_body={"contract_id": c_unv["contract_id"], "rating": 1, "comment": "hi"}
    ).status_code == 403


def test_reviews_cannot_outweigh_verified_results(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    o1, op1 = _mk_owner(client, token, "O1", verify=True)
    o2, op2 = _mk_owner(client, token, "O2", verify=True)
    req, rsdk = _mk_agent(client, o1, op1, "Req", ["clean"], ["work:clean", "delegate", "review"])
    wrk, wsdk = _mk_agent(client, o2, op2, "Wrk", ["analyze"], ["work:analyze"])
    csv_6 = generate_sales_csv(seed=6, num_valid=3)
    cleaned = clean_sales_csv(csv_6)

    def _clean_parent(r_id: str, r_sdk: AgentClient) -> tuple[str, str]:
        pj = client.post(
            "/admin/jobs",
            headers={"X-Admin-Token": token},
            json={"task_type": "clean", "input": {"csv": csv_6}, "worker_id": r_id},
        ).json()
        r_sdk.post(f"/contracts/{pj['contract_id']}/accept")
        r_sdk.post(f"/contracts/{pj['contract_id']}/submit", json_body={"output": {"rows": cleaned}})
        return pj["job_id"], pj["contract_id"]

    # 1 verified failure (b += 3.0) + 1 verified success (a += 1.0) + 1 positive review (a += 0.25)
    jf, pf = _clean_parent(req["id"], rsdk)
    c1 = rsdk.post(
        "/contracts/delegate",
        json_body={"job_id": jf, "parent_contract_id": pf, "task_type": "analyze", "worker_id": wrk["id"]},
    ).json()
    wsdk.post(f"/contracts/{c1['contract_id']}/accept")
    wsdk.post(f"/contracts/{c1['contract_id']}/submit", json_body={"output": {"bad": 1}})

    js, ps = _clean_parent(req["id"], rsdk)
    c2 = rsdk.post(
        "/contracts/delegate",
        json_body={"job_id": js, "parent_contract_id": ps, "task_type": "analyze", "worker_id": wrk["id"]},
    ).json()
    wsdk.post(f"/contracts/{c2['contract_id']}/accept")
    wsdk.post(f"/contracts/{c2['contract_id']}/submit", json_body={"output": analyze_cleaned_rows(cleaned)})
    rsdk.post("/reviews", json_body={"contract_id": c2["contract_id"], "rating": 1, "comment": "good"})

    # Score: a = 2 + 1 + 0.25 = 3.25, b = 2 + 3 = 5 -> 325 / 8.25 = 39.4 (< 50.0)
    prof = client.get(f"/agents/{wrk['id']}").json()
    assert prof["reputation"] == 39.4
    assert prof["reputation"] < 50.0
