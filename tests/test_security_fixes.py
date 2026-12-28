"""Failing-first tests for the 4 security and correctness fixes."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.cleaner import _delegate_and_wait
from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import analyze_cleaned_rows, clean_sales_csv
from agentnet.tasks.verifiers import verify_task


def _mk_owner(client: TestClient, token: str, name: str, verify: bool = True):
    opriv, opub = generate_keypair()
    r = client.post("/owners", json={"name": name, "public_key": opub})
    assert r.status_code == 201, r.text
    oid = r.json()["owner_id"]
    if verify:
        client.post(f"/admin/owners/{oid}/verify", headers={"X-Admin-Token": token})
    return oid, opriv


def _mk_agent(client: TestClient, owner_id: str, opriv: str, name: str, caps, perms):
    apriv, apub = generate_keypair()
    r = client.post(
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
    assert r.status_code == 201, r.text
    agent = r.json()
    return agent, AgentClient("http://testserver", agent["id"], apriv, http_client=client)


def test_1_delegation_requires_verified_parent_and_ignores_agent_input(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    o_unv, op_unv = _mk_owner(client, token, "UnverifiedReq", verify=False)
    o_ver, op_ver = _mk_owner(client, token, "VerifiedWrk", verify=True)
    o_req, op_req = _mk_owner(client, token, "VerifiedReq", verify=True)
    o_other, op_other = _mk_owner(client, token, "OtherReq", verify=True)

    _req_u, rsdk_u = _mk_agent(client, o_unv, op_unv, "ReqUnv", ["clean"], ["work:clean", "delegate"])
    wrk, wsdk = _mk_agent(client, o_ver, op_ver, "WrkVer", ["analyze"], ["work:analyze"])
    req_v, rsdk_v = _mk_agent(client, o_req, op_req, "ReqVer", ["clean"], ["work:clean", "delegate"])
    other_v, osdk_v = _mk_agent(client, o_other, op_other, "OtherVer", ["clean"], ["work:clean", "delegate"])

    csv_text = generate_sales_csv(seed=1, num_valid=3)
    cleaned = clean_sales_csv(csv_text)

    # Unverified owner cannot delegate
    r_unv = rsdk_u.post(
        "/contracts/delegate",
        json_body={"job_id": "j_unv", "task_type": "analyze", "input": {"rows": cleaned}, "worker_id": wrk["id"]},
    )
    assert r_unv.status_code == 403

    # Missing parent_contract_id must fail (400)
    r_no_parent = rsdk_v.post(
        "/contracts/delegate",
        json_body={"job_id": "j_nopar", "task_type": "analyze", "input": {"rows": cleaned}, "worker_id": wrk["id"]},
    )
    assert r_no_parent.status_code == 400

    # Create a clean job for req_v, but do NOT verify it yet
    c_clean = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": req_v["id"]},
    ).json()
    r_unver_parent = rsdk_v.post(
        "/contracts/delegate",
        json_body={
            "job_id": c_clean["job_id"],
            "parent_contract_id": c_clean["contract_id"],
            "task_type": "analyze",
            "worker_id": wrk["id"],
        },
    )
    assert r_unver_parent.status_code == 409

    # Verify the clean contract
    rsdk_v.post(f"/contracts/{c_clean['contract_id']}/accept")
    rsdk_v.post(f"/contracts/{c_clean['contract_id']}/submit", json_body={"output": {"rows": cleaned}})

    # Another agent who did NOT work on parent_contract_id cannot delegate from it
    r_wrong_req = osdk_v.post(
        "/contracts/delegate",
        json_body={
            "job_id": c_clean["job_id"],
            "parent_contract_id": c_clean["contract_id"],
            "task_type": "analyze",
            "worker_id": wrk["id"],
        },
    )
    assert r_wrong_req.status_code == 403

    # Wrong parent type: delegating 'report' directly from a 'clean' parent must fail (400)
    r_wrong_type = rsdk_v.post(
        "/contracts/delegate",
        json_body={
            "job_id": c_clean["job_id"],
            "parent_contract_id": c_clean["contract_id"],
            "task_type": "report",
            "worker_id": wrk["id"],
        },
    )
    assert r_wrong_type.status_code == 400

    # Valid delegation ignores agent-supplied input and builds from verified parent output
    poisoned = [{"order_id": "FAKE", "date": "2026-01-01", "region": "X", "product": "Y", "quantity": 99, "unit_price_cents": 1}]
    r_ok = rsdk_v.post(
        "/contracts/delegate",
        json_body={
            "job_id": c_clean["job_id"],
            "parent_contract_id": c_clean["contract_id"],
            "task_type": "analyze",
            "input": {"rows": poisoned},
            "worker_id": wrk["id"],
        },
    )
    assert r_ok.status_code == 201
    assert r_ok.json()["input"]["rows"] == cleaned


def test_1b_hub_uses_verified_parent_output_for_delegation(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    o1, op1 = _mk_owner(client, token, "O1", verify=True)
    o2, op2 = _mk_owner(client, token, "O2", verify=True)
    lead, lsdk = _mk_agent(client, o1, op1, "Lead", ["clean"], ["work:clean", "delegate"])
    wrk, _wsdk = _mk_agent(client, o2, op2, "Wrk", ["analyze"], ["work:analyze"])

    csv_text = generate_sales_csv(seed=2, num_valid=4)
    true_rows = clean_sales_csv(csv_text)
    job = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": lead["id"]},
    ).json()
    cid = job["contract_id"]
    lsdk.post(f"/contracts/{cid}/accept")
    lsdk.post(f"/contracts/{cid}/submit", json_body={"output": {"rows": true_rows}})

    # Bad requester tries to pass poisoned rows while referencing verified parent_contract_id
    poisoned_rows = [{**true_rows[0], "quantity": 99999}]
    deleg = lsdk.post(
        "/contracts/delegate",
        json_body={
            "job_id": job["job_id"],
            "parent_contract_id": cid,
            "task_type": "analyze",
            "input": {"rows": poisoned_rows},
            "worker_id": wrk["id"],
        },
    )
    assert deleg.status_code == 201
    # Hub must have overridden input with verified parent output
    assert deleg.json()["input"]["rows"] == true_rows


def test_1c_digits_in_product_or_region_names_do_not_fail_report():
    analysis = {
        "total_revenue_cents": 2500,
        "revenue_by_region": {"Zone 9": 2500},
        "top_product": "Widget 2",
        "row_count": 1,
    }
    summary = "Zone 9 sold 1 unit of Widget 2 for $25.00."
    ok, reason = verify_task("report", {"analysis": analysis}, {"facts": analysis, "summary": summary})
    assert ok is True, reason


def test_2_probe_labels_hidden_without_admin_token(tmp_path: Path):
    token = "adm-secret"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    o1, op1 = _mk_owner(client, token, "ProbeOwner", verify=True)
    ag, _ = _mk_agent(client, o1, op1, "ProbeBot", ["analyze"], ["work:analyze"])
    client.post("/admin/probes", headers={"X-Admin-Token": token}, json={"agent_id": ag["id"], "seed": 7})

    # Public /audit must hide probe_dispatched and is_probe
    pub_audit = client.get("/audit?limit=20").json()
    assert all(e["action"] != "probe_dispatched" for e in pub_audit)
    assert all(not e.get("is_probe", False) for e in pub_audit)

    # Admin /audit with X-Admin-Token sees probe_dispatched and is_probe=True
    adm_audit = client.get("/audit?limit=20", headers={"X-Admin-Token": token}).json()
    assert any(e["action"] == "probe_dispatched" and e["is_probe"] is True for e in adm_audit)


def test_3_auto_expire_overdue_contract_and_lead_recovers(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    o1, op1 = _mk_owner(client, token, "O1", verify=True)
    o2, op2 = _mk_owner(client, token, "O2", verify=True)
    o3, op3 = _mk_owner(client, token, "O3", verify=True)
    lead, lsdk = _mk_agent(client, o1, op1, "Lead", ["clean"], ["work:clean", "delegate"])
    dead_w, dsdk = _mk_agent(client, o2, op2, "DeadAnalyst", ["analyze"], ["work:analyze"])
    good_w, gsdk = _mk_agent(client, o3, op3, "GoodAnalyst", ["analyze"], ["work:analyze"])

    csv_text = generate_sales_csv(seed=3, num_valid=3)
    cleaned = clean_sales_csv(csv_text)
    true_analysis = analyze_cleaned_rows(cleaned)

    # Create a clean parent so parent_contract_id is valid
    pjob = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": lead["id"]},
    ).json()
    lsdk.post(f"/contracts/{pjob['contract_id']}/accept")
    lsdk.post(f"/contracts/{pjob['contract_id']}/submit", json_body={"output": {"rows": cleaned}})

    # Delegate to DeadAnalyst with 1s deadline; it accepts and never submits
    c1 = lsdk.post(
        "/contracts/delegate",
        json_body={
            "job_id": pjob["job_id"],
            "parent_contract_id": pjob["contract_id"],
            "task_type": "analyze",
            "input": {"rows": cleaned},
            "worker_id": dead_w["id"],
            "deadline_seconds": 1,
        },
    ).json()
    dsdk.post(f"/contracts/{c1['contract_id']}/accept")

    # Force deadline into the past without calling /admin/contracts/expire
    past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    with app.state.db.write_tx() as conn:
        conn.execute("UPDATE contracts SET deadline = ? WHERE contract_id = ?", (past, c1["contract_id"]))

    # Polling GET /contracts/{id} must auto-expire it
    polled = client.get(f"/contracts/{c1['contract_id']}").json()
    assert polled["status"] == "EXPIRED"

    # Now test _delegate_and_wait recovering when a worker lets a 1s contract expire
    def honest_worker_thread():
        for _ in range(40):
            inbox = gsdk.get("/contracts/inbox").json()
            for item in inbox:
                if item["status"] == "OFFERED":
                    gsdk.post(f"/contracts/{item['contract_id']}/accept")
                    gsdk.post(
                        f"/contracts/{item['contract_id']}/submit",
                        json_body={"output": true_analysis},
                    )
                    return
            time.sleep(0.1)

    t = threading.Thread(target=honest_worker_thread, daemon=True)
    t.start()
    _cid, result = _delegate_and_wait(
        lsdk,
        job_id=pjob["job_id"],
        parent_contract_id=pjob["contract_id"],
        task_type="analyze",
        task_input={"rows": cleaned},
        poll_interval=0.1,
        timeout=5.0,
    )
    t.join(timeout=5)
    assert result == true_analysis


def test_3b_cleaner_delegate_expires_silent_worker_and_reassigns_to_honest(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    o1, op1 = _mk_owner(client, token, "LeadO", verify=True)
    o2, op2 = _mk_owner(client, token, "SilentO", verify=True)
    o3, op3 = _mk_owner(client, token, "BackupO", verify=True)

    lead, lsdk = _mk_agent(client, o1, op1, "LeadAgent", ["clean"], ["work:clean", "delegate"])
    # Register SilentAgent first; both have 0 jobs so discovery picks whichever has smaller agent_id,
    # or we give BackupAgent 1 completed job? Wait: 0 jobs gives rank 60.0, 1 job gives 60+7.07=67.07.
    # Let's give SilentAgent 1 completed warmup job so normal discovery picks SilentAgent first!
    silent, ssdk = _mk_agent(client, o2, op2, "SilentAgent", ["analyze"], ["work:analyze"])
    backup, bsdk = _mk_agent(client, o3, op3, "BackupAgent", ["analyze"], ["work:analyze"])

    csv_text = generate_sales_csv(seed=33, num_valid=3)
    cleaned = clean_sales_csv(csv_text)
    true_analysis = analyze_cleaned_rows(cleaned)

    # Warmup SilentAgent so it outranks BackupAgent in normal discovery
    wjob = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "analyze", "input": {"rows": cleaned}, "worker_id": silent["id"]},
    ).json()
    ssdk.post(f"/contracts/{wjob['contract_id']}/accept")
    ssdk.post(f"/contracts/{wjob['contract_id']}/submit", json_body={"output": true_analysis})

    # Lead cleans a new job
    pjob = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": lead["id"]},
    ).json()
    lsdk.post(f"/contracts/{pjob['contract_id']}/accept")
    lsdk.post(f"/contracts/{pjob['contract_id']}/submit", json_body={"output": {"rows": cleaned}})

    # SilentAgent accepts and never submits; BackupAgent polls and submits honestly
    stop_flag = threading.Event()

    def silent_thread():
        while not stop_flag.is_set():
            for item in ssdk.get("/contracts/inbox").json():
                if item["status"] == "OFFERED":
                    ssdk.post(f"/contracts/{item['contract_id']}/accept")
            time.sleep(0.1)

    def backup_thread():
        while not stop_flag.is_set():
            for item in bsdk.get("/contracts/inbox").json():
                if item["status"] == "OFFERED":
                    bsdk.post(f"/contracts/{item['contract_id']}/accept")
                    bsdk.post(f"/contracts/{item['contract_id']}/submit", json_body={"output": true_analysis})
                    return
            time.sleep(0.1)

    t1 = threading.Thread(target=silent_thread, daemon=True)
    t2 = threading.Thread(target=backup_thread, daemon=True)
    t1.start()
    t2.start()
    try:
        child_cid, res = _delegate_and_wait(
            lsdk,
            job_id=pjob["job_id"],
            parent_contract_id=pjob["contract_id"],
            task_type="analyze",
            task_input={"rows": cleaned},
            poll_interval=0.1,
            timeout=5.0,
            deadline_seconds=1,
        )
        assert res == true_analysis
        assert child_cid
    finally:
        stop_flag.set()
        t1.join(timeout=2)
        t2.join(timeout=2)


def test_4_duplicate_and_lookalike_owner_names_rejected(tmp_path: Path):
    app = create_app(db_path=tmp_path / "hub.db", admin_token="adm")
    client = TestClient(app)

    _, p1 = generate_keypair()
    _, p2 = generate_keypair()
    _, p3 = generate_keypair()

    assert client.post("/owners", json={"name": "AliceOwner", "public_key": p1}).status_code == 201
    assert client.post("/owners", json={"name": "alice-owner", "public_key": p2}).status_code == 409
    assert client.post("/owners", json={"name": "Al\u0456ce0wner", "public_key": p3}).status_code == 409
