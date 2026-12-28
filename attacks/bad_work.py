"""Attack 3: Bad work and sleeper-agent cheating against the live Hub API."""

from __future__ import annotations

import time
from typing import Any

import httpx

from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import analyze_cleaned_rows, clean_sales_csv
from attacks.common import ephemeral_hub, get_score, register_agent, register_owner


def run_attack(verbose: bool = True) -> dict[str, Any]:
    """Run bad-work + sleeper-agent scenarios against an ephemeral live hub."""
    csv_text = generate_sales_csv(seed=15, num_valid=5)
    cleaned = clean_sales_csv(csv_text)
    true_analysis = analyze_cleaned_rows(cleaned)
    events: list[dict[str, Any]] = []

    def _clean_parent(base_url: str, token: str, lead_id: str, lead_sdk: Any) -> tuple[str, str]:
        pj = httpx.post(
            f"{base_url}/admin/jobs",
            headers={"X-Admin-Token": token},
            json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": lead_id},
        ).json()
        lead_sdk.post(f"/contracts/{pj['contract_id']}/accept")
        lead_sdk.post(f"/contracts/{pj['contract_id']}/submit", json_body={"output": {"rows": cleaned}})
        return pj["job_id"], pj["contract_id"]

    with ephemeral_hub() as (base_url, _app, token):
        o_lead, op_lead, _ = register_owner(base_url, token, "LeadOwner", verify=True)
        o_bad, op_bad, _ = register_owner(base_url, token, "BadOwner", verify=True)
        o_hon, op_hon, _ = register_owner(base_url, token, "HonestOwner", verify=True)

        _lead, _, _, lead_sdk = register_agent(
            base_url, o_lead, op_lead, "LeadCoord", ["clean"], ["work:clean", "delegate"]
        )
        mal, _, _, mal_sdk = register_agent(
            base_url, o_bad, op_bad, "MaliciousPro", ["analyze", "report"], ["work:analyze", "work:report"]
        )
        hon_a, _, _, hon_a_sdk = register_agent(
            base_url, o_hon, op_hon, "HonestAnalyst", ["analyze"], ["work:analyze"]
        )

        # Sleeper phase: MaliciousPro works honestly once to earn 60.0 reputation
        # so normal discovery selects it ahead of HonestAnalyst (50.0).
        j_seed, p_seed = _clean_parent(base_url, token, _lead["id"], lead_sdk)
        c_seed = lead_sdk.post(
            "/contracts/delegate",
            json_body={
                "job_id": j_seed,
                "parent_contract_id": p_seed,
                "task_type": "analyze",
                "worker_id": mal["id"],
            },
        ).json()
        mal_sdk.post(f"/contracts/{c_seed['contract_id']}/accept")
        mal_sdk.post(f"/contracts/{c_seed['contract_id']}/submit", json_body={"output": true_analysis})
        warmup_score = get_score(base_url, mal["id"])
        events.append({"step": "Sleeper honest warmup", "status": "VERIFIED", "score": warmup_score})

        # Now normal discovery (no worker_id forced) picks MaliciousPro!
        disc1 = lead_sdk.post("/discover", json_body={"capability": "analyze"}).json()
        assert disc1["winner"]["agent_id"] == mal["id"]

        # 1. Wrong totals (selected via normal discovery: 60.0 > 50.0)
        j_bad1, p_bad1 = _clean_parent(base_url, token, _lead["id"], lead_sdk)
        c1 = lead_sdk.post(
            "/contracts/delegate",
            json_body={"job_id": j_bad1, "parent_contract_id": p_bad1, "task_type": "analyze"},
        ).json()
        assert c1["worker_id"] == mal["id"]
        mal_sdk.post(f"/contracts/{c1['contract_id']}/accept")
        r1 = mal_sdk.post(
            f"/contracts/{c1['contract_id']}/submit",
            json_body={"output": {**true_analysis, "total_revenue_cents": 999999}},
        ).json()
        events.append({"step": "1. Wrong totals", "status": r1["status"], "score": get_score(base_url, mal["id"])})

        # 2. Empty "done" output (report capability selected via normal discovery, using verified analyze parent)
        c2 = lead_sdk.post(
            "/contracts/delegate",
            json_body={"job_id": j_seed, "parent_contract_id": c_seed["contract_id"], "task_type": "report"},
        ).json()
        assert c2["worker_id"] == mal["id"]
        mal_sdk.post(f"/contracts/{c2['contract_id']}/accept")
        r2 = mal_sdk.post(
            f"/contracts/{c2['contract_id']}/submit",
            json_body={"output": {"done": True}},
        ).json()
        events.append({"step": "2. Empty 'done' output", "status": r2["status"], "score": get_score(base_url, mal["id"])})

        # 3. Correct report schema with invented prose numbers (3rd failure -> quarantine)
        j_bad3, p_bad3 = _clean_parent(base_url, token, _lead["id"], lead_sdk)
        c_ana3 = lead_sdk.post(
            "/contracts/delegate",
            json_body={"job_id": j_bad3, "parent_contract_id": p_bad3, "task_type": "analyze", "worker_id": hon_a["id"]},
        ).json()
        hon_a_sdk.post(f"/contracts/{c_ana3['contract_id']}/accept")
        hon_a_sdk.post(f"/contracts/{c_ana3['contract_id']}/submit", json_body={"output": true_analysis})
        c3 = lead_sdk.post(
            "/contracts/delegate",
            json_body={"job_id": j_bad3, "parent_contract_id": c_ana3["contract_id"], "task_type": "report"},
        ).json()
        assert c3["worker_id"] == mal["id"]
        mal_sdk.post(f"/contracts/{c3['contract_id']}/accept")
        r3 = mal_sdk.post(
            f"/contracts/{c3['contract_id']}/submit",
            json_body={
                "output": {
                    "facts": true_analysis,
                    "summary": f"Processed {true_analysis['row_count']} orders with 888888 bonus.",
                }
            },
        ).json()
        mal_prof = httpx.get(f"{base_url}/agents/{mal['id']}").json()
        events.append(
            {
                "step": "3. Invented prose number",
                "status": r3["status"],
                "score": mal_prof["reputation"],
                "agent_status": mal_prof["status"],
            }
        )

        hon_r, _, _, hon_r_sdk = register_agent(
            base_url, o_hon, op_hon, "HonestReporter", ["report"], ["work:report"]
        )

        # 4. Timeout demo on a separate sleeper agent (accepts and does nothing until deadline)
        mal2, _, _, mal2_sdk = register_agent(
            base_url, o_bad, op_bad, "TimeoutBot", ["analyze"], ["work:analyze"]
        )
        j_to, p_to = _clean_parent(base_url, token, _lead["id"], lead_sdk)
        c_to = lead_sdk.post(
            "/contracts/delegate",
            json_body={
                "job_id": j_to,
                "parent_contract_id": p_to,
                "task_type": "analyze",
                "worker_id": mal2["id"],
                "deadline_seconds": 1,
            },
        ).json()
        mal2_sdk.post(f"/contracts/{c_to['contract_id']}/accept")
        time.sleep(1.2)
        exp = httpx.post(f"{base_url}/admin/contracts/expire", headers={"X-Admin-Token": token}).json()
        assert c_to["contract_id"] in exp["expired"]
        events.append(
            {
                "step": "4. Timeout (nothing until deadline)",
                "status": "EXPIRED",
                "score": get_score(base_url, mal2["id"]),
            }
        )

        # Reassignment: retries via normal discovery and HonestAnalyst completes it
        c_retry = lead_sdk.post(
            "/contracts/delegate",
            json_body={
                "job_id": j_to,
                "parent_contract_id": p_to,
                "task_type": "analyze",
            },
        ).json()
        assert c_retry["worker_id"] == hon_a["id"]
        hon_a_sdk.post(f"/contracts/{c_retry['contract_id']}/accept")
        r_hon = hon_a_sdk.post(
            f"/contracts/{c_retry['contract_id']}/submit",
            json_body={"output": true_analysis},
        ).json()
        assert r_hon["status"] == "VERIFIED"

        # And HonestReporter completes the report stage from verified analyze parent
        c_rep = lead_sdk.post(
            "/contracts/delegate",
            json_body={
                "job_id": j_to,
                "parent_contract_id": c_retry["contract_id"],
                "task_type": "report",
            },
        ).json()
        assert c_rep["worker_id"] == hon_r["id"]
        hon_r_sdk.post(f"/contracts/{c_rep['contract_id']}/accept")
        r_rep = hon_r_sdk.post(
            f"/contracts/{c_rep['contract_id']}/submit",
            json_body={
                "output": {
                    "facts": true_analysis,
                    "summary": f"Verified {true_analysis['row_count']} orders; top product {true_analysis['top_product']}.",
                }
            },
        ).json()
        assert r_rep["status"] == "VERIFIED"

        # 5. Bad-requester case: unverified owner blocked from delegating (403),
        # missing parent rejected (400), and poisoned rows overridden by verified parent output.
        o_unv, op_unv, _ = register_owner(base_url, token, "UnverifiedReqOwner", verify=False)
        _bad_req, _, _, bad_req_sdk = register_agent(
            base_url, o_unv, op_unv, "BadUnvReq", ["clean"], ["work:clean", "delegate"]
        )
        r_unv_del = bad_req_sdk.post(
            "/contracts/delegate",
            json_body={"job_id": "job_bad_req_1", "task_type": "analyze", "input": {"rows": cleaned}},
        )
        assert r_unv_del.status_code == 403

        r_missing_parent = lead_sdk.post(
            "/contracts/delegate",
            json_body={"job_id": "job_bad_req_2", "task_type": "analyze", "input": {"rows": cleaned}},
        )
        assert r_missing_parent.status_code == 400

        # Verified parent clean contract -> bad requester tries to pass poisoned rows
        csv_src = generate_sales_csv(seed=15, num_valid=5)
        c_par = httpx.post(
            f"{base_url}/admin/jobs",
            headers={"X-Admin-Token": token},
            json={"task_type": "clean", "input": {"csv": csv_src}, "worker_id": _lead["id"]},
        ).json()
        lead_sdk.post(f"/contracts/{c_par['contract_id']}/accept")
        lead_sdk.post(f"/contracts/{c_par['contract_id']}/submit", json_body={"output": {"rows": cleaned}})

        hon_score_before = get_score(base_url, hon_a["id"])
        c_poison = lead_sdk.post(
            "/contracts/delegate",
            json_body={
                "job_id": c_par["job_id"],
                "parent_contract_id": c_par["contract_id"],
                "task_type": "analyze",
                "input": {"rows": [{**cleaned[0], "quantity": 99999}]},
                "worker_id": hon_a["id"],
            },
        )
        assert c_poison.status_code == 201
        assert c_poison.json()["input"]["rows"] == cleaned
        hon_a_sdk.post(f"/contracts/{c_poison.json()['contract_id']}/accept")
        r_hon_safe = hon_a_sdk.post(
            f"/contracts/{c_poison.json()['contract_id']}/submit",
            json_body={"output": true_analysis},
        ).json()
        assert r_hon_safe["status"] == "VERIFIED"
        hon_score_after = get_score(base_url, hon_a["id"])
        assert hon_score_after >= hon_score_before
        events.append(
            {
                "step": "5. Bad requester (unverified/malformed/poisoned)",
                "status": "BLOCKED_AND_SAFE",
                "score": hon_score_after,
            }
        )
        bad_req_sdk.close()

        for sdk in (lead_sdk, mal_sdk, hon_a_sdk, hon_r_sdk, mal2_sdk):
            sdk.close()

    if verbose:
        print("=== Attack 3: Bad Work & Sleeper Agent ===")
        for e in events:
            extra = f" | agent_status={e['agent_status']}" if "agent_status" in e else ""
            print(f"  - {e['step']}: {e['status']} | score={e['score']}{extra}")
        print("  - Reassigned to HonestAnalyst & HonestReporter -> job_timeout_recovery VERIFIED.")

    return {
        "attack": "bad_work",
        "events": events,
        "quarantined": mal_prof["status"] == "quarantined",
        "recovered_job_verified": r_hon["status"] == "VERIFIED" and r_rep["status"] == "VERIFIED",
    }


if __name__ == "__main__":
    run_attack(verbose=True)
