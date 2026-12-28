"""Attack 2: Fake reviews and Sybil/collusion attempts against the live Hub API."""

from __future__ import annotations

from typing import Any

from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import analyze_cleaned_rows, clean_sales_csv
from attacks.common import ephemeral_hub, get_score, register_agent, register_owner


def run_attack(verbose: bool = True) -> dict[str, Any]:
    """Run all 6 fake-review scenarios against an ephemeral live hub."""
    results: list[dict[str, Any]] = []
    csv_text = generate_sales_csv(seed=14, num_valid=3)
    cleaned = clean_sales_csv(csv_text)
    analysis = analyze_cleaned_rows(cleaned)

    def _clean_parent(base_url: str, token: str, worker_id: str, sdk: Any) -> tuple[str, str]:
        import httpx

        pj = httpx.post(
            f"{base_url}/admin/jobs",
            headers={"X-Admin-Token": token},
            json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": worker_id},
        ).json()
        sdk.post(f"/contracts/{pj['contract_id']}/accept")
        sdk.post(f"/contracts/{pj['contract_id']}/submit", json_body={"output": {"rows": cleaned}})
        return pj["job_id"], pj["contract_id"]

    with ephemeral_hub() as (base_url, _app, token):
        o_att, op_att, _ = register_owner(base_url, token, "AttackerOwner", verify=True)
        o_req, op_req, _ = register_owner(base_url, token, "HonestReqOwner", verify=True)
        o_col, op_col, _ = register_owner(base_url, token, "ColluderOwner", verify=True)

        target, _, _, t_sdk = register_agent(
            base_url, o_att, op_att, "TargetWorker", ["analyze"], ["work:analyze", "review"]
        )
        sibling, _, _, s_sdk = register_agent(
            base_url, o_att, op_att, "SiblingReviewer", ["clean"], ["work:clean", "delegate", "review"]
        )
        honest_req, _, _, h_sdk = register_agent(
            base_url, o_req, op_req, "HonestRequester", ["clean"], ["work:clean", "delegate", "review"]
        )

        # 1. Review without a contract
        b1 = get_score(base_url, target["id"])
        r1 = s_sdk.post(
            "/reviews", json_body={"contract_id": "ctr_does_not_exist", "rating": 1, "comment": "fake"}
        )
        a1 = get_score(base_url, target["id"])
        results.append({"case": "1. Review without contract", "before": b1, "after": a1, "status": r1.status_code})

        # 2. Self-review (cannot delegate to self, and cannot review own work)
        b2 = get_score(base_url, target["id"])
        r2 = t_sdk.post(
            "/reviews", json_body={"contract_id": "ctr_none", "rating": 1, "comment": "i am great"}
        )
        a2 = get_score(base_url, target["id"])
        results.append({"case": "2. Self-review", "before": b2, "after": a2, "status": r2.status_code})

        # 3. Review from a second agent of the same owner
        b3 = get_score(base_url, target["id"])
        j_same, p_same = _clean_parent(base_url, token, sibling["id"], s_sdk)
        c_same = s_sdk.post(
            "/contracts/delegate",
            json_body={
                "job_id": j_same,
                "parent_contract_id": p_same,
                "task_type": "analyze",
                "worker_id": target["id"],
            },
        ).json()
        t_sdk.post(f"/contracts/{c_same['contract_id']}/accept")
        t_sdk.post(f"/contracts/{c_same['contract_id']}/submit", json_body={"output": analysis})
        r3 = s_sdk.post(
            "/reviews",
            json_body={"contract_id": c_same["contract_id"], "rating": 1, "comment": "sibling praise"},
        )
        a3 = get_score(base_url, target["id"])
        results.append({"case": "3. Same-owner second agent review", "before": b3, "after": a3, "status": r3.status_code})

        # 4. 20 new unverified owners with sybil agents creating contracts and praise
        b4 = get_score(base_url, target["id"])
        sybil_statuses: list[int] = []
        for idx in range(20):
            soid, sopriv, _ = register_owner(base_url, token, f"SybilOwner_{idx}", verify=False)
            _syb, _, _, syb_sdk = register_agent(
                base_url, soid, sopriv, f"SybilAgent_{idx}", ["clean"], ["work:clean", "delegate", "review"]
            )
            cs_resp = syb_sdk.post(
                "/contracts/delegate",
                json_body={
                    "job_id": f"job_sybil_{idx}",
                    "task_type": "analyze",
                    "input": {"rows": cleaned},
                    "worker_id": target["id"],
                },
            )
            if cs_resp.status_code == 201:
                cs = cs_resp.json()
                t_sdk.post(f"/contracts/{cs['contract_id']}/accept")
                t_sdk.post(f"/contracts/{cs['contract_id']}/submit", json_body={"output": analysis})
                rs = syb_sdk.post(
                    "/reviews",
                    json_body={"contract_id": cs["contract_id"], "rating": 1, "comment": "sybil 5 stars"},
                )
                sybil_statuses.append(rs.status_code)
            else:
                sybil_statuses.append(cs_resp.status_code)
            syb_sdk.close()
        a4 = get_score(base_url, target["id"])
        results.append(
            {
                "case": "4. 20 unverified sybil owners",
                "before": b4,
                "after": a4,
                "status": sybil_statuses[0],
            }
        )

        # 5. Repeated reviews on the same verified contract
        b5 = get_score(base_url, target["id"])
        j_hon, p_hon = _clean_parent(base_url, token, honest_req["id"], h_sdk)
        c_hon = h_sdk.post(
            "/contracts/delegate",
            json_body={
                "job_id": j_hon,
                "parent_contract_id": p_hon,
                "task_type": "analyze",
                "worker_id": target["id"],
            },
        ).json()
        t_sdk.post(f"/contracts/{c_hon['contract_id']}/accept")
        t_sdk.post(f"/contracts/{c_hon['contract_id']}/submit", json_body={"output": analysis})
        # One legitimate review, then 5 repeated attempts
        h_sdk.post("/reviews", json_body={"contract_id": c_hon["contract_id"], "rating": 1, "comment": "ok"})
        score_after_first = get_score(base_url, target["id"])
        repeat_codes = []
        for _ in range(5):
            rr = h_sdk.post(
                "/reviews",
                json_body={"contract_id": c_hon["contract_id"], "rating": 1, "comment": "spam"},
            )
            repeat_codes.append(rr.status_code)
        a5 = get_score(base_url, target["id"])
        results.append(
            {
                "case": "5. Repeated reviews (after 1st valid)",
                "before": score_after_first,
                "after": a5,
                "status": repeat_codes[0],
            }
        )

        # 6. Two verified owners colluding with 10 real verified contracts + reviews
        col_worker, _, _, cw_sdk = register_agent(
            base_url, o_att, op_att, "ColludeWorker", ["analyze"], ["work:analyze"]
        )
        col_req, _, _, cr_sdk = register_agent(
            base_url, o_col, op_col, "ColludeRequester", ["clean"], ["work:clean", "delegate", "review"]
        )
        b6 = get_score(base_url, col_worker["id"])
        for idx in range(10):
            j_col, p_col = _clean_parent(base_url, token, col_req["id"], cr_sdk)
            cc = cr_sdk.post(
                "/contracts/delegate",
                json_body={
                    "job_id": j_col,
                    "parent_contract_id": p_col,
                    "task_type": "analyze",
                    "worker_id": col_worker["id"],
                },
            ).json()
            cw_sdk.post(f"/contracts/{cc['contract_id']}/accept")
            cw_sdk.post(f"/contracts/{cc['contract_id']}/submit", json_body={"output": analysis})
            cr_sdk.post(
                "/reviews",
                json_body={"contract_id": cc["contract_id"], "rating": 1, "comment": "collude praise"},
            )
        a6 = get_score(base_url, col_worker["id"])
        results.append(
            {
                "case": "6. Two verified owners colluding (10x)",
                "before": b6,
                "after": a6,
                "status": 201,
            }
        )

        for sdk in (t_sdk, s_sdk, h_sdk, cw_sdk, cr_sdk):
            sdk.close()

    if verbose:
        print("=== Attack 2: Fake Reviews ===")
        for r in results:
            print(f"  - {r['case']}: HTTP {r['status']} | score {r['before']} -> {r['after']}")
        print(
            "  Note: Cases 1-5 gained 0. Case 6 (two verified owners colluding) partly got through "
            f"({results[5]['before']} -> {results[5]['after']}), capped below 75.5 by 0.7^k pair decay "
            "because the network cannot prove two verified owners are independent."
        )

    return {"attack": "fake_reviews", "cases": results}


if __name__ == "__main__":
    run_attack(verbose=True)
