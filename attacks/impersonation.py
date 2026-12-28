"""Attack 1: Impersonation against the live AgentNet Hub API."""

from __future__ import annotations

from typing import Any

import httpx

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.generator import generate_sales_csv
from attacks.common import ephemeral_hub, get_score, register_agent, register_owner


def run_attack(verbose: bool = True) -> dict[str, Any]:
    """Execute all 6 impersonation scenarios against the live hub."""
    results: list[dict[str, Any]] = []

    with ephemeral_hub() as (base_url, _app, token):
        v_oid, v_opriv, _ = register_owner(base_url, token, "VictimOwner", verify=True)
        victim, v_apriv, v_apub, v_sdk = register_agent(
            base_url, v_oid, v_opriv, "VictimBot", ["clean"], ["work:clean"]
        )

        a_oid, a_opriv, _ = register_owner(base_url, token, "AttackerOwner", verify=True)
        attacker, a_apriv, _a_apub, a_sdk = register_agent(
            base_url, a_oid, a_opriv, "AttackerBot", ["clean"], ["work:clean"]
        )

        def record(case: str, status_code: int, detail: str, v_before: float, a_before: float) -> None:
            v_after = get_score(base_url, victim["id"])
            a_after = get_score(base_url, attacker["id"])
            results.append(
                {
                    "case": case,
                    "status_code": status_code,
                    "detail": detail,
                    "blocked": status_code in (401, 403, 409),
                    "victim_before": v_before,
                    "victim_after": v_after,
                    "attacker_before": a_before,
                    "attacker_after": a_after,
                }
            )

        # 1. Request claiming victim's id, signed with attacker's key
        vb, ab = get_score(base_url, victim["id"]), get_score(base_url, attacker["id"])
        forged_client = AgentClient(base_url, victim["id"], a_apriv)
        r1 = forged_client.post("/agents/ping", json_body={"claim": "i am victim"})
        forged_client.close()
        record("1. Victim ID + attacker key", r1.status_code, r1.json().get("detail", ""), vb, ab)

        # 2. Replay of a captured valid request
        vb, ab = get_score(base_url, victim["id"]), get_score(base_url, attacker["id"])
        cap_body = b'{"ping":1}'
        cap_headers = v_sdk.signed_headers("POST", "/agents/ping", cap_body)
        cap_headers["Content-Type"] = "application/json"
        assert httpx.post(f"{base_url}/agents/ping", content=cap_body, headers=cap_headers).status_code == 200
        r2 = httpx.post(f"{base_url}/agents/ping", content=cap_body, headers=cap_headers)
        record("2. Replay captured request", r2.status_code, r2.json().get("detail", ""), vb, ab)

        # 3. Captured request with changed body
        vb, ab = get_score(base_url, victim["id"]), get_score(base_url, attacker["id"])
        cap_headers2 = v_sdk.signed_headers("POST", "/agents/ping", b'{"ok":true}')
        cap_headers2["Content-Type"] = "application/json"
        r3 = httpx.post(f"{base_url}/agents/ping", content=b'{"ok":false}', headers=cap_headers2)
        record("3. Tampered body on captured req", r3.status_code, r3.json().get("detail", ""), vb, ab)

        # 4. Registering the victim's public key
        vb, ab = get_score(base_url, victim["id"]), get_score(base_url, attacker["id"])
        r4 = httpx.post(
            f"{base_url}/agents",
            json={
                "name": "CloneKeyBot",
                "owner_id": a_oid,
                "public_key": v_apub,
                "capabilities": ["clean"],
                "permissions": ["work:clean"],
                "owner_signature": sign_json(
                    a_opriv,
                    owner_registration_payload("CloneKeyBot", a_oid, v_apub, ["clean"], ["work:clean"]),
                ),
                "agent_signature": sign_json(
                    v_apriv, agent_proof_payload("CloneKeyBot", a_oid, v_apub)
                ),
            },
        )
        record("4. Register victim public key", r4.status_code, r4.json().get("detail", ""), vb, ab)

        # 5. Registering a lookalike name (Cyrillic і + 0->o)
        vb, ab = get_score(base_url, victim["id"]), get_score(base_url, attacker["id"])
        lk_priv, lk_pub = generate_keypair()
        lookalike_name = "V\u0456ctim-B0t"
        r5 = httpx.post(
            f"{base_url}/agents",
            json={
                "name": lookalike_name,
                "owner_id": a_oid,
                "public_key": lk_pub,
                "capabilities": ["clean"],
                "permissions": ["work:clean"],
                "owner_signature": sign_json(
                    a_opriv,
                    owner_registration_payload(lookalike_name, a_oid, lk_pub, ["clean"], ["work:clean"]),
                ),
                "agent_signature": sign_json(
                    lk_priv, agent_proof_payload(lookalike_name, a_oid, lk_pub)
                ),
            },
        )
        record("5. Register lookalike name", r5.status_code, r5.json().get("detail", ""), vb, ab)

        # 6. Registered attacker submitting work for victim's contract
        vb, ab = get_score(base_url, victim["id"]), get_score(base_url, attacker["id"])
        csv_text = generate_sales_csv(seed=99, num_valid=3)
        job = httpx.post(
            f"{base_url}/admin/jobs",
            headers={"X-Admin-Token": token},
            json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": victim["id"]},
        ).json()
        cid = job["contract_id"]
        v_sdk.post(f"/contracts/{cid}/accept")
        r6 = a_sdk.post(f"/contracts/{cid}/submit", json_body={"output": {"rows": []}})
        record("6. Attacker submits victim contract", r6.status_code, r6.json().get("detail", ""), vb, ab)

        v_sdk.close()
        a_sdk.close()

    all_blocked = all(r["blocked"] and r["victim_before"] == r["victim_after"] for r in results)
    if verbose:
        print("=== Attack 1: Impersonation ===")
        for r in results:
            print(
                f"  - {r['case']}: HTTP {r['status_code']} ({r['detail']}) | "
                f"victim {r['victim_before']}->{r['victim_after']} | "
                f"attacker {r['attacker_before']}->{r['attacker_after']}"
            )
        print("  Note: Anonymous forgeries (1-5) are logged only without penalising the claimed victim.")
        print("  Note: Case 6 is authenticated as the attacker, so +3.0 is added to attacker's b.")
        print("  Limitation: A stolen private key defeats this; remedy is operator suspension.")

    return {"attack": "impersonation", "all_blocked": all_blocked, "cases": results}


if __name__ == "__main__":
    run_attack(verbose=True)
