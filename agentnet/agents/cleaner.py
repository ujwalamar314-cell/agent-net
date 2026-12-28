"""Cleaner lead agent: cleans CSV, discovers Analyst and Reporter, delegates stages."""

from __future__ import annotations

import argparse
import time
from typing import Any

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import load_keypair
from agentnet.tasks.rules import clean_sales_csv


def _delegate_and_wait(
    sdk: AgentClient,
    job_id: str,
    parent_contract_id: str,
    task_type: str,
    task_input: dict[str, Any] | None = None,
    poll_interval: float = 0.2,
    timeout: float = 30.0,
    deadline_seconds: int = 10,
) -> tuple[str, dict[str, Any]]:
    """Discover a worker, delegate a contract, and wait for VERIFIED (retrying up to 3 times)."""
    effective_deadline = min(deadline_seconds, max(1, int(timeout) - 1))
    exclude_ids: list[str] = []
    for _attempt in range(3):
        disc = sdk.post(
            "/discover",
            json_body={"capability": task_type, "exclude_ids": exclude_ids},
        )
        disc.raise_for_status()
        winner = disc.json().get("winner")
        if not winner:
            raise RuntimeError(f"No eligible worker found for '{task_type}'")

        worker_id = winner["agent_id"]
        deleg = sdk.post(
            "/contracts/delegate",
            json_body={
                "job_id": job_id,
                "parent_contract_id": parent_contract_id,
                "task_type": task_type,
                "input": task_input or {},
                "worker_id": worker_id,
                "deadline_seconds": effective_deadline,
            },
        )
        deleg.raise_for_status()
        child_cid = deleg.json()["contract_id"]

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            detail_resp = sdk._client.get(f"/contracts/{child_cid}")
            if detail_resp.status_code == 200:
                detail = detail_resp.json()
                status = detail["status"]
                if status == "VERIFIED":
                    return child_cid, detail["submission"]["output"]
                if status in ("FAILED", "EXPIRED", "CANCELLED"):
                    exclude_ids.append(worker_id)
                    break
            time.sleep(poll_interval)
        else:
            exclude_ids.append(worker_id)

    raise RuntimeError(f"Stage '{task_type}' failed after 3 attempts for job {job_id}")


def handle_clean_and_orchestrate(sdk: AgentClient, contract: dict[str, Any]) -> dict[str, Any]:
    """Clean CSV, submit, and if verified (and not a probe), orchestrate analyze -> report."""
    cid = contract["contract_id"]
    job_id = contract["job_id"]
    cleaned_rows = clean_sales_csv(contract["input"]["csv"])
    output = {"rows": cleaned_rows}

    sub_resp = sdk.post(f"/contracts/{cid}/submit", json_body={"output": output})
    if sub_resp.status_code != 200:
        return output

    sub_data = sub_resp.json()
    if sub_data.get("status") != "VERIFIED":
        return output

    # Only orchestrate downstream stages when this is a full pipeline job
    if contract["input"].get("pipeline", True):
        verified_rows = sub_data["output"]["rows"]
        analyze_cid, analysis = _delegate_and_wait(
            sdk,
            job_id=job_id,
            parent_contract_id=cid,
            task_type="analyze",
            task_input={"rows": verified_rows},
        )
        _delegate_and_wait(
            sdk,
            job_id=job_id,
            parent_contract_id=analyze_cid,
            task_type="report",
            task_input={"analysis": analysis},
        )
    return output


def run_cleaner(
    hub_url: str,
    agent_id: str,
    private_key: str,
    once: bool = False,
    poll_interval: float = 0.2,
) -> None:
    """Poll inbox for clean contracts and orchestrate the 3-agent pipeline."""
    with AgentClient(hub_url, agent_id, private_key) as sdk:
        while True:
            try:
                resp = sdk.get("/contracts/inbox")
                if resp.status_code == 200:
                    for contract in resp.json():
                        if contract["task_type"] != "clean":
                            continue
                        cid = contract["contract_id"]
                        if contract["status"] == "OFFERED":
                            acc = sdk.post(f"/contracts/{cid}/accept")
                            if acc.status_code != 200:
                                continue
                        handle_clean_and_orchestrate(sdk, contract)
                        if once:
                            return
                elif resp.status_code in (403, 503):
                    time.sleep(poll_interval * 2)
                    continue
            except Exception:
                pass
            time.sleep(poll_interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentNet Cleaner Lead Agent")
    parser.add_argument("--hub-url", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    kp = load_keypair(args.key_file)
    run_cleaner(args.hub_url, kp["agent_id"], kp["private_key"], once=args.once)


if __name__ == "__main__":
    main()
