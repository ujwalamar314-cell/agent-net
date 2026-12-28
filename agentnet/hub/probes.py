"""Mystery-shopper probes: anonymous test jobs indistinguishable from real work."""

from __future__ import annotations

import json
import random
from typing import Any

from fastapi import HTTPException

from agentnet.hub import contracts
from agentnet.hub.audit import append_audit
from agentnet.hub.db import Database
from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import analyze_cleaned_rows, clean_sales_csv


def _build_probe_input(task_type: str, seed: int) -> dict[str, Any]:
    csv_text = generate_sales_csv(seed=seed, num_valid=5)
    if task_type == "clean":
        return {"csv": csv_text}
    cleaned = clean_sales_csv(csv_text)
    if task_type == "analyze":
        return {"rows": cleaned}
    if task_type == "report":
        return {"analysis": analyze_cleaned_rows(cleaned)}
    raise ValueError(f"Unsupported probe task_type: {task_type}")


def send_probe(
    db: Database,
    agent_id: str | None = None,
    seed: int | None = None,
    actor: str = "operator",
) -> dict[str, Any]:
    """Send an anonymous mystery-shopper probe contract to a target or random active agent."""
    with db.read_conn() as conn:
        if agent_id is not None:
            row = conn.execute(
                "SELECT agent_id, capabilities, status, quarantined FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Agent not found")
            if row["status"] != "active" or row["quarantined"]:
                raise HTTPException(status_code=409, detail="Target agent is not active")
        else:
            rows = conn.execute(
                "SELECT agent_id, capabilities FROM agents WHERE status = 'active' AND quarantined = 0"
            ).fetchall()
            if not rows:
                raise HTTPException(status_code=409, detail="No active agents available to probe")
            row = random.choice(rows)

    target_id = row["agent_id"]
    caps = json.loads(row["capabilities"])
    if not caps:
        raise HTTPException(status_code=409, detail="Target agent has no capabilities")
    task_type = caps[0]
    probe_seed = seed if seed is not None else random.randint(1000, 999999)
    task_input = _build_probe_input(task_type, probe_seed)

    ctr = contracts.create_contract(
        db,
        requester_id=actor,
        task_type=task_type,
        task_input=task_input,
        worker_id=target_id,
        is_probe=True,
    )
    with db.write_tx() as conn:
        append_audit(
            conn,
            actor=actor,
            action="probe_dispatched",
            target=target_id,
            reason=f"Mystery shopper probe ({task_type}) sent as {ctr['contract_id']}",
            details={"contract_id": ctr["contract_id"], "is_probe": True},
        )
    return ctr
