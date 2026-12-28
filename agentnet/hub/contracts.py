"""Contract state machine, delegation, acceptance, submission, and expiry."""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException

from agentnet.hub.audit import append_audit, utc_now_iso
from agentnet.hub.db import Database
from agentnet.hub.discovery import discover_candidates
from agentnet.hub.registry import CAPABILITY_TO_PERMISSION
from agentnet.hub.reputation import record_contract_outcome
from agentnet.tasks.verifiers import validate_task_input, verify_task

MAX_ATTEMPTS = 3
DEFAULT_DEADLINE_SECONDS = 120


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _contract_to_dict(row: sqlite3.Row, include_probe: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "contract_id": row["contract_id"],
        "job_id": row["job_id"],
        "parent_contract_id": row["parent_contract_id"],
        "requester_id": row["requester_id"],
        "worker_id": row["worker_id"],
        "task_type": row["task_type"],
        "input": json.loads(row["input_json"]),
        "status": row["status"],
        "deadline": row["deadline"],
        "attempt": row["attempt"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if include_probe:
        data["is_probe"] = bool(row["is_probe"])
    return data


def _get_owner_for_actor(conn: sqlite3.Connection, actor_id: str) -> str | None:
    if actor_id == "operator":
        return None
    row = conn.execute(
        "SELECT owner_id FROM agents WHERE agent_id = ?", (actor_id,)
    ).fetchone()
    return row["owner_id"] if row else None


def _next_attempt_and_excluded(
    conn: sqlite3.Connection, job_id: str, task_type: str
) -> tuple[int, set[str]]:
    rows = conn.execute(
        "SELECT attempt, worker_id, status FROM contracts WHERE job_id = ? AND task_type = ?",
        (job_id, task_type),
    ).fetchall()
    if not rows:
        return 1, set()
    active_or_done = [r for r in rows if r["status"] in ("OFFERED", "ACCEPTED", "SUBMITTED", "VERIFIED")]
    if active_or_done:
        raise HTTPException(
            status_code=409,
            detail=f"Job {job_id} already has an active or verified '{task_type}' contract",
        )
    max_attempt = max(int(r["attempt"]) for r in rows)
    if max_attempt >= MAX_ATTEMPTS:
        raise HTTPException(
            status_code=409,
            detail=f"Job {job_id} failed: maximum {MAX_ATTEMPTS} attempts reached for '{task_type}'",
        )
    failed_workers = {
        r["worker_id"] for r in rows if r["status"] in ("FAILED", "EXPIRED")
    }
    return max_attempt + 1, failed_workers


def create_contract(
    db: Database,
    requester_id: str,
    task_type: str,
    task_input: dict[str, Any],
    job_id: str | None = None,
    parent_contract_id: str | None = None,
    worker_id: str | None = None,
    deadline_seconds: int = DEFAULT_DEADLINE_SECONDS,
    is_probe: bool = False,
) -> dict[str, Any]:
    """Create a new OFFERED contract, discovering a worker if not explicitly given."""
    if task_type not in CAPABILITY_TO_PERMISSION:
        raise HTTPException(status_code=400, detail=f"Unknown task_type: {task_type}")

    resolved_job_id = job_id or f"job_{secrets.token_hex(8)}"
    contract_id = f"ctr_{secrets.token_hex(8)}"
    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat()
    deadline = (now_dt + timedelta(seconds=deadline_seconds)).isoformat()

    with db.write_tx() as conn:
        if requester_id != "operator":
            req_row = conn.execute(
                """
                SELECT o.verified FROM agents a
                JOIN owners o ON o.owner_id = a.owner_id
                WHERE a.agent_id = ?
                """,
                (requester_id,),
            ).fetchone()
            if req_row is None or not req_row["verified"]:
                raise HTTPException(
                    status_code=403,
                    detail="Only agents with a verified owner can delegate",
                )

        if requester_id != "operator" and task_type in ("analyze", "report"):
            if parent_contract_id is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"Delegated '{task_type}' requires a verified parent_contract_id",
                )
            p_row = conn.execute(
                "SELECT job_id, requester_id, worker_id, task_type, status FROM contracts WHERE contract_id = ?",
                (parent_contract_id,),
            ).fetchone()
            if p_row is None:
                raise HTTPException(status_code=404, detail="Parent contract not found")
            if p_row["status"] != "VERIFIED":
                raise HTTPException(
                    status_code=409,
                    detail="Parent contract must be VERIFIED before delegating",
                )
            if p_row["job_id"] != resolved_job_id:
                raise HTTPException(
                    status_code=400,
                    detail="Parent contract belongs to a different job_id",
                )

            expected_parent_type = "clean" if task_type == "analyze" else "analyze"
            if p_row["task_type"] != expected_parent_type:
                raise HTTPException(
                    status_code=400,
                    detail=f"Delegated '{task_type}' requires a '{expected_parent_type}' parent contract",
                )
            if task_type == "analyze" and p_row["worker_id"] != requester_id:
                raise HTTPException(
                    status_code=403,
                    detail="Requester did not work on the parent 'clean' contract",
                )
            if task_type == "report" and requester_id not in (
                p_row["worker_id"],
                p_row["requester_id"],
            ):
                raise HTTPException(
                    status_code=403,
                    detail="Requester was not involved in the parent 'analyze' contract",
                )

            sub_row = conn.execute(
                "SELECT output_json, passed FROM submissions WHERE contract_id = ?",
                (parent_contract_id,),
            ).fetchone()
            if sub_row is None or not sub_row["passed"]:
                raise HTTPException(status_code=409, detail="Parent submission not verified")
            parent_output = json.loads(sub_row["output_json"])
            if task_type == "analyze":
                task_input = {"rows": parent_output["rows"]}
            else:
                task_input = {"analysis": parent_output}
        elif parent_contract_id is not None:
            p_row = conn.execute(
                "SELECT job_id, task_type, status FROM contracts WHERE contract_id = ?",
                (parent_contract_id,),
            ).fetchone()
            if p_row is None or p_row["status"] != "VERIFIED":
                raise HTTPException(
                    status_code=409,
                    detail="Parent contract must be VERIFIED before delegating",
                )
            if p_row["job_id"] != resolved_job_id:
                raise HTTPException(
                    status_code=400,
                    detail="Parent contract belongs to a different job_id",
                )
            sub_row = conn.execute(
                "SELECT output_json, passed FROM submissions WHERE contract_id = ?",
                (parent_contract_id,),
            ).fetchone()
            if sub_row is None or not sub_row["passed"]:
                raise HTTPException(status_code=409, detail="Parent submission not verified")
            parent_output = json.loads(sub_row["output_json"])
            if task_type == "analyze" and p_row["task_type"] == "clean":
                task_input = {"rows": parent_output["rows"]}
            elif task_type == "report" and p_row["task_type"] == "analyze":
                task_input = {"analysis": parent_output}

        valid_in, in_reason = validate_task_input(task_type, task_input)
        if not valid_in:
            raise HTTPException(status_code=400, detail=in_reason)

        attempt, failed_workers = _next_attempt_and_excluded(
            conn, resolved_job_id, task_type
        )
        caller_exclude = None if requester_id == "operator" else requester_id

        if worker_id is None:
            candidates = discover_candidates(
                conn,
                capability=task_type,
                caller_id=caller_exclude,
                exclude_ids=failed_workers,
            )
            if not candidates:
                append_audit(
                    conn,
                    actor=requester_id,
                    action="contract_failed_no_worker",
                    target=resolved_job_id,
                    reason=f"No eligible worker available for '{task_type}' (attempt {attempt})",
                )
                raise HTTPException(
                    status_code=409,
                    detail=f"No eligible worker available for '{task_type}'",
                )
            chosen_worker_id = candidates[0]["agent_id"]
        else:
            if worker_id == caller_exclude:
                raise HTTPException(status_code=400, detail="Cannot assign contract to self")
            if worker_id in failed_workers:
                raise HTTPException(
                    status_code=409,
                    detail=f"Worker {worker_id} already failed this task on job {resolved_job_id}",
                )
            w_row = conn.execute(
                "SELECT capabilities, permissions, status, quarantined FROM agents WHERE agent_id = ?",
                (worker_id,),
            ).fetchone()
            if w_row is None:
                raise HTTPException(status_code=404, detail="Worker agent not found")
            if w_row["status"] != "active" or w_row["quarantined"]:
                raise HTTPException(status_code=409, detail="Worker agent is not active")
            req_perm = CAPABILITY_TO_PERMISSION[task_type]
            if task_type not in json.loads(w_row["capabilities"]) or req_perm not in json.loads(
                w_row["permissions"]
            ):
                raise HTTPException(status_code=400, detail="Worker lacks capability or permission")
            chosen_worker_id = worker_id

        conn.execute(
            """
            INSERT INTO contracts (
                contract_id, job_id, parent_contract_id, requester_id, worker_id,
                task_type, input_json, status, deadline, attempt, is_probe,
                created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'OFFERED', ?, ?, ?, ?, ?)
            """,
            (
                contract_id,
                resolved_job_id,
                parent_contract_id,
                requester_id,
                chosen_worker_id,
                task_type,
                json.dumps(task_input),
                deadline,
                attempt,
                1 if is_probe else 0,
                now,
                now,
            ),
        )
        append_audit(
            conn,
            actor=requester_id,
            action="contract_offer",
            target=contract_id,
            reason=f"Offered '{task_type}' contract (attempt {attempt}) to {chosen_worker_id} for job {resolved_job_id}",
            details={"job_id": resolved_job_id, "worker_id": chosen_worker_id, "is_probe": is_probe},
        )
        row = conn.execute(
            "SELECT * FROM contracts WHERE contract_id = ?", (contract_id,)
        ).fetchone()
        return _contract_to_dict(row)


def _mark_expired(conn: sqlite3.Connection, row: sqlite3.Row) -> None:
    now = utc_now_iso()
    conn.execute(
        "UPDATE contracts SET status = 'EXPIRED', updated_at = ? WHERE contract_id = ?",
        (now, row["contract_id"]),
    )
    w_owner = _get_owner_for_actor(conn, row["worker_id"]) or ""
    r_owner = _get_owner_for_actor(conn, row["requester_id"])
    record_contract_outcome(
        conn,
        worker_id=row["worker_id"],
        worker_owner_id=w_owner,
        requester_owner_id=r_owner,
        contract_id=row["contract_id"],
        passed=False,
        reason="Contract expired past deadline",
        is_probe=bool(row["is_probe"]),
    )
    append_audit(
        conn,
        actor="hub",
        action="contract_expired",
        target=row["contract_id"],
        reason=f"Contract {row['contract_id']} expired past deadline",
    )


def accept_contract(db: Database, contract_id: str, worker_id: str) -> dict[str, Any]:
    """Accept an OFFERED contract as the assigned worker."""
    expired = False
    with db.write_tx() as conn:
        row = conn.execute(
            "SELECT * FROM contracts WHERE contract_id = ?", (contract_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Contract not found")
        if row["worker_id"] != worker_id:
            raise HTTPException(status_code=403, detail="Only the assigned worker can accept")
        if row["status"] != "OFFERED":
            raise HTTPException(
                status_code=409,
                detail=f"Cannot accept contract in state {row['status']}",
            )
        now_dt = datetime.now(timezone.utc)
        if now_dt > _parse_iso(row["deadline"]):
            _mark_expired(conn, row)
            expired = True
        else:
            req_perm = CAPABILITY_TO_PERMISSION[row["task_type"]]
            w_row = conn.execute(
                "SELECT permissions FROM agents WHERE agent_id = ?", (worker_id,)
            ).fetchone()
            if w_row is None or req_perm not in json.loads(w_row["permissions"]):
                raise HTTPException(status_code=403, detail=f"Missing permission: {req_perm}")

            now = now_dt.isoformat()
            conn.execute(
                "UPDATE contracts SET status = 'ACCEPTED', updated_at = ? WHERE contract_id = ?",
                (now, contract_id),
            )
            append_audit(
                conn,
                actor=worker_id,
                action="contract_accept",
                target=contract_id,
                reason=f"Worker {worker_id} accepted '{row['task_type']}' contract",
            )
            updated = conn.execute(
                "SELECT * FROM contracts WHERE contract_id = ?", (contract_id,)
            ).fetchone()
            result = _contract_to_dict(updated)

    if expired:
        raise HTTPException(status_code=409, detail="Contract deadline has expired")
    return result


def submit_contract(
    db: Database, contract_id: str, worker_id: str, output: Any
) -> dict[str, Any]:
    """Submit work for an ACCEPTED contract; hub verifies and updates state & reputation."""
    expired = False
    unauthorized = False
    with db.write_tx() as conn:
        row = conn.execute(
            "SELECT * FROM contracts WHERE contract_id = ?", (contract_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Contract not found")
        if row["worker_id"] != worker_id:
            # Authenticated attacker tried to submit for another agent's contract: penalise attacker (+3 to b)
            att_row = conn.execute(
                "SELECT owner_id FROM agents WHERE agent_id = ?", (worker_id,)
            ).fetchone()
            if att_row is not None:
                record_contract_outcome(
                    conn,
                    worker_id=worker_id,
                    worker_owner_id=att_row["owner_id"],
                    requester_owner_id=None,
                    contract_id=contract_id,
                    passed=False,
                    reason=f"Unauthorized submit attempt on contract {contract_id} assigned to {row['worker_id']}",
                )
            append_audit(
                conn,
                actor=worker_id,
                action="unauthorized_submit_attempt",
                target=contract_id,
                reason=f"Authenticated agent {worker_id} attempted to submit for {row['worker_id']}'s contract",
            )
            unauthorized = True
        elif row["status"] != "ACCEPTED":
            raise HTTPException(
                status_code=409,
                detail=f"Cannot submit contract in state {row['status']}",
            )
        elif datetime.now(timezone.utc) > _parse_iso(row["deadline"]):
            _mark_expired(conn, row)
            expired = True
        else:
            now_dt = datetime.now(timezone.utc)
            req_perm = CAPABILITY_TO_PERMISSION[row["task_type"]]
            w_row = conn.execute(
                "SELECT permissions, owner_id FROM agents WHERE agent_id = ?", (worker_id,)
            ).fetchone()
            if w_row is None or req_perm not in json.loads(w_row["permissions"]):
                raise HTTPException(status_code=403, detail=f"Missing permission: {req_perm}")

            now = now_dt.isoformat()
            conn.execute(
                "UPDATE contracts SET status = 'SUBMITTED', updated_at = ? WHERE contract_id = ?",
                (now, contract_id),
            )

            task_input = json.loads(row["input_json"])
            passed, reason = verify_task(row["task_type"], task_input, output)
            final_status = "VERIFIED" if passed else "FAILED"

            conn.execute(
                """
                INSERT INTO submissions (submission_id, contract_id, worker_id, output_json, passed, reason, submitted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"sub_{secrets.token_hex(8)}",
                    contract_id,
                    worker_id,
                    json.dumps(output),
                    1 if passed else 0,
                    reason,
                    now,
                ),
            )
            conn.execute(
                "UPDATE contracts SET status = ?, updated_at = ? WHERE contract_id = ?",
                (final_status, now, contract_id),
            )

            r_owner = _get_owner_for_actor(conn, row["requester_id"])
            record_contract_outcome(
                conn,
                worker_id=worker_id,
                worker_owner_id=w_row["owner_id"],
                requester_owner_id=r_owner,
                contract_id=contract_id,
                passed=passed,
                reason=reason,
                is_probe=bool(row["is_probe"]),
            )
            append_audit(
                conn,
                actor=worker_id,
                action="contract_verified" if passed else "contract_failed",
                target=contract_id,
                reason=reason,
                details={"job_id": row["job_id"], "task_type": row["task_type"], "passed": passed},
            )
            updated = conn.execute(
                "SELECT * FROM contracts WHERE contract_id = ?", (contract_id,)
            ).fetchone()
            res = _contract_to_dict(updated)
            res["verification"] = {"passed": passed, "reason": reason}
            res["output"] = output

    if unauthorized:
        raise HTTPException(status_code=403, detail="Only the assigned worker can submit")
    if expired:
        raise HTTPException(status_code=409, detail="Contract deadline has expired")
    return res


def expire_overdue_contracts(db: Database) -> list[str]:
    """Expire any OFFERED or ACCEPTED contracts whose deadline has passed."""
    now_dt = datetime.now(timezone.utc)
    expired_ids: list[str] = []
    with db.write_tx() as conn:
        rows = conn.execute(
            "SELECT * FROM contracts WHERE status IN ('OFFERED', 'ACCEPTED')"
        ).fetchall()
        for row in rows:
            if now_dt > _parse_iso(row["deadline"]):
                _mark_expired(conn, row)
                expired_ids.append(row["contract_id"])
    return expired_ids


def get_inbox(db: Database, worker_id: str) -> list[dict[str, Any]]:
    """Return OFFERED or ACCEPTED contracts assigned to worker_id (without probe flags)."""
    expire_overdue_contracts(db)
    with db.read_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM contracts
            WHERE worker_id = ? AND status IN ('OFFERED', 'ACCEPTED')
            ORDER BY created_at ASC
            """,
            (worker_id,),
        ).fetchall()
        return [_contract_to_dict(r, include_probe=False) for r in rows]


def get_contract(db: Database, contract_id: str) -> dict[str, Any]:
    """Fetch a single contract with its submission if present."""
    expire_overdue_contracts(db)
    with db.read_conn() as conn:
        row = conn.execute(
            "SELECT * FROM contracts WHERE contract_id = ?", (contract_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Contract not found")
        data = _contract_to_dict(row)
        sub = conn.execute(
            "SELECT output_json, passed, reason, submitted_at FROM submissions WHERE contract_id = ?",
            (contract_id,),
        ).fetchone()
        if sub is not None:
            data["submission"] = {
                "output": json.loads(sub["output_json"]),
                "passed": bool(sub["passed"]),
                "reason": sub["reason"],
                "submitted_at": sub["submitted_at"],
            }
        return data
