"""Reputation scoring, pair decay, whitewashing guard, and quarantine."""

from __future__ import annotations

import sqlite3
from typing import Any

from agentnet.hub.audit import append_audit, utc_now_iso

PRIOR_A = 2.0
PRIOR_B = 2.0
PAIR_DECAY = 0.7
FAILURE_WEIGHT = 3.0
QUARANTINE_THRESHOLD = 3


def score(conn: sqlite3.Connection, agent_id: str) -> float:
    """Compute score = 100 * a / (a + b) from append-only reputation_events."""
    row = conn.execute(
        "SELECT owner_id FROM agents WHERE agent_id = ?", (agent_id,)
    ).fetchone()
    if row is None:
        return 50.0
    owner_id = row["owner_id"]

    own = conn.execute(
        "SELECT COALESCE(SUM(delta_a), 0.0) AS sa, COALESCE(SUM(delta_b), 0.0) AS sb "
        "FROM reputation_events WHERE agent_id = ?",
        (agent_id,),
    ).fetchone()
    sibling = conn.execute(
        "SELECT COALESCE(SUM(delta_b), 0.0) AS sb "
        "FROM reputation_events WHERE owner_id = ? AND agent_id != ?",
        (owner_id, agent_id),
    ).fetchone()

    a = PRIOR_A + float(own["sa"])
    b = PRIOR_B + float(own["sb"]) + 0.5 * float(sibling["sb"])
    return round(100.0 * a / (a + b), 1)


def get_reputation_events(conn: sqlite3.Connection, agent_id: str) -> list[dict[str, Any]]:
    """Return the append-only reputation events for an agent."""
    rows = conn.execute(
        """
        SELECT event_id, contract_id, counterparty_owner_id, event_type,
               delta_a, delta_b, reason, created_at
        FROM reputation_events
        WHERE agent_id = ?
        ORDER BY event_id ASC
        """,
        (agent_id,),
    ).fetchall()
    return [
        {
            "event_id": r["event_id"],
            "contract_id": r["contract_id"],
            "counterparty_owner_id": r["counterparty_owner_id"],
            "event_type": r["event_type"],
            "delta_a": r["delta_a"],
            "delta_b": r["delta_b"],
            "reason": r["reason"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def _is_owner_verified(conn: sqlite3.Connection, owner_id: str) -> bool:
    row = conn.execute(
        "SELECT verified FROM owners WHERE owner_id = ?", (owner_id,)
    ).fetchone()
    return row is not None and bool(row["verified"])


def record_contract_outcome(
    conn: sqlite3.Connection,
    worker_id: str,
    worker_owner_id: str,
    requester_owner_id: str | None,
    contract_id: str,
    passed: bool,
    reason: str,
    is_probe: bool = False,
) -> None:
    """Record a contract verification or timeout outcome in reputation_events."""
    now = utc_now_iso()
    counterparty = requester_owner_id or "operator"

    if passed:
        event_type = "probe_pass" if is_probe else "contract_verified"
        worker_ok = _is_owner_verified(conn, worker_owner_id)
        req_ok = True if requester_owner_id is None else _is_owner_verified(conn, requester_owner_id)
        diff_owner = requester_owner_id != worker_owner_id

        if worker_ok and req_ok and diff_owner:
            k_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM reputation_events
                WHERE owner_id = ? AND counterparty_owner_id = ?
                  AND event_type IN ('contract_verified', 'probe_pass')
                  AND delta_a > 0
                """,
                (worker_owner_id, counterparty),
            ).fetchone()
            k = int(k_row["cnt"]) if k_row is not None else 0
            base = 0.25 if is_probe else 1.0
            delta_a = round(base * (PAIR_DECAY ** k), 6)
            detail_reason = f"{reason} (k={k}, +{delta_a} to a)"
        else:
            delta_a = 0.0
            detail_reason = f"{reason} (no reputation gain: same or unverified owner)"

        conn.execute(
            """
            INSERT INTO reputation_events (
                agent_id, owner_id, counterparty_owner_id, contract_id,
                event_type, delta_a, delta_b, reason, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 0.0, ?, ?)
            """,
            (worker_id, worker_owner_id, counterparty, contract_id, event_type, delta_a, detail_reason, now),
        )
        return

    # Failure or timeout
    event_type = "probe_fail" if is_probe else "contract_failed"
    conn.execute(
        """
        INSERT INTO reputation_events (
            agent_id, owner_id, counterparty_owner_id, contract_id,
            event_type, delta_a, delta_b, reason, created_at
        )
        VALUES (?, ?, ?, ?, ?, 0.0, ?, ?, ?)
        """,
        (worker_id, worker_owner_id, counterparty, contract_id, event_type, FAILURE_WEIGHT, reason, now),
    )

    fail_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM reputation_events
        WHERE agent_id = ? AND event_type IN ('contract_failed', 'probe_fail')
        """,
        (worker_id,),
    ).fetchone()
    fail_count = int(fail_row["cnt"]) if fail_row is not None else 0
    if fail_count >= QUARANTINE_THRESHOLD:
        conn.execute(
            "UPDATE agents SET quarantined = 1 WHERE agent_id = ?", (worker_id,)
        )
        append_audit(
            conn,
            actor="hub",
            action="agent_quarantined",
            target=worker_id,
            reason=f"Quarantined after {fail_count} failures (threshold {QUARANTINE_THRESHOLD})",
        )
