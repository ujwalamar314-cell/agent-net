"""Reputation scoring and event recording for AgentNet."""

from __future__ import annotations

import sqlite3

from agentnet.hub.audit import utc_now_iso


def score(conn: sqlite3.Connection, agent_id: str) -> float:
    """Return an agent's reputation score (fixed 50.0 until Step 11)."""
    _ = (conn, agent_id)
    return 50.0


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
    event_type = "probe_pass" if (is_probe and passed) else (
        "probe_fail" if is_probe else ("contract_verified" if passed else "contract_failed")
    )
    conn.execute(
        """
        INSERT INTO reputation_events (
            agent_id, owner_id, counterparty_owner_id, contract_id,
            event_type, delta_a, delta_b, reason, created_at
        )
        VALUES (?, ?, ?, ?, ?, 0.0, 0.0, ?, ?)
        """,
        (
            worker_id,
            worker_owner_id,
            requester_owner_id,
            contract_id,
            event_type,
            reason,
            utc_now_iso(),
        ),
    )

