"""Agent discovery and deterministic ranking."""

from __future__ import annotations

import json
import math
import sqlite3
from typing import Any

from fastapi import HTTPException

from agentnet.hub.audit import append_audit
from agentnet.hub.db import Database
from agentnet.hub.registry import CAPABILITY_TO_PERMISSION
from agentnet.hub.reputation import score


def _completed_jobs_count(conn: sqlite3.Connection, agent_id: str) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM contracts WHERE worker_id = ? AND status = 'VERIFIED'",
        (agent_id,),
    ).fetchone()
    return int(row["cnt"]) if row is not None else 0


def discover_candidates(
    conn: sqlite3.Connection,
    capability: str,
    caller_id: str | None = None,
    exclude_ids: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Return eligible active agents for capability, ranked deterministically."""
    required_perm = CAPABILITY_TO_PERMISSION.get(capability)
    if required_perm is None:
        raise HTTPException(status_code=400, detail=f"Unknown capability: {capability}")

    excluded = set(exclude_ids or set())
    if caller_id:
        excluded.add(caller_id)

    rows = conn.execute(
        """
        SELECT a.agent_id, a.name, a.owner_id, a.capabilities, a.permissions,
               a.status, a.quarantined, o.verified AS owner_verified
        FROM agents a
        JOIN owners o ON o.owner_id = a.owner_id
        WHERE a.status = 'active' AND a.quarantined = 0
        """
    ).fetchall()

    candidates: list[dict[str, Any]] = []
    for row in rows:
        aid = row["agent_id"]
        if aid in excluded:
            continue
        caps = json.loads(row["capabilities"])
        perms = json.loads(row["permissions"])
        if capability not in caps or required_perm not in perms:
            continue

        rep = score(conn, aid)
        completed = _completed_jobs_count(conn, aid)
        rank_score = rep + 10.0 / math.sqrt(1.0 + completed)
        candidates.append(
            {
                "agent_id": aid,
                "name": row["name"],
                "owner_id": row["owner_id"],
                "owner_verified": bool(row["owner_verified"]),
                "reputation": rep,
                "completed_jobs": completed,
                "rank_score": round(rank_score, 4),
            }
        )

    candidates.sort(key=lambda c: (-c["rank_score"], c["agent_id"]))
    return candidates


def discover(
    db: Database,
    capability: str,
    caller_id: str,
    exclude_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Discover eligible agents for a capability and audit the ranking decision."""
    with db.write_tx() as conn:
        candidates = discover_candidates(
            conn,
            capability=capability,
            caller_id=caller_id,
            exclude_ids=set(exclude_ids or []),
        )
        winner = candidates[0] if candidates else None
        if winner:
            reason = (
                f"Selected '{winner['name']}' ({winner['agent_id']}) for '{capability}' "
                f"with rank_score={winner['rank_score']} (rep={winner['reputation']}, "
                f"completed={winner['completed_jobs']}) out of {len(candidates)} candidate(s)"
            )
        else:
            reason = f"No eligible agents found for capability '{capability}'"

        append_audit(
            conn,
            actor=caller_id,
            action="discover",
            target=capability,
            reason=reason,
            details={"candidates": candidates, "winner": winner["agent_id"] if winner else None},
        )
        return {
            "capability": capability,
            "candidates": candidates,
            "winner": winner,
            "reason": reason,
        }
