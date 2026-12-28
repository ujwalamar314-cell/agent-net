"""Peer review submission and reputation weighting for AgentNet."""

from __future__ import annotations

import html
import secrets
from typing import Any

from fastapi import HTTPException

from agentnet.hub.audit import append_audit, utc_now_iso
from agentnet.hub.db import Database
from agentnet.hub.reputation import PAIR_DECAY

REVIEW_BASE_WEIGHT = 0.25
MAX_COMMENT_CHARS = 280


def submit_review(
    db: Database,
    reviewer_id: str,
    contract_id: str,
    rating: int,
    comment: str,
) -> dict[str, Any]:
    """Submit a signed peer review for a completed (VERIFIED or FAILED) contract."""
    if rating not in (1, -1):
        raise HTTPException(status_code=400, detail="Rating must be +1 or -1")

    clean_comment = comment.strip()
    if len(clean_comment) > MAX_COMMENT_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"Comment exceeds {MAX_COMMENT_CHARS} characters",
        )
    escaped_comment = html.escape(clean_comment, quote=True)
    now = utc_now_iso()

    with db.write_tx() as conn:
        ctr = conn.execute(
            "SELECT contract_id, requester_id, worker_id, status FROM contracts WHERE contract_id = ?",
            (contract_id,),
        ).fetchone()
        if ctr is None:
            raise HTTPException(status_code=404, detail="Contract not found")

        if ctr["requester_id"] != reviewer_id:
            raise HTTPException(
                status_code=403,
                detail="Only the contract requester can review this contract",
            )

        if ctr["status"] not in ("VERIFIED", "FAILED"):
            raise HTTPException(
                status_code=409,
                detail=f"Cannot review contract in state {ctr['status']}",
            )

        if ctr["status"] == "FAILED" and rating > 0:
            raise HTTPException(
                status_code=400,
                detail="Reviews on FAILED contracts cannot be positive",
            )

        existing = conn.execute(
            "SELECT 1 FROM reviews WHERE contract_id = ?", (contract_id,)
        ).fetchone()
        if existing is not None:
            raise HTTPException(status_code=409, detail="Contract already reviewed")

        subject_id = ctr["worker_id"]
        if subject_id == reviewer_id:
            raise HTTPException(status_code=400, detail="Cannot review yourself")

        rev_row = conn.execute(
            """
            SELECT a.owner_id, o.verified
            FROM agents a JOIN owners o ON o.owner_id = a.owner_id
            WHERE a.agent_id = ?
            """,
            (reviewer_id,),
        ).fetchone()
        sub_row = conn.execute(
            """
            SELECT a.owner_id, o.verified
            FROM agents a JOIN owners o ON o.owner_id = a.owner_id
            WHERE a.agent_id = ?
            """,
            (subject_id,),
        ).fetchone()

        if rev_row is None or sub_row is None:
            raise HTTPException(status_code=404, detail="Agent or owner not found")
        if not rev_row["verified"] or not sub_row["verified"]:
            raise HTTPException(
                status_code=403,
                detail="Both reviewer and subject must have verified owners",
            )
        if rev_row["owner_id"] == sub_row["owner_id"]:
            raise HTTPException(
                status_code=403,
                detail="Cannot review an agent belonging to the same owner",
            )

        worker_owner = sub_row["owner_id"]
        reviewer_owner = rev_row["owner_id"]
        k_row = conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM reputation_events
            WHERE owner_id = ? AND counterparty_owner_id = ?
              AND event_type IN ('review_positive', 'review_negative')
            """,
            (worker_owner, reviewer_owner),
        ).fetchone()
        k = int(k_row["cnt"]) if k_row is not None else 0
        weight = round(REVIEW_BASE_WEIGHT * (PAIR_DECAY ** k), 6)

        delta_a = weight if rating > 0 else 0.0
        delta_b = weight if rating < 0 else 0.0
        event_type = "review_positive" if rating > 0 else "review_negative"

        review_id = f"rev_{secrets.token_hex(8)}"
        conn.execute(
            """
            INSERT INTO reviews (review_id, contract_id, reviewer_id, subject_id, rating, comment, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (review_id, contract_id, reviewer_id, subject_id, rating, escaped_comment, now),
        )
        conn.execute(
            """
            INSERT INTO reputation_events (
                agent_id, owner_id, counterparty_owner_id, contract_id,
                event_type, delta_a, delta_b, reason, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                subject_id,
                worker_owner,
                reviewer_owner,
                contract_id,
                event_type,
                delta_a,
                delta_b,
                f"Peer review ({'+' if rating > 0 else '-'}1, k={k}, weight={weight})",
                now,
            ),
        )
        append_audit(
            conn,
            actor=reviewer_id,
            action="review_submitted",
            target=subject_id,
            reason=f"Submitted {'positive' if rating > 0 else 'negative'} review on {contract_id} (weight={weight})",
        )
        return {
            "review_id": review_id,
            "contract_id": contract_id,
            "reviewer_id": reviewer_id,
            "subject_id": subject_id,
            "rating": rating,
            "comment": escaped_comment,
            "weight": weight,
            "created_at": now,
        }


def list_reviews_for_agent(db: Database, agent_id: str) -> list[dict[str, Any]]:
    """List reviews received by an agent."""
    with db.read_conn() as conn:
        rows = conn.execute(
            """
            SELECT review_id, contract_id, reviewer_id, subject_id, rating, comment, created_at
            FROM reviews
            WHERE subject_id = ?
            ORDER BY created_at DESC
            """,
            (agent_id,),
        ).fetchall()
    return [dict(r) for r in rows]
