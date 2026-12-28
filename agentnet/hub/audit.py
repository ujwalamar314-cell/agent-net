"""Hash-chained audit log for AgentNet."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from typing import Any

from agentnet.crypto import canonical_json
from agentnet.hub.db import Database

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def compute_entry_hash(prev_hash: str, entry: dict[str, Any]) -> str:
    """Compute SHA-256(prev_hash + canonical_json(entry))."""
    material = prev_hash + canonical_json(entry)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def append_audit(
    conn: sqlite3.Connection,
    actor: str,
    action: str,
    target: str,
    reason: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append an entry to the audit table inside an active write transaction."""
    row = conn.execute(
        "SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if row is None:
        seq = 1
        prev_hash = GENESIS_HASH
    else:
        seq = int(row["seq"]) + 1
        prev_hash = str(row["entry_hash"])

    ts = utc_now_iso()
    details_json = canonical_json(details or {})
    entry = {
        "seq": seq,
        "ts": ts,
        "actor": actor,
        "action": action,
        "target": target,
        "reason": reason,
        "details_json": details_json,
    }
    entry_hash = compute_entry_hash(prev_hash, entry)

    conn.execute(
        """
        INSERT INTO audit (seq, ts, actor, action, target, reason, details_json, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (seq, ts, actor, action, target, reason, details_json, prev_hash, entry_hash),
    )
    return {**entry, "prev_hash": prev_hash, "entry_hash": entry_hash}


def log_audit(
    db: Database,
    actor: str,
    action: str,
    target: str,
    reason: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convenience wrapper that opens a write transaction and appends an audit entry."""
    with db.write_tx() as conn:
        return append_audit(conn, actor, action, target, reason, details)


def verify_audit_log(db: Database) -> tuple[bool, int, str]:
    """Verify the entire audit hash chain. Returns (ok, count, message)."""
    with db.read_conn() as conn:
        rows = conn.execute(
            "SELECT seq, ts, actor, action, target, reason, details_json, prev_hash, entry_hash "
            "FROM audit ORDER BY seq ASC"
        ).fetchall()

    expected_seq = 1
    expected_prev = GENESIS_HASH
    for row in rows:
        seq = int(row["seq"])
        if seq != expected_seq:
            return False, len(rows), f"Sequence gap: expected {expected_seq}, got {seq}"
        if row["prev_hash"] != expected_prev:
            return False, len(rows), f"Broken prev_hash at seq {seq}"

        entry = {
            "seq": seq,
            "ts": row["ts"],
            "actor": row["actor"],
            "action": row["action"],
            "target": row["target"],
            "reason": row["reason"],
            "details_json": row["details_json"],
        }
        expected_hash = compute_entry_hash(row["prev_hash"], entry)
        if row["entry_hash"] != expected_hash:
            return False, len(rows), f"Hash mismatch at seq {seq}"

        expected_seq += 1
        expected_prev = row["entry_hash"]

    return True, len(rows), f"Audit log valid ({len(rows)} entries)"
