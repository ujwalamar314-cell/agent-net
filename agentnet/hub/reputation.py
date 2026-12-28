"""Reputation scoring for AgentNet (fixed 50.0 until Step 11)."""

from __future__ import annotations

import sqlite3


def score(conn: sqlite3.Connection, agent_id: str) -> float:
    """Return an agent's reputation score (fixed 50.0 until Step 11)."""
    _ = (conn, agent_id)
    return 50.0
