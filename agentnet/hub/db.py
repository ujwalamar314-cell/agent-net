"""SQLite database connection and schema management for AgentNet."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS owners (
    owner_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    normalized_name TEXT UNIQUE NOT NULL,
    public_key TEXT UNIQUE NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    normalized_name TEXT UNIQUE NOT NULL,
    owner_id TEXT NOT NULL REFERENCES owners(owner_id),
    public_key TEXT UNIQUE NOT NULL,
    capabilities TEXT NOT NULL,
    permissions TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    quarantined INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contracts (
    contract_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    parent_contract_id TEXT,
    requester_id TEXT NOT NULL,
    worker_id TEXT NOT NULL REFERENCES agents(agent_id),
    task_type TEXT NOT NULL,
    input_json TEXT NOT NULL,
    status TEXT NOT NULL,
    deadline TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 1,
    is_probe INTEGER NOT NULL DEFAULT 0,
    probe_expected_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS submissions (
    submission_id TEXT PRIMARY KEY,
    contract_id TEXT UNIQUE NOT NULL REFERENCES contracts(contract_id),
    worker_id TEXT NOT NULL REFERENCES agents(agent_id),
    output_json TEXT NOT NULL,
    passed INTEGER NOT NULL,
    reason TEXT NOT NULL,
    submitted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reviews (
    review_id TEXT PRIMARY KEY,
    contract_id TEXT UNIQUE NOT NULL REFERENCES contracts(contract_id),
    reviewer_id TEXT NOT NULL REFERENCES agents(agent_id),
    subject_id TEXT NOT NULL REFERENCES agents(agent_id),
    rating INTEGER NOT NULL,
    comment TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reputation_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    owner_id TEXT NOT NULL,
    counterparty_owner_id TEXT,
    contract_id TEXT,
    event_type TEXT NOT NULL,
    delta_a REAL NOT NULL DEFAULT 0.0,
    delta_b REAL NOT NULL DEFAULT 0.0,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nonces (
    agent_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);

CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Database:
    """Thread-safe SQLite wrapper using BEGIN IMMEDIATE transactions for writes."""

    _locks: dict[str, threading.RLock] = {}
    _locks_guard = threading.Lock()

    def __init__(self, db_path: str | Path = "agentnet.db") -> None:
        self.db_path = str(Path(db_path).resolve())
        with self._locks_guard:
            if self.db_path not in self._locks:
                self._locks[self.db_path] = threading.RLock()
            self._lock = self._locks[self.db_path]

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def init_schema(self) -> None:
        """Create all tables if they do not exist and enable WAL mode."""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.executescript(SCHEMA_SQL)
            finally:
                conn.close()

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        """Acquire lock and run a BEGIN IMMEDIATE transaction."""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    @contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        """Open a read connection."""
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()
