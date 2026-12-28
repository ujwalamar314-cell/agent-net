"""Tests for Step 2: SQLite schema and hash-chained audit log."""

from __future__ import annotations

import concurrent.futures
from pathlib import Path

from agentnet.hub.audit import log_audit, verify_audit_log
from agentnet.hub.db import Database


def test_schema_tables_exist(tmp_path: Path):
    db = Database(tmp_path / "test.db")
    db.init_schema()
    expected = {
        "owners",
        "agents",
        "contracts",
        "submissions",
        "reviews",
        "reputation_events",
        "nonces",
        "audit",
        "system_state",
    }
    with db.read_conn() as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        tables = {r["name"] for r in rows}
    assert expected.issubset(tables)


def test_audit_tamper_edit_and_delete_fail(tmp_path: Path):
    db = Database(tmp_path / "audit.db")
    db.init_schema()

    for i in range(5):
        log_audit(db, f"actor_{i}", "test_action", f"target_{i}", f"reason {i}")

    ok, count, _msg = verify_audit_log(db)
    assert ok is True
    assert count == 5

    # Edit middle entry
    with db.write_tx() as conn:
        conn.execute("UPDATE audit SET reason = 'tampered' WHERE seq = 3")
    ok, _count, msg = verify_audit_log(db)
    assert ok is False
    assert "Hash mismatch" in msg

    # Restore and delete middle entry
    db2 = Database(tmp_path / "audit2.db")
    db2.init_schema()
    for i in range(5):
        log_audit(db2, f"actor_{i}", "test_action", f"target_{i}", f"reason {i}")
    with db2.write_tx() as conn:
        conn.execute("DELETE FROM audit WHERE seq = 3")
    ok2, _count2, msg2 = verify_audit_log(db2)
    assert ok2 is False
    assert "Sequence gap" in msg2


def test_concurrent_audit_appends_valid_chain(tmp_path: Path):
    db = Database(tmp_path / "concurrent.db")
    db.init_schema()

    def worker(idx: int) -> None:
        for j in range(10):
            log_audit(db, f"worker_{idx}", "ping", "hub", f"iteration {j}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(worker, i) for i in range(6)]
        for f in futures:
            f.result()

    ok, count, msg = verify_audit_log(db)
    assert ok is True, msg
    assert count == 60
