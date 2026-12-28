"""Tests for Step 15: Bad work and sleeper-agent attack."""

from __future__ import annotations

from attacks.bad_work import run_attack


def test_bad_work_attack_quarantines_and_recovers():
    res = run_attack(verbose=False)
    assert res["quarantined"] is True
    assert res["recovered_job_verified"] is True
    statuses = [e["status"] for e in res["events"]]
    # Warmup VERIFIED, then 3 FAILED, 1 EXPIRED, 1 bad-requester BLOCKED_AND_SAFE
    assert statuses == ["VERIFIED", "FAILED", "FAILED", "FAILED", "EXPIRED", "BLOCKED_AND_SAFE"]
