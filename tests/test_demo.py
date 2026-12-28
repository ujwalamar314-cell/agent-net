"""Tests for Step 10: End-to-end demo with fixed seed, no network, no API key."""

from __future__ import annotations

from agentnet.demo import run_demo


def test_demo_end_to_end():
    res = run_demo(seed=42, verbose=False)
    assert res["audit_ok"] is True
    assert [c["task_type"] for c in res["contracts"]] == ["clean", "analyze", "report"]
    assert all(c["status"] == "VERIFIED" for c in res["contracts"])
    assert "facts" in res["report"]
    assert "summary" in res["report"]
