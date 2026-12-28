"""Tests for Step 14: Fake reviews attack."""

from __future__ import annotations

from attacks.fake_reviews import run_attack


def test_fake_reviews_attack_first_five_zero_gain_and_collusion_capped():
    res = run_attack(verbose=False)
    cases = res["cases"]
    assert len(cases) == 6
    for c in cases[:5]:
        assert c["before"] == c["after"], f"Unexpected gain in {c['case']}"

    collusion = cases[5]
    assert collusion["before"] == 50.0
    assert 50.0 < collusion["after"] <= 75.6
