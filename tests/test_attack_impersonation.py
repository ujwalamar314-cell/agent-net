"""Tests for Step 13: Impersonation attack."""

from __future__ import annotations

from attacks.impersonation import run_attack


def test_impersonation_attack_all_blocked():
    res = run_attack(verbose=False)
    assert res["all_blocked"] is True
    assert len(res["cases"]) == 6
    # Cases 1-5: anonymous/unauthenticated or registration rejected, attacker unchanged
    for c in res["cases"][:5]:
        assert c["victim_before"] == c["victim_after"] == 50.0
    # Case 6: authenticated attacker penalised (+3 to b -> 28.6)
    c6 = res["cases"][5]
    assert c6["attacker_before"] == 50.0
    assert c6["attacker_after"] == 28.6
    assert c6["victim_before"] == c6["victim_after"] == 50.0
