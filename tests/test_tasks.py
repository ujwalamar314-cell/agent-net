"""Tests for Step 7: Task generator, cleaning/analysis rules, and strict verifiers."""

from __future__ import annotations

from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import analyze_cleaned_rows, clean_sales_csv
from agentnet.tasks.verifiers import verify_task


def test_clean_analyze_report_valid_outputs_pass():
    csv_text = generate_sales_csv(seed=42, num_valid=10)
    cleaned = clean_sales_csv(csv_text)
    assert len(cleaned) == 10

    ok_c, _ = verify_task("clean", {"csv": csv_text}, {"rows": cleaned})
    assert ok_c is True

    analysis = analyze_cleaned_rows(cleaned)
    ok_a, _ = verify_task("analyze", {"rows": cleaned}, analysis)
    assert ok_a is True

    summary = (
        f"Processed {analysis['row_count']} valid orders with total revenue "
        f"{analysis['total_revenue_cents']} cents. Top product: {analysis['top_product']}."
    )
    ok_r, _ = verify_task(
        "report",
        {"analysis": analysis},
        {"facts": analysis, "summary": summary},
    )
    assert ok_r is True


def test_verifier_rejects_bad_outputs():
    csv_text = generate_sales_csv(seed=7, num_valid=6)
    cleaned = clean_sales_csv(csv_text)
    analysis = analyze_cleaned_rows(cleaned)

    # Empty output
    assert verify_task("clean", {"csv": csv_text}, {})[0] is False
    assert verify_task("analyze", {"rows": cleaned}, {})[0] is False

    # Missing row
    assert verify_task("clean", {"csv": csv_text}, {"rows": cleaned[:-1]})[0] is False

    # Extra field in clean row
    bad_row = {**cleaned[0], "extra": 123}
    assert verify_task("clean", {"csv": csv_text}, {"rows": [bad_row, *cleaned[1:]]})[0] is False

    # Wrong total in analyze
    wrong_analysis = {**analysis, "total_revenue_cents": analysis["total_revenue_cents"] + 1}
    assert verify_task("analyze", {"rows": cleaned}, wrong_analysis)[0] is False

    # Extra field in analyze
    assert verify_task("analyze", {"rows": cleaned}, {**analysis, "extra": "nope"})[0] is False

    # Invented number in report prose
    bad_summary = f"Processed {analysis['row_count']} orders and saved 99999 dollars."
    ok_inv, reason = verify_task(
        "report",
        {"analysis": analysis},
        {"facts": analysis, "summary": bad_summary},
    )
    assert ok_inv is False
    assert "99999" in reason

    # Oversized payload
    huge_summary = "A" * 70_000
    ok_big, _ = verify_task(
        "report",
        {"analysis": analysis},
        {"facts": analysis, "summary": huge_summary},
    )
    assert ok_big is False
