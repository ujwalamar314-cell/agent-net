"""Strict hub-side verifiers for clean, analyze, and report tasks."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import date
from typing import Any

from agentnet.tasks.rules import EXPECTED_COLUMNS, analyze_cleaned_rows, clean_sales_csv

MAX_OUTPUT_BYTES = 65_536
MAX_SUMMARY_CHARS = 4_000
CLEAN_ROW_KEYS = frozenset(
    {"order_id", "date", "region", "product", "quantity", "unit_price_cents"}
)
ANALYZE_KEYS = frozenset(
    {"total_revenue_cents", "revenue_by_region", "top_product", "row_count"}
)
REPORT_KEYS = frozenset({"facts", "summary"})


def _check_payload_bounds(output: Any) -> tuple[bool, str]:
    if not isinstance(output, dict) or not output:
        return False, "Output must be a non-empty JSON object"
    try:
        encoded = json.dumps(output, ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        return False, f"Output is not JSON-serializable: {exc}"
    if len(encoded) > MAX_OUTPUT_BYTES:
        return False, f"Output exceeds max size ({len(encoded)} > {MAX_OUTPUT_BYTES} bytes)"
    return True, "ok"


def verify_clean(task_input: dict[str, Any], output: Any) -> tuple[bool, str]:
    """Verify output of a 'clean' task against deterministic CSV cleaning rules."""
    ok, msg = _check_payload_bounds(output)
    if not ok:
        return False, msg

    if set(output.keys()) != {"rows"}:
        return False, f"Invalid keys for clean output: expected {{'rows'}}, got {set(output.keys())}"

    rows = output.get("rows")
    if not isinstance(rows, list):
        return False, "'rows' must be a list"

    for idx, row in enumerate(rows):
        if not isinstance(row, dict) or set(row.keys()) != CLEAN_ROW_KEYS:
            return False, f"Row {idx} has invalid schema or extra/missing fields"

    expected_rows = clean_sales_csv(task_input.get("csv", ""))
    if rows != expected_rows:
        return (
            False,
            f"Cleaned rows do not match expected output (got {len(rows)} rows, expected {len(expected_rows)})",
        )
    return True, f"Verified {len(rows)} cleaned rows"


def verify_analyze(task_input: dict[str, Any], output: Any) -> tuple[bool, str]:
    """Verify output of an 'analyze' task against deterministic analysis rules."""
    ok, msg = _check_payload_bounds(output)
    if not ok:
        return False, msg

    if set(output.keys()) != ANALYZE_KEYS:
        return False, f"Invalid keys for analyze output: got {set(output.keys())}"

    rows = task_input.get("rows")
    if not isinstance(rows, list):
        return False, "Task input missing 'rows' list"

    expected = analyze_cleaned_rows(rows)
    if output != expected:
        return False, f"Analysis mismatch: expected {expected}, got {output}"
    return True, "Verified analysis figures"


def _allowed_fact_numbers(facts: dict[str, Any]) -> set[str]:
    """Collect all numeric representations present in the facts block."""
    allowed: set[str] = set()

    def _add_int(val: int) -> None:
        allowed.add(str(val))
        allowed.add(f"{val / 100:.2f}")
        if val % 100 == 0:
            allowed.add(str(val // 100))

    if isinstance(facts.get("total_revenue_cents"), int):
        _add_int(facts["total_revenue_cents"])
    if isinstance(facts.get("row_count"), int):
        allowed.add(str(facts["row_count"]))
    by_reg = facts.get("revenue_by_region")
    if isinstance(by_reg, dict):
        for val in by_reg.values():
            if isinstance(val, int):
                _add_int(val)
    return allowed


def verify_report(task_input: dict[str, Any], output: Any) -> tuple[bool, str]:
    """Verify output of a 'report' task: exact facts + no invented numbers in summary."""
    ok, msg = _check_payload_bounds(output)
    if not ok:
        return False, msg

    if set(output.keys()) != REPORT_KEYS:
        return False, f"Invalid keys for report output: got {set(output.keys())}"

    facts = output.get("facts")
    summary = output.get("summary")
    if not isinstance(facts, dict) or set(facts.keys()) != ANALYZE_KEYS:
        return False, "Invalid 'facts' schema in report output"

    expected_facts = task_input.get("analysis")
    if expected_facts is None and isinstance(task_input.get("rows"), list):
        expected_facts = analyze_cleaned_rows(task_input["rows"])
    if facts != expected_facts:
        return False, "Report 'facts' block does not match verified analysis"

    if not isinstance(summary, str) or not summary.strip():
        return False, "Report 'summary' must be a non-empty string"
    if len(summary) > MAX_SUMMARY_CHARS:
        return False, f"Report 'summary' exceeds {MAX_SUMMARY_CHARS} characters"

    allowed_nums = _allowed_fact_numbers(facts)
    stripped_summary = summary
    label_tokens = [str(facts.get("top_product", "")), *(str(k) for k in facts.get("revenue_by_region", {}).keys())]
    for label in sorted((t for t in label_tokens if t), key=len, reverse=True):
        stripped_summary = stripped_summary.replace(label, " ")
    found_nums = re.findall(r"\d+(?:\.\d+)?", stripped_summary)
    invented = [n for n in found_nums if n not in allowed_nums]
    if invented:
        return False, f"Summary contains invented number(s) not in facts: {invented}"

    return True, "Verified report facts and grounded summary"


def validate_task_input(task_type: str, task_input: Any) -> tuple[bool, str]:
    """Validate task input schema before creating a contract so requesters cannot pass malformed work."""
    if not isinstance(task_input, dict):
        return False, "Task input must be a JSON object"

    if task_type == "clean":
        csv_text = task_input.get("csv")
        if not isinstance(csv_text, str) or not csv_text.strip():
            return False, "Clean task input requires non-empty 'csv' string"
        try:
            header = next(csv.reader(io.StringIO(csv_text)))
        except StopIteration:
            return False, "Clean task CSV is empty"
        if [h.strip() for h in header] != EXPECTED_COLUMNS:
            return False, f"Invalid CSV header: expected {EXPECTED_COLUMNS}"
        return True, "ok"

    if task_type == "analyze":
        rows = task_input.get("rows")
        if not isinstance(rows, list) or not rows:
            return False, "Analyze task input requires non-empty 'rows' list"
        for idx, row in enumerate(rows):
            if not isinstance(row, dict) or set(row.keys()) != CLEAN_ROW_KEYS:
                return False, f"Analyze input row {idx} has invalid schema"
            if not isinstance(row.get("quantity"), int) or row["quantity"] <= 0:
                return False, f"Analyze input row {idx} has invalid quantity"
            if not isinstance(row.get("unit_price_cents"), int) or row["unit_price_cents"] <= 0:
                return False, f"Analyze input row {idx} has invalid unit_price_cents"
            try:
                date.fromisoformat(str(row.get("date", "")))
            except ValueError:
                return False, f"Analyze input row {idx} has invalid ISO date"
        return True, "ok"

    if task_type == "report":
        analysis = task_input.get("analysis")
        if not isinstance(analysis, dict) or set(analysis.keys()) != ANALYZE_KEYS:
            return False, "Report task input requires valid 'analysis' object"
        if not isinstance(analysis.get("total_revenue_cents"), int) or analysis["total_revenue_cents"] < 0:
            return False, "Invalid total_revenue_cents in analysis"
        if not isinstance(analysis.get("row_count"), int) or analysis["row_count"] < 0:
            return False, "Invalid row_count in analysis"
        if not isinstance(analysis.get("top_product"), str) or not analysis["top_product"]:
            return False, "Invalid top_product in analysis"
        by_reg = analysis.get("revenue_by_region")
        if not isinstance(by_reg, dict) or any(not isinstance(v, int) for v in by_reg.values()):
            return False, "Invalid revenue_by_region in analysis"
        return True, "ok"

    return False, f"Unknown task type: {task_type}"


def verify_task(task_type: str, task_input: dict[str, Any], output: Any) -> tuple[bool, str]:
    """Dispatch verification to the strict verifier for task_type."""
    if task_type == "clean":
        return verify_clean(task_input, output)
    if task_type == "analyze":
        return verify_analyze(task_input, output)
    if task_type == "report":
        return verify_report(task_input, output)
    return False, f"Unknown task type: {task_type}"
