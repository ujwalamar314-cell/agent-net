"""Deterministic cleaning and analysis rules for messy sales CSVs.

Written specification:
1. Input CSV must have columns: order_id, date, region, product, quantity, unit_price.
2. Drop any row with missing/empty fields or wrong column count.
3. Drop any row with an invalid ISO-8601 date (YYYY-MM-DD).
4. Drop any row where quantity is not a positive integer (> 0).
5. Drop any row where unit_price is not a positive decimal (> 0).
   Convert unit_price to integer cents/paise: round(Decimal(unit_price) * 100).
6. Keep only the first occurrence of each trimmed order_id.
7. Trim whitespace and title-case `region` and `product`.
8. Analysis computes:
   - total_revenue_cents: sum(quantity * unit_price_cents)
   - revenue_by_region: {region: sum_cents} sorted by region name
   - top_product: product with highest total revenue_cents (ties broken alphabetically)
   - row_count: number of cleaned rows
"""

from __future__ import annotations

import csv
import io
from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any

EXPECTED_COLUMNS = ["order_id", "date", "region", "product", "quantity", "unit_price"]


def clean_sales_csv(csv_text: str) -> list[dict[str, Any]]:
    """Clean a messy sales CSV according to the written rules."""
    reader = csv.reader(io.StringIO(csv_text))
    try:
        header = next(reader)
    except StopIteration:
        return []

    if [h.strip() for h in header] != EXPECTED_COLUMNS:
        return []

    seen_ids: set[str] = set()
    cleaned: list[dict[str, Any]] = []

    for row in reader:
        if len(row) != len(EXPECTED_COLUMNS):
            continue
        order_id, raw_date, raw_region, raw_product, raw_qty, raw_price = [
            col.strip() for col in row
        ]
        if not all([order_id, raw_date, raw_region, raw_product, raw_qty, raw_price]):
            continue

        if order_id in seen_ids:
            continue

        try:
            date.fromisoformat(raw_date)
        except ValueError:
            continue

        try:
            qty = int(raw_qty)
        except ValueError:
            continue
        if qty <= 0:
            continue

        try:
            dec_price = Decimal(raw_price)
        except InvalidOperation:
            continue
        if not dec_price.is_finite() or dec_price <= 0:
            continue

        unit_price_cents = int(
            (dec_price * Decimal("100")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
        )
        if unit_price_cents <= 0:
            continue

        seen_ids.add(order_id)
        cleaned.append(
            {
                "order_id": order_id,
                "date": raw_date,
                "region": raw_region.title(),
                "product": raw_product.title(),
                "quantity": qty,
                "unit_price_cents": unit_price_cents,
            }
        )

    return cleaned


def analyze_cleaned_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute revenue totals, regional breakdown, top product, and row count."""
    total_revenue_cents = 0
    by_region: dict[str, int] = {}
    by_product: dict[str, int] = {}

    for r in rows:
        rev = int(r["quantity"]) * int(r["unit_price_cents"])
        total_revenue_cents += rev
        reg = r["region"]
        prod = r["product"]
        by_region[reg] = by_region.get(reg, 0) + rev
        by_product[prod] = by_product.get(prod, 0) + rev

    top_product = ""
    if by_product:
        top_product = min(by_product.items(), key=lambda kv: (-kv[1], kv[0]))[0]

    sorted_regions = {k: by_region[k] for k in sorted(by_region)}
    return {
        "total_revenue_cents": total_revenue_cents,
        "revenue_by_region": sorted_regions,
        "top_product": top_product,
        "row_count": len(rows),
    }
