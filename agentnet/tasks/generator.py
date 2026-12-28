"""Seeded generator for messy sales CSV data."""

from __future__ import annotations

import csv
import io
import random
from datetime import date, timedelta

REGIONS = ["north", " SOUTH ", "East", "west ", "  North", "south"]
PRODUCTS = [
    ("Widget A", "12.50"),
    (" gadget b ", "25.00"),
    ("Sprocket", "7.25"),
    ("gizmo", "19.99"),
    ("Bolt Pack", "4.50"),
]


def generate_sales_csv(seed: int = 42, num_valid: int = 12) -> str:
    """Generate a deterministic messy sales CSV with deliberate errors."""
    rng = random.Random(seed)
    base_date = date(2026, 10, 1)
    rows: list[list[str]] = [
        ["order_id", "date", "region", "product", "quantity", "unit_price"]
    ]

    valid_rows: list[list[str]] = []
    for i in range(1, num_valid + 1):
        oid = f"ORD-{1000 + i}"
        d = (base_date + timedelta(days=rng.randint(0, 25))).isoformat()
        region = rng.choice(REGIONS)
        prod, price = rng.choice(PRODUCTS)
        qty = str(rng.randint(1, 10))
        valid_rows.append([oid, d, region, prod, qty, price])

    # Deliberate errors interspersed deterministically
    bad_rows = [
        ["ORD-9001", "2026-10-05", "", "Widget A", "2", "12.50"],          # missing region
        ["ORD-9002", "2026-13-45", "North", "Sprocket", "3", "7.25"],      # invalid ISO date
        ["ORD-9003", "2026-10-06", "East", "Gizmo", "-2", "19.99"],        # negative quantity
        ["ORD-9004", "2026-10-07", "West", "Bolt Pack", "abc", "4.50"],    # non-numeric qty
        ["ORD-9005", "2026-10-08", "South", "Widget A", "4", "0"],         # zero unit_price
        ["ORD-9006", "2026-10-09", "North", "Gadget B", "2", "free"],      # non-numeric price
        [valid_rows[0][0], "2026-10-10", "West", "Gizmo", "99", "99.99"],  # duplicate order_id
    ]

    all_data = valid_rows + bad_rows
    # Keep first valid row before its duplicate, shuffle the rest deterministically
    head = all_data[0]
    tail = all_data[1:]
    rng.shuffle(tail)
    rows.append(head)
    rows.extend(tail)

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerows(rows)
    return buf.getvalue()
