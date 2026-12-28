"""Reporter agent: formats verified analysis into a grounded summary report."""

from __future__ import annotations

import argparse
from typing import Any

from agentnet.agents.sdk import AgentClient, run_worker_loop
from agentnet.crypto import load_keypair


def format_template_summary(facts: dict[str, Any]) -> str:
    """Generate a deterministic, strictly grounded summary from analysis facts."""
    total_dollars = f"{facts['total_revenue_cents'] / 100:.2f}"
    region_parts = [
        f"{reg}: ${cents / 100:.2f}"
        for reg, cents in facts["revenue_by_region"].items()
    ]
    regions_str = ", ".join(region_parts) if region_parts else "none"
    return (
        f"Sales Report: {facts['row_count']} valid orders totaled ${total_dollars}. "
        f"Top product was {facts['top_product']}. "
        f"Regional revenue breakdown: {regions_str}."
    )


def handle_report(_sdk: AgentClient, contract: dict[str, Any]) -> dict[str, Any]:
    """Produce report with exact facts and grounded template summary."""
    facts = contract["input"]["analysis"]
    summary = format_template_summary(facts)
    return {"facts": facts, "summary": summary}


def run_reporter(
    hub_url: str,
    agent_id: str,
    private_key: str,
    once: bool = False,
    poll_interval: float = 0.2,
) -> None:
    """Poll inbox and process report contracts."""
    with AgentClient(hub_url, agent_id, private_key) as sdk:
        run_worker_loop(
            sdk,
            task_type="report",
            handler=handle_report,
            poll_interval=poll_interval,
            max_jobs=1 if once else None,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentNet Reporter Agent")
    parser.add_argument("--hub-url", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    kp = load_keypair(args.key_file)
    run_reporter(args.hub_url, kp["agent_id"], kp["private_key"], once=args.once)


if __name__ == "__main__":
    main()
