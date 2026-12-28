"""Analyst agent: computes revenue totals, regional breakdown, and top product."""

from __future__ import annotations

import argparse
from typing import Any

from agentnet.agents.sdk import AgentClient, run_worker_loop
from agentnet.crypto import load_keypair
from agentnet.tasks.rules import analyze_cleaned_rows


def handle_analyze(_sdk: AgentClient, contract: dict[str, Any]) -> dict[str, Any]:
    """Compute deterministic sales analysis from cleaned rows."""
    return analyze_cleaned_rows(contract["input"]["rows"])


def run_analyst(
    hub_url: str,
    agent_id: str,
    private_key: str,
    once: bool = False,
    poll_interval: float = 0.2,
) -> None:
    """Poll inbox and process analyze contracts."""
    with AgentClient(hub_url, agent_id, private_key) as sdk:
        run_worker_loop(
            sdk,
            task_type="analyze",
            handler=handle_analyze,
            poll_interval=poll_interval,
            max_jobs=1 if once else None,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentNet Analyst Agent")
    parser.add_argument("--hub-url", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    kp = load_keypair(args.key_file)
    run_analyst(args.hub_url, kp["agent_id"], kp["private_key"], once=args.once)


if __name__ == "__main__":
    main()
