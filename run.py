"""CLI entry point for AgentNet."""

from __future__ import annotations

import argparse
import subprocess
import sys


def cmd_check(_args: argparse.Namespace) -> int:
    """Run all tests (and demo/attacks once built)."""
    result = subprocess.run([sys.executable, "-m", "pytest", "-q"], check=False)
    return result.returncode


def cmd_demo(_args: argparse.Namespace) -> int:
    """Run the three-agent task demo."""
    from agentnet.demo import run_demo

    result = run_demo(seed=42, verbose=True)
    ok = (
        result["audit_ok"]
        and len(result["contracts"]) == 3
        and all(c["status"] == "VERIFIED" for c in result["contracts"])
    )
    return 0 if ok else 1


def cmd_attack(args: argparse.Namespace) -> int:
    """Run one or all security attack demonstrations."""
    print(f"attack '{args.target}' not built yet")
    return 0


def cmd_serve(_args: argparse.Namespace) -> int:
    """Start the hub, agents, and dashboard."""
    print("not built yet")
    return 0


def cmd_verify_log(args: argparse.Namespace) -> int:
    """Verify the audit hash chain."""
    from pathlib import Path

    from agentnet.hub.audit import verify_audit_log
    from agentnet.hub.db import Database

    db_path = Path(args.db)
    if not db_path.exists():
        print(f"Database not found: {db_path}")
        return 1
    db = Database(db_path)
    ok, count, msg = verify_audit_log(db)
    print(msg)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="run.py", description="AgentNet CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("check", help="Run all tests, demo, and attacks").set_defaults(func=cmd_check)
    sub.add_parser("demo", help="Run three-agent teamwork demo").set_defaults(func=cmd_demo)

    atk = sub.add_parser("attack", help="Run attack simulations")
    atk.add_argument(
        "target",
        choices=["impersonation", "fake_reviews", "bad_work", "all"],
        help="Which attack to run",
    )
    atk.set_defaults(func=cmd_attack)

    sub.add_parser("serve", help="Start hub, agents, and dashboard").set_defaults(func=cmd_serve)
    vlog = sub.add_parser("verify-log", help="Verify the audit hash chain")
    vlog.add_argument("--db", default="agentnet.db", help="Path to SQLite database")
    vlog.set_defaults(func=cmd_verify_log)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
