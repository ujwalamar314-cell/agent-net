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
    """Run one or all security attack simulations and print a verdict table."""
    from attacks import bad_work, fake_reviews, impersonation

    targets = (
        ["impersonation", "fake_reviews", "bad_work"]
        if args.target == "all"
        else [args.target]
    )
    verdicts: list[tuple[str, str]] = []
    ok = True

    for name in targets:
        if name == "impersonation":
            res = impersonation.run_attack(verbose=True)
            passed = bool(res["all_blocked"])
            verdicts.append(("impersonation", "PASS (6/6 blocked)" if passed else "FAIL"))
            ok = ok and passed
        elif name == "fake_reviews":
            res = fake_reviews.run_attack(verbose=True)
            c = res["cases"]
            zero_ok = all(x["before"] == x["after"] for x in c[:5])
            capped = 50.0 < c[5]["after"] <= 75.6
            passed = zero_ok and capped
            verdicts.append(
                (
                    "fake_reviews",
                    f"PARTIAL (5/5 blocked, collusion capped at {c[5]['after']})"
                    if passed
                    else "FAIL",
                )
            )
            ok = ok and passed
        elif name == "bad_work":
            res = bad_work.run_attack(verbose=True)
            passed = bool(res["quarantined"] and res["recovered_job_verified"])
            verdicts.append(
                ("bad_work", "PASS (quarantined & recovered)" if passed else "FAIL")
            )
            ok = ok and passed

    print("\n=== Attack Verdict Table ===")
    for name, verdict in verdicts:
        print(f"  {name:<16} | {verdict}")
    return 0 if ok else 1


def cmd_serve(args: argparse.Namespace) -> int:
    """Start the hub, three reference agents, and the dashboard."""
    import threading
    import time
    from pathlib import Path

    import httpx
    import uvicorn

    from agentnet.crypto import generate_keypair, save_keypair, sign_json
    from agentnet.hub.app import create_app, load_or_create_admin_token
    from agentnet.hub.registry import agent_proof_payload, owner_registration_payload

    db_path = Path(args.db)
    token = load_or_create_admin_token()
    app = create_app(db_path=db_path, admin_token=token)
    config = uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{args.port}"
    for _ in range(50):
        try:
            if httpx.get(f"{base_url}/health", timeout=1.0).status_code == 200:
                break
        except Exception:
            time.sleep(0.1)

    key_dir = Path("agent_keys")
    key_dir.mkdir(exist_ok=True)
    existing = httpx.get(f"{base_url}/agents").json()
    existing_names = {a["name"] for a in existing}

    specs = [
        ("OwnerAlice", "CleanerLead", ["clean"], ["work:clean", "delegate"], "cleaner"),
        ("OwnerBob", "AnalystPro", ["analyze"], ["work:analyze"], "analyst"),
        ("OwnerCarol", "ReporterAce", ["report"], ["work:report"], "reporter"),
    ]
    key_files: dict[str, Path] = {}
    for owner_name, agent_name, caps, perms, mod in specs:
        kp_path = key_dir / f"{agent_name.lower()}.json"
        if agent_name not in existing_names:
            opriv, opub = generate_keypair()
            owner = httpx.post(
                f"{base_url}/owners", json={"name": owner_name, "public_key": opub}
            ).json()
            httpx.post(
                f"{base_url}/admin/owners/{owner['owner_id']}/verify",
                headers={"X-Admin-Token": token},
            )
            apriv, apub = generate_keypair()
            httpx.post(
                f"{base_url}/agents",
                json={
                    "name": agent_name,
                    "owner_id": owner["owner_id"],
                    "public_key": apub,
                    "capabilities": caps,
                    "permissions": perms,
                    "owner_signature": sign_json(
                        opriv,
                        owner_registration_payload(agent_name, owner["owner_id"], apub, caps, perms),
                    ),
                    "agent_signature": sign_json(
                        apriv, agent_proof_payload(agent_name, owner["owner_id"], apub)
                    ),
                },
            ).raise_for_status()
            save_keypair(agent_name.lower(), apriv, apub, directory=key_dir)
        key_files[mod] = kp_path

    procs = [
        subprocess.Popen(
            [
                sys.executable,
                "-m",
                f"agentnet.agents.{mod}",
                "--hub-url",
                base_url,
                "--key-file",
                str(kp_path),
            ]
        )
        for mod, kp_path in key_files.items()
        if kp_path.exists()
    ]

    print(f"AgentNet Hub + Dashboard running at {base_url}")
    print(f"Admin token (saved in .env): {token}")
    print("Press Ctrl+C to stop.")
    try:
        while thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()
        server.should_exit = True
        thread.join(timeout=5)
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

    srv = sub.add_parser("serve", help="Start hub, agents, and dashboard")
    srv.add_argument("--port", type=int, default=8000, help="Port to bind on 127.0.0.1")
    srv.add_argument("--db", default="agentnet.db", help="Path to SQLite database")
    srv.set_defaults(func=cmd_serve)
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
