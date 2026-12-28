"""Repeatable three-agent teamwork demo for AgentNet."""

from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import uvicorn

from agentnet.crypto import generate_keypair, save_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.audit import verify_audit_log
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.generator import generate_sales_csv


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_demo(seed: int = 42, verbose: bool = True) -> dict[str, Any]:
    """Start an ephemeral hub, run 3 separate agent processes on a sales CSV job, and print report."""
    with tempfile.TemporaryDirectory(prefix="agentnet_demo_") as tmp:
        tmp_path = Path(tmp)
        port = _free_port()
        token = "demo-admin-token"
        app = create_app(db_path=tmp_path / "demo.db", admin_token=token)
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base_url = f"http://127.0.0.1:{port}"
        try:
            for _ in range(50):
                try:
                    if httpx.get(f"{base_url}/health", timeout=1.0).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.1)

            key_dir = tmp_path / "keys"
            specs = [
                ("OwnerAlice", "CleanerLead", ["clean"], ["work:clean", "delegate"]),
                ("OwnerBob", "AnalystPro", ["analyze"], ["work:analyze"]),
                ("OwnerCarol", "ReporterAce", ["report"], ["work:report"]),
            ]
            agents_meta: dict[str, dict[str, Any]] = {}
            for owner_name, agent_name, caps, perms in specs:
                opriv, opub = generate_keypair()
                owner = httpx.post(
                    f"{base_url}/owners", json={"name": owner_name, "public_key": opub}
                ).json()
                httpx.post(
                    f"{base_url}/admin/owners/{owner['owner_id']}/verify",
                    headers={"X-Admin-Token": token},
                )
                apriv, apub = generate_keypair()
                reg = httpx.post(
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
                ).json()
                kp_path = save_keypair(agent_name.lower(), apriv, apub, directory=key_dir)
                agents_meta[agent_name] = {"profile": reg, "key_file": kp_path}

            rep_before = {
                p["name"]: p["reputation"] for p in httpx.get(f"{base_url}/agents").json()
            }

            csv_text = generate_sales_csv(seed=seed, num_valid=10)
            job_resp = httpx.post(
                f"{base_url}/admin/jobs",
                headers={"X-Admin-Token": token},
                json={"task_type": "clean", "input": {"csv": csv_text}},
            )
            job_resp.raise_for_status()
            job_id = job_resp.json()["job_id"]

            procs = [
                subprocess.Popen(
                    [
                        sys.executable, "-m", "agentnet.agents.cleaner",
                        "--hub-url", base_url,
                        "--key-file", str(agents_meta["CleanerLead"]["key_file"]),
                        "--once",
                    ]
                ),
                subprocess.Popen(
                    [
                        sys.executable, "-m", "agentnet.agents.analyst",
                        "--hub-url", base_url,
                        "--key-file", str(agents_meta["AnalystPro"]["key_file"]),
                        "--once",
                    ]
                ),
                subprocess.Popen(
                    [
                        sys.executable, "-m", "agentnet.agents.reporter",
                        "--hub-url", base_url,
                        "--key-file", str(agents_meta["ReporterAce"]["key_file"]),
                        "--once",
                    ]
                ),
            ]
            for p in procs:
                rc = p.wait(timeout=30)
                if rc != 0:
                    raise RuntimeError(f"Agent process exited with code {rc}")

            profiles_after = httpx.get(f"{base_url}/agents").json()
            rep_after = {p["name"]: p["reputation"] for p in profiles_after}

            with app.state.db.read_conn() as conn:
                contract_rows = conn.execute(
                    """
                    SELECT c.contract_id, c.task_type, c.worker_id, c.status, s.reason, s.output_json
                    FROM contracts c
                    LEFT JOIN submissions s ON s.contract_id = c.contract_id
                    WHERE c.job_id = ?
                    ORDER BY c.created_at ASC
                    """,
                    (job_id,),
                ).fetchall()
                disc_rows = conn.execute(
                    "SELECT target, reason FROM audit WHERE action = 'discover' ORDER BY seq ASC"
                ).fetchall()

            ok_log, log_count, log_msg = verify_audit_log(app.state.db)

            final_report = {}
            contracts_summary = []
            for r in contract_rows:
                contracts_summary.append(
                    {
                        "contract_id": r["contract_id"],
                        "task_type": r["task_type"],
                        "worker_id": r["worker_id"],
                        "status": r["status"],
                        "reason": r["reason"],
                    }
                )
                if r["task_type"] == "report" and r["output_json"]:
                    import json

                    final_report = json.loads(r["output_json"])

            if verbose:
                print("=== AgentNet Three-Agent Demo ===")
                print("\n1. Agent Profiles:")
                for p in profiles_after:
                    print(
                        f"  - {p['name']} ({p['id']}) | owner={p['owner_name']} (verified={p['owner_verified']}) "
                        f"| caps={p['capabilities']} | perms={p['permissions']} | status={p['status']}"
                    )
                print("\n2. Discovery Reasoning:")
                for d in disc_rows:
                    print(f"  - [{d['target']}] {d['reason']}")
                print("\n3. Contracts & Verification:")
                for c in contracts_summary:
                    print(f"  - {c['contract_id']} ({c['task_type']}) -> {c['status']}: {c['reason']}")
                print("\n4. Final Report:")
                print(f"  Summary: {final_report.get('summary', '')}")
                print(f"  Facts:   {final_report.get('facts', {})}")
                print("\n5. Reputation (before -> after):")
                for name in rep_before:
                    print(f"  - {name}: {rep_before[name]:.1f} -> {rep_after[name]:.1f}")
                print(f"\n6. Audit Log Check: {log_msg}")

            return {
                "job_id": job_id,
                "contracts": contracts_summary,
                "report": final_report,
                "reputation_before": rep_before,
                "reputation_after": rep_after,
                "audit_ok": ok_log,
                "audit_count": log_count,
            }
        finally:
            server.should_exit = True
            thread.join(timeout=5)
