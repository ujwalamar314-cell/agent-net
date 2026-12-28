"""Tests for Step 9: Three separate agent processes completing one job."""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import uvicorn

from agentnet.crypto import generate_keypair, save_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.generator import generate_sales_csv


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_three_separate_agent_processes_complete_job(tmp_path: Path):
    port = _free_port()
    token = "demo-adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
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
        agents = {}
        specs = [
            ("Alice", "CleanerBot", ["clean"], ["work:clean", "delegate"]),
            ("Bob", "AnalystBot", ["analyze"], ["work:analyze"]),
            ("Carol", "ReporterBot", ["report"], ["work:report"]),
        ]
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
                        opriv, owner_registration_payload(agent_name, owner["owner_id"], apub, caps, perms)
                    ),
                    "agent_signature": sign_json(
                        apriv, agent_proof_payload(agent_name, owner["owner_id"], apub)
                    ),
                },
            ).json()
            kp_path = save_keypair(agent_name.lower(), apriv, apub, directory=key_dir)
            agents[agent_name] = (reg["id"], kp_path)

        csv_text = generate_sales_csv(seed=42, num_valid=8)
        job_resp = httpx.post(
            f"{base_url}/admin/jobs",
            headers={"X-Admin-Token": token},
            json={"task_type": "clean", "input": {"csv": csv_text}},
        )
        assert job_resp.status_code == 201
        job_id = job_resp.json()["job_id"]

        procs = [
            subprocess.Popen(
                [sys.executable, "-m", "agentnet.agents.cleaner", "--hub-url", base_url, "--key-file", str(agents["CleanerBot"][1]), "--once"]
            ),
            subprocess.Popen(
                [sys.executable, "-m", "agentnet.agents.analyst", "--hub-url", base_url, "--key-file", str(agents["AnalystBot"][1]), "--once"]
            ),
            subprocess.Popen(
                [sys.executable, "-m", "agentnet.agents.reporter", "--hub-url", base_url, "--key-file", str(agents["ReporterBot"][1]), "--once"]
            ),
        ]
        for p in procs:
            assert p.wait(timeout=30) == 0

        with app.state.db.read_conn() as conn:
            rows = conn.execute(
                "SELECT task_type, status FROM contracts WHERE job_id = ? ORDER BY created_at ASC",
                (job_id,),
            ).fetchall()
        assert [(r["task_type"], r["status"]) for r in rows] == [
            ("clean", "VERIFIED"),
            ("analyze", "VERIFIED"),
            ("report", "VERIFIED"),
        ]
    finally:
        server.should_exit = True
        thread.join(timeout=5)
