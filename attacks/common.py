"""Shared helpers for running attack scripts against an ephemeral live hub."""

from __future__ import annotations

import socket
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import httpx
import uvicorn

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def ephemeral_hub(admin_token: str = "attack-admin") -> Iterator[tuple[str, Any, str]]:
    """Start a real Uvicorn hub on localhost with a fresh temp SQLite DB."""
    with tempfile.TemporaryDirectory(prefix="agentnet_atk_") as tmp:
        port = free_port()
        app = create_app(db_path=Path(tmp) / "hub.db", admin_token=admin_token)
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
            yield base_url, app, admin_token
        finally:
            server.should_exit = True
            thread.join(timeout=5)


def register_owner(
    base_url: str,
    admin_token: str,
    name: str,
    verify: bool = True,
) -> tuple[str, str, str]:
    """Register an owner (and optionally verify via admin). Returns (owner_id, priv, pub)."""
    opriv, opub = generate_keypair()
    resp = httpx.post(f"{base_url}/owners", json={"name": name, "public_key": opub})
    resp.raise_for_status()
    oid = resp.json()["owner_id"]
    if verify:
        v = httpx.post(
            f"{base_url}/admin/owners/{oid}/verify",
            headers={"X-Admin-Token": admin_token},
        )
        v.raise_for_status()
    return oid, opriv, opub


def register_agent(
    base_url: str,
    owner_id: str,
    owner_priv: str,
    name: str,
    capabilities: list[str],
    permissions: list[str],
) -> tuple[dict[str, Any], str, str, AgentClient]:
    """Register an agent with dual signatures and return (profile, priv, pub, sdk)."""
    apriv, apub = generate_keypair()
    resp = httpx.post(
        f"{base_url}/agents",
        json={
            "name": name,
            "owner_id": owner_id,
            "public_key": apub,
            "capabilities": capabilities,
            "permissions": permissions,
            "owner_signature": sign_json(
                owner_priv,
                owner_registration_payload(name, owner_id, apub, capabilities, permissions),
            ),
            "agent_signature": sign_json(
                apriv, agent_proof_payload(name, owner_id, apub)
            ),
        },
    )
    resp.raise_for_status()
    profile = resp.json()
    return profile, apriv, apub, AgentClient(base_url, profile["id"], apriv)


def get_score(base_url: str, agent_id: str) -> float:
    return float(httpx.get(f"{base_url}/agents/{agent_id}").json()["reputation"])
