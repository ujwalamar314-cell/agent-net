"""Tests for Step 18: Hardening (size limits, rate limiting, and submit race safety)."""

from __future__ import annotations

import concurrent.futures
from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.agents.sdk import AgentClient
from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload
from agentnet.tasks.generator import generate_sales_csv
from agentnet.tasks.rules import clean_sales_csv


def test_oversized_request_rejected_with_413(tmp_path: Path):
    app = create_app(db_path=tmp_path / "hub.db", admin_token="adm")
    client = TestClient(app)
    huge = "A" * 140_000
    resp = client.post("/owners", json={"name": "Big", "public_key": huge})
    assert resp.status_code == 413


def test_registration_rate_limit_enforced(tmp_path: Path):
    app = create_app(db_path=tmp_path / "hub.db", admin_token="adm", reg_rate_limit=3)
    client = TestClient(app)
    statuses = []
    for i in range(5):
        _priv, pub = generate_keypair()
        r = client.post("/owners", json={"name": f"RateOwner{i}", "public_key": pub})
        statuses.append(r.status_code)
    assert statuses[:3] == [201, 201, 201]
    assert statuses[3:] == [429, 429]


def test_concurrent_submit_allows_only_one(tmp_path: Path):
    token = "adm"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    client = TestClient(app)

    opriv, opub = generate_keypair()
    owner = client.post("/owners", json={"name": "RaceOwner", "public_key": opub}).json()
    client.post(f"/admin/owners/{owner['owner_id']}/verify", headers={"X-Admin-Token": token})

    apriv, apub = generate_keypair()
    caps, perms = ["clean"], ["work:clean"]
    agent = client.post(
        "/agents",
        json={
            "name": "RaceAgent",
            "owner_id": owner["owner_id"],
            "public_key": apub,
            "capabilities": caps,
            "permissions": perms,
            "owner_signature": sign_json(
                opriv, owner_registration_payload("RaceAgent", owner["owner_id"], apub, caps, perms)
            ),
            "agent_signature": sign_json(apriv, agent_proof_payload("RaceAgent", owner["owner_id"], apub)),
        },
    ).json()
    sdk = AgentClient("http://testserver", agent["id"], apriv, http_client=client)

    csv_text = generate_sales_csv(seed=88, num_valid=4)
    cleaned = clean_sales_csv(csv_text)
    job = client.post(
        "/admin/jobs",
        headers={"X-Admin-Token": token},
        json={"task_type": "clean", "input": {"csv": csv_text}, "worker_id": agent["id"]},
    ).json()
    cid = job["contract_id"]
    assert sdk.post(f"/contracts/{cid}/accept").status_code == 200

    def do_submit() -> int:
        return sdk.post(f"/contracts/{cid}/submit", json_body={"output": {"rows": cleaned}}).status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        codes = list(pool.map(lambda _: do_submit(), range(4)))

    assert codes.count(200) == 1
    assert codes.count(409) == 3
