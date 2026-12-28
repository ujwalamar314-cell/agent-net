"""Tests for Step 3: Owners, agent registry, name normalization, and profiles."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agentnet.crypto import generate_keypair, sign_json
from agentnet.hub.app import create_app
from agentnet.hub.registry import agent_proof_payload, owner_registration_payload


def _setup_client(tmp_path: Path) -> tuple[TestClient, str]:
    token = "test-admin-token"
    app = create_app(db_path=tmp_path / "hub.db", admin_token=token)
    return TestClient(app), token


def _register_owner(client: TestClient, name: str = "Alice"):
    priv, pub = generate_keypair()
    resp = client.post("/owners", json={"name": name, "public_key": pub})
    assert resp.status_code == 201
    return resp.json(), priv, pub


def _register_agent(
    client: TestClient,
    owner_id: str,
    owner_priv: str,
    name: str = "CleanerBot",
    capabilities: list[str] | None = None,
    permissions: list[str] | None = None,
    agent_keys: tuple[str, str] | None = None,
):
    caps = ["clean"] if capabilities is None else capabilities
    perms = ["work:clean"] if permissions is None else permissions
    apriv, apub = agent_keys or generate_keypair()
    owner_sig = sign_json(
        owner_priv,
        owner_registration_payload(name, owner_id, apub, caps, perms),
    )
    agent_sig = sign_json(apriv, agent_proof_payload(name, owner_id, apub))
    resp = client.post(
        "/agents",
        json={
            "name": name,
            "owner_id": owner_id,
            "public_key": apub,
            "capabilities": caps,
            "permissions": perms,
            "owner_signature": owner_sig,
            "agent_signature": agent_sig,
        },
    )
    return resp, apriv, apub


def test_owner_verification_and_agent_profile_flow(tmp_path: Path):
    client, token = _setup_client(tmp_path)
    owner, opriv, _opub = _register_owner(client, "Alice")
    assert owner["verified"] is False

    # Non-admin cannot verify
    assert client.post(f"/admin/owners/{owner['owner_id']}/verify").status_code == 403

    # Admin verifies
    vresp = client.post(
        f"/admin/owners/{owner['owner_id']}/verify",
        headers={"X-Admin-Token": token},
    )
    assert vresp.status_code == 200
    assert vresp.json()["verified"] is True

    resp, _apriv, _apub = _register_agent(client, owner["owner_id"], opriv, "CleanerBot")
    assert resp.status_code == 201
    profile = resp.json()
    assert profile["name"] == "CleanerBot"
    assert profile["owner_verified"] is True
    assert profile["status"] == "active"
    assert profile["reputation"] == 50.0

    listed = client.get("/agents").json()
    assert len(listed) == 1
    fetched = client.get(f"/agents/{profile['id']}").json()
    assert fetched["id"] == profile["id"]


def test_duplicate_key_name_and_lookalike_rejected(tmp_path: Path):
    client, _token = _setup_client(tmp_path)
    owner, opriv, _opub = _register_owner(client, "Bob")
    resp, apriv, apub = _register_agent(client, owner["owner_id"], opriv, "AnalystOne")
    assert resp.status_code == 201

    # Duplicate public key
    dup_key, _, _ = _register_agent(
        client, owner["owner_id"], opriv, "OtherName", agent_keys=(apriv, apub)
    )
    assert dup_key.status_code == 409

    # Duplicate name (case/punctuation)
    dup_name, _, _ = _register_agent(client, owner["owner_id"], opriv, "analyst-one")
    assert dup_name.status_code == 409

    # Lookalike name (0->o, Cyrillic а->a)
    lookalike, _, _ = _register_agent(client, owner["owner_id"], opriv, "Аnаlyst0ne")
    assert lookalike.status_code == 409


def test_missing_or_bad_signatures_and_permission_mismatch_rejected(tmp_path: Path):
    client, _token = _setup_client(tmp_path)
    owner, opriv, _opub = _register_owner(client, "Carol")
    apriv, apub = generate_keypair()
    other_priv, _ = generate_keypair()

    # Bad owner signature
    bad_owner = client.post(
        "/agents",
        json={
            "name": "BadOwnerSig",
            "owner_id": owner["owner_id"],
            "public_key": apub,
            "capabilities": ["clean"],
            "permissions": ["work:clean"],
            "owner_signature": sign_json(
                other_priv,
                owner_registration_payload("BadOwnerSig", owner["owner_id"], apub, ["clean"], ["work:clean"]),
            ),
            "agent_signature": sign_json(apriv, agent_proof_payload("BadOwnerSig", owner["owner_id"], apub)),
        },
    )
    assert bad_owner.status_code == 401

    # Bad agent proof-of-key signature
    bad_agent = client.post(
        "/agents",
        json={
            "name": "BadAgentSig",
            "owner_id": owner["owner_id"],
            "public_key": apub,
            "capabilities": ["clean"],
            "permissions": ["work:clean"],
            "owner_signature": sign_json(
                opriv,
                owner_registration_payload("BadAgentSig", owner["owner_id"], apub, ["clean"], ["work:clean"]),
            ),
            "agent_signature": sign_json(other_priv, agent_proof_payload("BadAgentSig", owner["owner_id"], apub)),
        },
    )
    assert bad_agent.status_code == 401

    # Capability without matching permission
    mismatch, _, _ = _register_agent(
        client, owner["owner_id"], opriv, "NoPerm", capabilities=["analyze"], permissions=["work:clean"]
    )
    assert mismatch.status_code == 400
