"""Owner and agent registration, name normalization, and profile queries."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import unicodedata
from typing import Any

from fastapi import HTTPException

from agentnet.crypto import b64decode, derive_agent_id, verify_json
from agentnet.hub.audit import append_audit, utc_now_iso
from agentnet.hub.db import Database
from agentnet.hub.reputation import get_reputation_events, score

VALID_PERMISSIONS = frozenset(
    {"work:clean", "work:analyze", "work:report", "delegate", "review"}
)

CAPABILITY_TO_PERMISSION = {
    "clean": "work:clean",
    "analyze": "work:analyze",
    "report": "work:report",
}

LOOKALIKE_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        # Cyrillic lowercase lookalikes (after casefold)
        "а": "a",
        "в": "b",
        "е": "e",
        "з": "e",
        "і": "i",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        # Greek lowercase lookalikes
        "α": "a",
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "χ": "x",
    }
)


def normalize_name(name: str) -> str:
    """Normalize an agent name using NFKC, casefold, lookalike mapping, and alnum strip."""
    text = unicodedata.normalize("NFKC", name).casefold()
    text = text.translate(LOOKALIKE_MAP)
    return re.sub(r"[^a-z0-9]", "", text)


def derive_owner_id(public_key_b64: str) -> str:
    """Derive owner_id = 'own_' + first 32 hex chars of SHA-256(raw public key)."""
    pub_bytes = b64decode(public_key_b64)
    if len(pub_bytes) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    digest = hashlib.sha256(pub_bytes).hexdigest()
    return f"own_{digest[:32]}"


def owner_registration_payload(
    name: str,
    owner_id: str,
    public_key: str,
    capabilities: list[str],
    permissions: list[str],
) -> dict[str, Any]:
    """Canonical payload signed by the owner to authorize an agent."""
    return {
        "action": "register_agent",
        "agent_public_key": public_key,
        "capabilities": capabilities,
        "name": name,
        "owner_id": owner_id,
        "permissions": permissions,
    }


def agent_proof_payload(name: str, owner_id: str, public_key: str) -> dict[str, Any]:
    """Canonical payload signed by the agent to prove possession of its private key."""
    return {
        "action": "proof_of_key",
        "agent_public_key": public_key,
        "name": name,
        "owner_id": owner_id,
    }


def register_owner(db: Database, name: str, public_key: str) -> dict[str, Any]:
    """Register a new unverified owner."""
    clean_name = name.strip()
    if not clean_name or len(clean_name) > 64:
        raise HTTPException(status_code=400, detail="Owner name must be 1-64 characters")
    norm_name = normalize_name(clean_name)
    if not norm_name:
        raise HTTPException(status_code=400, detail="Owner name must contain alphanumeric characters")
    try:
        owner_id = derive_owner_id(public_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid public key: {exc}") from exc

    now = utc_now_iso()
    with db.write_tx() as conn:
        existing = conn.execute(
            "SELECT owner_id FROM owners WHERE owner_id = ? OR public_key = ?",
            (owner_id, public_key),
        ).fetchone()
        if existing is not None:
            raise HTTPException(status_code=409, detail="Owner public key already registered")

        if conn.execute(
            "SELECT 1 FROM owners WHERE normalized_name = ?",
            (norm_name,),
        ).fetchone():
            raise HTTPException(status_code=409, detail="Owner name (or lookalike) already exists")

        conn.execute(
            """
            INSERT INTO owners (owner_id, name, normalized_name, public_key, verified, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (owner_id, clean_name, norm_name, public_key, now),
        )
        append_audit(
            conn,
            actor=owner_id,
            action="owner_register",
            target=owner_id,
            reason=f"Owner '{clean_name}' registered (unverified)",
        )
    return {
        "owner_id": owner_id,
        "name": clean_name,
        "public_key": public_key,
        "verified": False,
        "created_at": now,
    }


def verify_owner(db: Database, owner_id: str, admin_actor: str = "operator") -> dict[str, Any]:
    """Mark an owner as verified (admin only)."""
    with db.write_tx() as conn:
        row = conn.execute(
            "SELECT owner_id, name, public_key, verified, created_at FROM owners WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Owner not found")
        conn.execute("UPDATE owners SET verified = 1 WHERE owner_id = ?", (owner_id,))
        append_audit(
            conn,
            actor=admin_actor,
            action="owner_verify",
            target=owner_id,
            reason=f"Operator verified owner '{row['name']}'",
        )
    return {
        "owner_id": row["owner_id"],
        "name": row["name"],
        "public_key": row["public_key"],
        "verified": True,
        "created_at": row["created_at"],
    }


def register_agent(
    db: Database,
    name: str,
    owner_id: str,
    public_key: str,
    capabilities: list[str],
    permissions: list[str],
    owner_signature: str,
    agent_signature: str,
) -> dict[str, Any]:
    """Register a new agent with dual signatures (owner + agent proof of key)."""
    clean_name = name.strip()
    if not clean_name or len(clean_name) > 64:
        raise HTTPException(status_code=400, detail="Agent name must be 1-64 characters")

    norm_name = normalize_name(clean_name)
    if not norm_name:
        raise HTTPException(status_code=400, detail="Agent name must contain alphanumeric characters")

    try:
        agent_id = derive_agent_id(public_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid agent public key: {exc}") from exc

    for perm in permissions:
        if perm not in VALID_PERMISSIONS:
            raise HTTPException(status_code=400, detail=f"Invalid permission: {perm}")

    perm_set = set(permissions)
    for cap in capabilities:
        required_perm = CAPABILITY_TO_PERMISSION.get(cap)
        if required_perm is None:
            raise HTTPException(status_code=400, detail=f"Unknown capability: {cap}")
        if required_perm not in perm_set:
            raise HTTPException(
                status_code=400,
                detail=f"Capability '{cap}' requires permission '{required_perm}'",
            )

    with db.write_tx() as conn:
        owner_row = conn.execute(
            "SELECT owner_id, name, public_key, verified FROM owners WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()
        if owner_row is None:
            raise HTTPException(status_code=404, detail="Owner not found")

        owner_payload = owner_registration_payload(
            clean_name, owner_id, public_key, capabilities, permissions
        )
        if not verify_json(owner_row["public_key"], owner_payload, owner_signature):
            append_audit(
                conn,
                actor="anonymous",
                action="agent_register_rejected",
                target=agent_id,
                reason="Invalid or missing owner signature",
            )
            raise HTTPException(status_code=401, detail="Invalid owner signature")

        proof_payload = agent_proof_payload(clean_name, owner_id, public_key)
        if not verify_json(public_key, proof_payload, agent_signature):
            append_audit(
                conn,
                actor=owner_id,
                action="agent_register_rejected",
                target=agent_id,
                reason="Invalid or missing agent proof-of-key signature",
            )
            raise HTTPException(status_code=401, detail="Invalid agent proof-of-key signature")

        if conn.execute(
            "SELECT 1 FROM agents WHERE agent_id = ? OR public_key = ?",
            (agent_id, public_key),
        ).fetchone():
            raise HTTPException(status_code=409, detail="Agent public key already registered")

        if conn.execute(
            "SELECT 1 FROM agents WHERE normalized_name = ?",
            (norm_name,),
        ).fetchone():
            raise HTTPException(status_code=409, detail="Agent name (or lookalike) already exists")

        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO agents (
                agent_id, name, normalized_name, owner_id, public_key,
                capabilities, permissions, status, quarantined, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 0, ?)
            """,
            (
                agent_id,
                clean_name,
                norm_name,
                owner_id,
                public_key,
                json.dumps(capabilities),
                json.dumps(permissions),
                now,
            ),
        )
        append_audit(
            conn,
            actor=owner_id,
            action="agent_register",
            target=agent_id,
            reason=f"Registered agent '{clean_name}' with capabilities {capabilities}",
        )
        return _build_profile(conn, agent_id)


def _build_profile(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any]:
    row = conn.execute(
        """
        SELECT a.agent_id, a.name, a.owner_id, a.public_key, a.capabilities,
               a.permissions, a.status, a.quarantined, a.created_at,
               o.name AS owner_name, o.verified AS owner_verified
        FROM agents a
        JOIN owners o ON o.owner_id = a.owner_id
        WHERE a.agent_id = ?
        """,
        (agent_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Agent not found")

    effective_status = "quarantined" if row["quarantined"] else row["status"]
    return {
        "id": row["agent_id"],
        "name": row["name"],
        "capabilities": json.loads(row["capabilities"]),
        "owner": row["owner_id"],
        "owner_name": row["owner_name"],
        "owner_verified": bool(row["owner_verified"]),
        "permissions": json.loads(row["permissions"]),
        "status": effective_status,
        "reputation": score(conn, row["agent_id"]),
        "reputation_events": get_reputation_events(conn, row["agent_id"]),
        "public_key": row["public_key"],
        "created_at": row["created_at"],
    }


def get_agent_profile(db: Database, agent_id: str) -> dict[str, Any]:
    """Read a single agent profile."""
    with db.read_conn() as conn:
        return _build_profile(conn, agent_id)


def list_agent_profiles(db: Database) -> list[dict[str, Any]]:
    """List all registered agent profiles."""
    with db.read_conn() as conn:
        rows = conn.execute("SELECT agent_id FROM agents ORDER BY created_at ASC").fetchall()
        return [_build_profile(conn, r["agent_id"]) for r in rows]


def list_owners(db: Database) -> list[dict[str, Any]]:
    """List all registered owners."""
    with db.read_conn() as conn:
        rows = conn.execute(
            "SELECT owner_id, name, public_key, verified, created_at FROM owners ORDER BY created_at ASC"
        ).fetchall()
    return [
        {
            "owner_id": r["owner_id"],
            "name": r["name"],
            "public_key": r["public_key"],
            "verified": bool(r["verified"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]
