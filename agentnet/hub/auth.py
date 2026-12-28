"""Signed-request authentication dependency for AgentNet Hub."""

from __future__ import annotations

import hashlib
import time
from typing import Any

from fastapi import HTTPException, Request

from agentnet.crypto import verify_bytes
from agentnet.hub.audit import append_audit
from agentnet.hub.db import Database

MAX_CLOCK_SKEW_SECONDS = 60


def build_request_signing_message(
    method: str,
    path: str,
    query: str,
    body: bytes,
    timestamp: str,
    nonce: str,
) -> bytes:
    """Construct the canonical byte string signed by agents for HTTP requests."""
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{query}\n{body_hash}\n{timestamp}\n{nonce}"
    return canonical.encode("utf-8")


async def authenticate_agent_request(request: Request) -> dict[str, Any]:
    """Verify X-Agent-Id, X-Timestamp, X-Nonce, X-Signature and enforce replay protection."""
    db: Database = request.app.state.db
    agent_id = request.headers.get("X-Agent-Id", "").strip()
    ts_raw = request.headers.get("X-Timestamp", "").strip()
    nonce = request.headers.get("X-Nonce", "").strip()
    signature = request.headers.get("X-Signature", "").strip()

    if not agent_id or not ts_raw or not nonce or not signature:
        with db.write_tx() as conn:
            append_audit(
                conn,
                actor="anonymous",
                action="auth_rejected",
                target=agent_id or "unknown",
                reason="Missing authentication headers",
            )
        raise HTTPException(status_code=401, detail="Missing authentication headers")

    if len(nonce) > 128:
        raise HTTPException(status_code=401, detail="Invalid nonce")

    try:
        ts_int = int(ts_raw)
    except ValueError as exc:
        with db.write_tx() as conn:
            append_audit(
                conn,
                actor="anonymous",
                action="auth_rejected",
                target=agent_id,
                reason="Invalid timestamp header",
            )
        raise HTTPException(status_code=401, detail="Invalid timestamp") from exc

    now = int(time.time())
    if abs(now - ts_int) > MAX_CLOCK_SKEW_SECONDS:
        with db.write_tx() as conn:
            append_audit(
                conn,
                actor="anonymous",
                action="auth_rejected",
                target=agent_id,
                reason=f"Stale or future timestamp (skew {abs(now - ts_int)}s > {MAX_CLOCK_SKEW_SECONDS}s)",
            )
        raise HTTPException(status_code=401, detail="Timestamp out of window")

    body = await request.body()
    message = build_request_signing_message(
        method=request.method,
        path=request.url.path,
        query=request.url.query,
        body=body,
        timestamp=ts_raw,
        nonce=nonce,
    )

    with db.write_tx() as conn:
        agent_row = conn.execute(
            "SELECT agent_id, name, owner_id, public_key, permissions, status, quarantined "
            "FROM agents WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if agent_row is None:
            append_audit(
                conn,
                actor="anonymous",
                action="auth_rejected",
                target=agent_id,
                reason="Unknown agent_id in signed request",
            )
            raise HTTPException(status_code=401, detail="Unknown agent")

        if not verify_bytes(agent_row["public_key"], message, signature):
            append_audit(
                conn,
                actor="anonymous",
                action="auth_rejected",
                target=agent_id,
                reason="Invalid request signature (claimed agent not penalised)",
            )
            raise HTTPException(status_code=401, detail="Invalid signature")

        # Nonce check only after signature verification so unauthenticated callers
        # cannot exhaust nonces or frame the agent.
        existing_nonce = conn.execute(
            "SELECT 1 FROM nonces WHERE agent_id = ? AND nonce = ?",
            (agent_id, nonce),
        ).fetchone()
        if existing_nonce is not None:
            append_audit(
                conn,
                actor="anonymous",
                action="auth_rejected",
                target=agent_id,
                reason="Replayed nonce detected",
            )
            raise HTTPException(status_code=401, detail="Reused nonce")

        conn.execute(
            "INSERT INTO nonces (agent_id, nonce, created_at) VALUES (?, ?, ?)",
            (agent_id, nonce, now),
        )
        # Prune expired nonces older than 5 minutes to keep table small.
        conn.execute("DELETE FROM nonces WHERE created_at < ?", (now - 300,))

        return {
            "agent_id": agent_row["agent_id"],
            "name": agent_row["name"],
            "owner_id": agent_row["owner_id"],
            "permissions": agent_row["permissions"],
            "status": "quarantined" if agent_row["quarantined"] else agent_row["status"],
        }
