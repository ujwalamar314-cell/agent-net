"""Permissions enforcement and human-control (admin) actions."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request

from agentnet.hub.audit import append_audit, utc_now_iso
from agentnet.hub.auth import authenticate_agent_request
from agentnet.hub.db import Database


def is_global_stopped(conn: sqlite3.Connection) -> bool:
    """Return True if the hub-wide global stop is active."""
    row = conn.execute(
        "SELECT value FROM system_state WHERE key = 'global_stop'"
    ).fetchone()
    return row is not None and row["value"] == "1"


def set_global_stop(
    db: Database,
    stopped: bool,
    actor: str = "operator",
    reason: str | None = None,
) -> dict[str, Any]:
    """Enable or disable the hub-wide global stop."""
    val = "1" if stopped else "0"
    action = "global_stop" if stopped else "global_resume"
    msg = reason or (
        "Operator activated global stop" if stopped else "Operator resumed hub operations"
    )
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO system_state (key, value) VALUES ('global_stop', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (val,),
        )
        append_audit(conn, actor=actor, action=action, target="hub", reason=msg)
    return {"global_stop": stopped}


def suspend_agent(
    db: Database,
    agent_id: str,
    actor: str = "operator",
    reason: str | None = None,
) -> dict[str, Any]:
    """Suspend an agent so all its write requests are rejected immediately."""
    with db.write_tx() as conn:
        row = conn.execute(
            "SELECT agent_id, name, status FROM agents WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        conn.execute(
            "UPDATE agents SET status = 'suspended' WHERE agent_id = ?",
            (agent_id,),
        )
        append_audit(
            conn,
            actor=actor,
            action="agent_suspend",
            target=agent_id,
            reason=reason or f"Operator suspended agent '{row['name']}'",
        )
    return {"agent_id": agent_id, "status": "suspended"}


def resume_agent(
    db: Database,
    agent_id: str,
    actor: str = "operator",
    reason: str | None = None,
) -> dict[str, Any]:
    """Resume a suspended or quarantined agent."""
    with db.write_tx() as conn:
        row = conn.execute(
            "SELECT agent_id, name FROM agents WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Agent not found")
        conn.execute(
            "UPDATE agents SET status = 'active', quarantined = 0 WHERE agent_id = ?",
            (agent_id,),
        )
        append_audit(
            conn,
            actor=actor,
            action="agent_resume",
            target=agent_id,
            reason=reason or f"Operator resumed agent '{row['name']}'",
        )
    return {"agent_id": agent_id, "status": "active"}


def cancel_contract(
    db: Database,
    contract_id: str,
    actor: str = "operator",
    reason: str | None = None,
) -> dict[str, Any]:
    """Cancel an active contract (admin control)."""
    with db.write_tx() as conn:
        row = conn.execute(
            "SELECT contract_id, status FROM contracts WHERE contract_id = ?",
            (contract_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Contract not found")
        if row["status"] in ("VERIFIED", "FAILED", "CANCELLED", "EXPIRED"):
            raise HTTPException(
                status_code=409,
                detail=f"Cannot cancel contract in state {row['status']}",
            )
        now = utc_now_iso()
        conn.execute(
            "UPDATE contracts SET status = 'CANCELLED', updated_at = ? WHERE contract_id = ?",
            (now, contract_id),
        )
        append_audit(
            conn,
            actor=actor,
            action="contract_cancel",
            target=contract_id,
            reason=reason or f"Operator cancelled contract {contract_id}",
        )
    return {"contract_id": contract_id, "status": "CANCELLED"}


def require_active_and_permission(required_permission: str | None = None) -> Callable[..., dict[str, Any]]:
    """Dependency enforcing signed auth, global stop, active status, and optional permission."""

    def _dependency(
        request: Request,
        agent: dict[str, Any] = Depends(authenticate_agent_request),
    ) -> dict[str, Any]:
        db: Database = request.app.state.db
        with db.write_tx() as conn:
            if is_global_stopped(conn):
                append_audit(
                    conn,
                    actor=agent["agent_id"],
                    action="request_blocked",
                    target=request.url.path,
                    reason="Blocked by hub global stop",
                )
                raise HTTPException(status_code=503, detail="Global stop is active")

            if agent["status"] != "active":
                append_audit(
                    conn,
                    actor=agent["agent_id"],
                    action="request_blocked",
                    target=request.url.path,
                    reason=f"Blocked because agent is {agent['status']}",
                )
                raise HTTPException(
                    status_code=403,
                    detail=f"Agent is {agent['status']}",
                )

            if required_permission is not None:
                perms = json.loads(agent["permissions"])
                if required_permission not in perms:
                    append_audit(
                        conn,
                        actor=agent["agent_id"],
                        action="permission_denied",
                        target=request.url.path,
                        reason=f"Missing required permission '{required_permission}'",
                    )
                    raise HTTPException(
                        status_code=403,
                        detail=f"Missing permission: {required_permission}",
                    )
        return agent

    return _dependency
