"""FastAPI application factory for the AgentNet Hub."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from agentnet.hub import registry
from agentnet.hub.auth import authenticate_agent_request
from agentnet.hub.db import Database


def load_or_create_admin_token(env_path: Path | str = ".env") -> str:
    """Return AGENTNET_ADMIN_TOKEN from env or .env, generating it on first run."""
    env_tok = os.environ.get("AGENTNET_ADMIN_TOKEN")
    if env_tok:
        return env_tok

    path = Path(env_path)
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("AGENTNET_ADMIN_TOKEN="):
                val = line.split("=", 1)[1].strip().strip('"').strip("'")
                if val:
                    return val

    token = secrets.token_urlsafe(32)
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    sep = "\n" if existing and not existing.endswith("\n") else ""
    path.write_text(f"{existing}{sep}AGENTNET_ADMIN_TOKEN={token}\n", encoding="utf-8")
    return token


class OwnerCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    public_key: str = Field(..., min_length=1, max_length=128)


class AgentCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    owner_id: str = Field(..., min_length=1, max_length=64)
    public_key: str = Field(..., min_length=1, max_length=128)
    capabilities: list[str] = Field(default_factory=list, max_length=16)
    permissions: list[str] = Field(default_factory=list, max_length=16)
    owner_signature: str = Field(..., min_length=1, max_length=256)
    agent_signature: str = Field(..., min_length=1, max_length=256)


def create_app(
    db_path: str | Path = "agentnet.db",
    admin_token: str | None = None,
) -> FastAPI:
    """Create and configure the FastAPI hub application."""
    db = Database(db_path)
    db.init_schema()
    resolved_token = admin_token or load_or_create_admin_token()

    app = FastAPI(title="AgentNet Hub", version="0.1.0")
    app.state.db = db
    app.state.admin_token = resolved_token

    def require_admin(x_admin_token: str | None = Header(default=None)) -> str:
        if not x_admin_token or not secrets.compare_digest(x_admin_token, resolved_token):
            raise HTTPException(status_code=403, detail="Invalid or missing admin token")
        return "operator"

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/owners", status_code=201)
    def post_owner(body: OwnerCreateRequest):
        return registry.register_owner(db, body.name, body.public_key)

    @app.get("/owners")
    def get_owners():
        return registry.list_owners(db)

    @app.post("/admin/owners/{owner_id}/verify")
    def post_verify_owner(owner_id: str, admin_actor: str = Depends(require_admin)):
        return registry.verify_owner(db, owner_id, admin_actor=admin_actor)

    @app.post("/agents", status_code=201)
    def post_agent(body: AgentCreateRequest):
        return registry.register_agent(
            db=db,
            name=body.name,
            owner_id=body.owner_id,
            public_key=body.public_key,
            capabilities=body.capabilities,
            permissions=body.permissions,
            owner_signature=body.owner_signature,
            agent_signature=body.agent_signature,
        )

    @app.get("/agents")
    def get_agents():
        return registry.list_agent_profiles(db)

    @app.get("/agents/{agent_id}")
    def get_agent(agent_id: str):
        return registry.get_agent_profile(db, agent_id)

    @app.post("/agents/ping")
    def post_agent_ping(agent: dict = Depends(authenticate_agent_request)):
        return {"ok": True, "agent_id": agent["agent_id"], "name": agent["name"]}

    return app
