"""FastAPI application factory for the AgentNet Hub."""

from __future__ import annotations

import json
import os
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from agentnet.hub import contracts, control, discovery, probes, registry, reviews
from agentnet.hub.control import require_active_and_permission
from agentnet.hub.db import Database
from agentnet.tasks.generator import generate_sales_csv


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


class DiscoverRequest(BaseModel):
    capability: str = Field(..., min_length=1, max_length=32)
    exclude_ids: list[str] = Field(default_factory=list, max_length=64)


class AdminJobRequest(BaseModel):
    task_type: str = Field(default="clean", max_length=32)
    input: dict[str, Any]
    worker_id: str | None = Field(default=None, max_length=64)
    deadline_seconds: int = Field(default=120, ge=1, le=3600)


class DelegateContractRequest(BaseModel):
    job_id: str = Field(..., min_length=1, max_length=64)
    parent_contract_id: str | None = Field(default=None, max_length=64)
    task_type: str = Field(..., min_length=1, max_length=32)
    input: dict[str, Any] | None = None
    worker_id: str | None = Field(default=None, max_length=64)
    deadline_seconds: int = Field(default=120, ge=1, le=3600)


class SubmitContractRequest(BaseModel):
    output: Any


class ReviewRequest(BaseModel):
    contract_id: str = Field(..., min_length=1, max_length=64)
    rating: int
    comment: str = Field(default="", max_length=512)


class ProbeRequest(BaseModel):
    agent_id: str | None = Field(default=None, max_length=64)
    seed: int | None = None


MAX_REQUEST_BYTES = 131_072


def create_app(
    db_path: str | Path = "agentnet.db",
    admin_token: str | None = None,
    reg_rate_limit: int = 120,
) -> FastAPI:
    """Create and configure the FastAPI hub application."""
    db = Database(db_path)
    db.init_schema()
    resolved_token = admin_token or load_or_create_admin_token()

    app = FastAPI(title="AgentNet Hub", version="0.1.0")
    app.state.db = db
    app.state.admin_token = resolved_token
    reg_hits: dict[str, deque[float]] = defaultdict(deque)

    @app.middleware("http")
    async def enforce_limits(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_REQUEST_BYTES:
            return JSONResponse({"detail": "Payload too large"}, status_code=413)
        body = await request.body()
        if len(body) > MAX_REQUEST_BYTES:
            return JSONResponse({"detail": "Payload too large"}, status_code=413)

        if request.method == "POST" and request.url.path in ("/owners", "/agents"):
            client_ip = request.client.host if request.client else "unknown"
            now = time.monotonic()
            q = reg_hits[client_ip]
            while q and now - q[0] > 60.0:
                q.popleft()
            if len(q) >= reg_rate_limit:
                return JSONResponse(
                    {"detail": "Registration rate limit exceeded"}, status_code=429
                )
            q.append(now)

        return await call_next(request)

    def require_admin(x_admin_token: str | None = Header(default=None)) -> str:
        if not x_admin_token or not secrets.compare_digest(x_admin_token, resolved_token):
            raise HTTPException(status_code=403, detail="Invalid or missing admin token")
        return "operator"

    @app.get("/", response_class=HTMLResponse)
    def dashboard():
        ui_path = Path(__file__).resolve().parent.parent / "ui" / "index.html"
        return HTMLResponse(ui_path.read_text(encoding="utf-8"))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/audit")
    def get_audit(
        limit: int = Query(default=50, ge=1, le=200),
        x_admin_token: str | None = Header(default=None),
    ):
        is_admin = bool(
            x_admin_token and secrets.compare_digest(x_admin_token, resolved_token)
        )
        with db.read_conn() as conn:
            if is_admin:
                rows = conn.execute(
                    "SELECT seq, ts, actor, action, target, reason, details_json "
                    "FROM audit ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT seq, ts, actor, action, target, reason, details_json "
                    "FROM audit WHERE action != 'probe_dispatched' ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out = []
        for r in rows:
            details = json.loads(r["details_json"] or "{}")
            entry = {
                "seq": r["seq"],
                "ts": r["ts"],
                "actor": r["actor"],
                "action": r["action"],
                "target": r["target"],
                "reason": r["reason"],
            }
            if is_admin:
                entry["is_probe"] = bool(details.get("is_probe", False))
            out.append(entry)
        return out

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
    def post_agent_ping(agent: dict = Depends(require_active_and_permission())):
        return {"ok": True, "agent_id": agent["agent_id"], "name": agent["name"]}

    @app.post("/discover")
    def post_discover(
        body: DiscoverRequest,
        agent: dict = Depends(require_active_and_permission("delegate")),
    ):
        return discovery.discover(
            db,
            capability=body.capability,
            caller_id=agent["agent_id"],
            exclude_ids=body.exclude_ids,
        )

    @app.get("/status")
    def get_status():
        with db.read_conn() as conn:
            return {"global_stop": control.is_global_stopped(conn)}

    @app.post("/admin/agents/{agent_id}/suspend")
    def post_suspend_agent(agent_id: str, admin_actor: str = Depends(require_admin)):
        return control.suspend_agent(db, agent_id, actor=admin_actor)

    @app.post("/admin/agents/{agent_id}/resume")
    def post_resume_agent(agent_id: str, admin_actor: str = Depends(require_admin)):
        return control.resume_agent(db, agent_id, actor=admin_actor)

    @app.post("/admin/contracts/{contract_id}/cancel")
    def post_cancel_contract(contract_id: str, admin_actor: str = Depends(require_admin)):
        return control.cancel_contract(db, contract_id, actor=admin_actor)

    @app.post("/admin/stop")
    def post_global_stop(admin_actor: str = Depends(require_admin)):
        return control.set_global_stop(db, True, actor=admin_actor)

    @app.post("/admin/resume")
    def post_global_resume(admin_actor: str = Depends(require_admin)):
        return control.set_global_stop(db, False, actor=admin_actor)

    @app.post("/admin/jobs", status_code=201)
    def post_admin_job(body: AdminJobRequest, admin_actor: str = Depends(require_admin)):
        return contracts.create_contract(
            db,
            requester_id=admin_actor,
            task_type=body.task_type,
            task_input=body.input,
            worker_id=body.worker_id,
            deadline_seconds=body.deadline_seconds,
        )

    @app.post("/admin/jobs/sample", status_code=201)
    def post_sample_job(admin_actor: str = Depends(require_admin)):
        csv_text = generate_sales_csv(seed=42, num_valid=10)
        return contracts.create_contract(
            db,
            requester_id=admin_actor,
            task_type="clean",
            task_input={"csv": csv_text},
        )

    @app.post("/admin/contracts/expire")
    def post_expire_contracts(_admin_actor: str = Depends(require_admin)):
        return {"expired": contracts.expire_overdue_contracts(db)}

    @app.post("/admin/probes", status_code=201)
    def post_admin_probe(
        body: ProbeRequest | None = None,
        admin_actor: str = Depends(require_admin),
    ):
        req = body or ProbeRequest()
        return probes.send_probe(db, agent_id=req.agent_id, seed=req.seed, actor=admin_actor)

    @app.get("/contracts/inbox")
    def get_contracts_inbox(agent: dict = Depends(require_active_and_permission())):
        return contracts.get_inbox(db, agent["agent_id"])

    @app.get("/contracts/{contract_id}")
    def get_contract_detail(contract_id: str):
        return contracts.get_contract(db, contract_id)

    @app.post("/contracts/delegate", status_code=201)
    def post_delegate_contract(
        body: DelegateContractRequest,
        agent: dict = Depends(require_active_and_permission("delegate")),
    ):
        return contracts.create_contract(
            db,
            requester_id=agent["agent_id"],
            task_type=body.task_type,
            task_input=body.input or {},
            job_id=body.job_id,
            parent_contract_id=body.parent_contract_id,
            worker_id=body.worker_id,
            deadline_seconds=body.deadline_seconds,
        )

    @app.post("/contracts/{contract_id}/accept")
    def post_accept_contract(
        contract_id: str,
        agent: dict = Depends(require_active_and_permission()),
    ):
        return contracts.accept_contract(db, contract_id, agent["agent_id"])

    @app.post("/contracts/{contract_id}/submit")
    def post_submit_contract(
        contract_id: str,
        body: SubmitContractRequest,
        agent: dict = Depends(require_active_and_permission()),
    ):
        return contracts.submit_contract(db, contract_id, agent["agent_id"], body.output)

    @app.post("/reviews", status_code=201)
    def post_review(
        body: ReviewRequest,
        agent: dict = Depends(require_active_and_permission("review")),
    ):
        return reviews.submit_review(
            db,
            reviewer_id=agent["agent_id"],
            contract_id=body.contract_id,
            rating=body.rating,
            comment=body.comment,
        )

    @app.get("/reviews/{agent_id}")
    def get_agent_reviews(agent_id: str):
        return reviews.list_reviews_for_agent(db, agent_id)

    return app
