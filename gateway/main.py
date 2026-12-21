"""FastAPI application entrypoint for Agent Firewall."""

from __future__ import annotations

import logging
from contextlib import ExitStack, asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.checkpoint.sqlite import SqliteSaver
from sqlalchemy import text

from engine.graph import GraphDeps, build_graph
from engine.risk import build_risk_judge
from engine.timeutil import utcnow
from executor.mock_tools import build_default_executor
from gateway.auth import (
    AUDIT_ROLES,
    POLICY_ROLES,
    Principal,
    get_principal,
    require_agent,
    require_operator,
)
from gateway.config import Settings
from gateway.db import create_db_engine, create_session_factory, init_db
from gateway.errors import install_error_handlers
from gateway.schemas import (
    ApprovalDecisionRequest,
    ApprovalListResponse,
    ApprovalView,
    PolicyListResponse,
    PolicyPublishRequest,
    PolicySimulateRequest,
    PolicyView,
    SimulationResponse,
    ToolCallListResponse,
    ToolCallRequest,
    ToolCallResponse,
    VerifyAuditResponse,
)
from gateway.security import Encryptor
from gateway.service import FirewallService
from gateway.usage import DatabaseUsageProvider

logger = logging.getLogger(__name__)
API_VERSION = "0.1.0"


def _normalize_postgres_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://").replace(
        "postgres://", "postgresql://"
    )


def _open_checkpointer(settings: Settings, stack: ExitStack) -> Any:
    backend = settings.checkpoint_backend
    if backend == "memory":
        return InMemorySaver()
    if backend == "sqlite":
        path = Path(settings.checkpoint_sqlite_path).expanduser().resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        return stack.enter_context(SqliteSaver.from_conn_string(str(path)))
    if backend == "postgres":
        url = settings.checkpoint_postgres_url or settings.database_url
        saver = stack.enter_context(PostgresSaver.from_conn_string(_normalize_postgres_url(url)))
        saver.setup()
        return saver
    raise ValueError(f"Unsupported checkpoint backend: {backend}")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine = create_db_engine(settings.database_url)
        init_db(engine)
        session_factory = create_session_factory(engine)
        stack = ExitStack()
        executor = None
        try:
            encryptor = Encryptor(
                settings.encryption_key, production=settings.environment == "production"
            )
            executor = build_default_executor(timeout_seconds=settings.tool_timeout_seconds)
            risk_judge = build_risk_judge(
                settings.judge_model, temperature=settings.judge_temperature
            )
            checkpointer = _open_checkpointer(settings, stack)

            service = FirewallService(
                settings=settings,
                session_factory=session_factory,
                encryptor=encryptor,
                executor=executor,
                risk_judge=risk_judge,
            )
            deps = GraphDeps(
                policy_provider=service.get_active_policy,
                usage_provider=DatabaseUsageProvider(session_factory),
                executor=executor,
                risk_judge=risk_judge,
                clock=utcnow,
                lifecycle=service,
                tool_timeout_seconds=settings.tool_timeout_seconds,
            )
            service.graph = build_graph(deps, checkpointer)

            app.state.engine = engine
            app.state.session_factory = session_factory
            app.state.encryptor = encryptor
            app.state.executor = executor
            app.state.risk_judge = risk_judge
            app.state.checkpointer = checkpointer
            app.state.service = service
            app.state.demo_tokens = None

            if settings.auto_seed:
                from gateway.seed import seed_demo

                app.state.demo_tokens = seed_demo(session_factory)
                logger.warning("Auto-seeded demo tenant; do not enable this in production")

            yield
        finally:
            stack.close()
            if executor is not None:
                executor.close()
            engine.dispose()

    app = FastAPI(
        title="Agent Firewall",
        version=API_VERSION,
        description=(
            "Policy-enforcing gateway between AI agents and the tools they use. "
            "Every tool call is checked, optionally risk-scored, held for approval when needed, "
            "and recorded in a hash-chained audit log."
        ),
        lifespan=lifespan,
        openapi_tags=[
            {"name": "meta", "description": "Health and identity"},
            {"name": "tool-calls", "description": "Submit and inspect agent tool calls"},
            {"name": "approvals", "description": "Queue and decide held calls"},
            {"name": "policies", "description": "Publish and simulate versioned YAML policies"},
            {"name": "audit", "description": "Search, export and verify audit events"},
        ],
    )
    app.state.settings = settings
    install_error_handlers(app)
    if settings.cors_origin_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origin_list,
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    def service(request: Request) -> FirewallService:
        return request.app.state.service

    # ------------------------------------------------------------------
    # Meta
    # ------------------------------------------------------------------

    @app.get("/healthz", tags=["meta"])
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": API_VERSION}

    @app.get("/readyz", tags=["meta"])
    def readyz(request: Request) -> dict[str, str]:
        with request.app.state.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"status": "ready", "version": API_VERSION}

    @app.get("/v1/me", tags=["meta"])
    def me(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        return {
            "kind": principal.kind,
            "id": principal.id,
            "tenant_id": principal.tenant_id,
            "name": principal.name,
            "role": principal.role,
        }

    # ------------------------------------------------------------------
    # Tool calls
    # ------------------------------------------------------------------

    @app.post(
        "/v1/tool-calls",
        response_model=ToolCallResponse,
        response_model_exclude_none=True,
        tags=["tool-calls"],
    )
    def submit_tool_call(
        request: Request,
        body: ToolCallRequest,
        principal: Principal = Depends(require_agent),
        idempotency_header: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, Any]:
        return service(request).submit_tool_call(
            principal, body, header_idempotency_key=idempotency_header
        )

    @app.get(
        "/v1/tool-calls",
        response_model=ToolCallListResponse,
        tags=["tool-calls"],
    )
    def list_tool_calls(
        request: Request,
        status: str | None = Query(default=None, max_length=32),
        tool: str | None = Query(default=None, max_length=200),
        agent_id: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(require_operator()),
    ) -> dict[str, Any]:
        return service(request).list_calls(
            principal,
            status=status,
            tool=tool,
            agent_id=agent_id,
            limit=limit,
            offset=offset,
        )

    @app.get(
        "/v1/tool-calls/{request_id}",
        response_model=ToolCallResponse,
        response_model_exclude_none=True,
        tags=["tool-calls"],
    )
    def get_tool_call(
        request: Request,
        request_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return service(request).get_call(principal, request_id)

    # ------------------------------------------------------------------
    # Approvals
    # ------------------------------------------------------------------

    @app.get(
        "/v1/approvals",
        response_model=ApprovalListResponse,
        tags=["approvals"],
    )
    def list_approvals(
        request: Request,
        status: str = Query(default="pending", max_length=32),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(require_operator()),
    ) -> dict[str, Any]:
        return service(request).list_approvals(
            principal, status=status, limit=limit, offset=offset
        )

    @app.get(
        "/v1/approvals/{approval_id}",
        response_model=ApprovalView,
        tags=["approvals"],
    )
    def get_approval(
        request: Request,
        approval_id: str,
        principal: Principal = Depends(require_operator()),
    ) -> dict[str, Any]:
        return service(request).get_approval(principal, approval_id)

    @app.post(
        "/v1/approvals/{approval_id}",
        response_model=ToolCallResponse,
        response_model_exclude_none=True,
        tags=["approvals"],
    )
    def decide_approval(
        request: Request,
        approval_id: str,
        body: ApprovalDecisionRequest,
        principal: Principal = Depends(require_operator()),
    ) -> dict[str, Any]:
        return service(request).decide_approval(principal, approval_id, body)

    # ------------------------------------------------------------------
    # Policies
    # ------------------------------------------------------------------

    @app.post(
        "/v1/policies",
        response_model=PolicyView,
        status_code=201,
        tags=["policies"],
    )
    def publish_policy(
        request: Request,
        body: PolicyPublishRequest,
        principal: Principal = Depends(require_operator(*POLICY_ROLES)),
    ) -> dict[str, Any]:
        return service(request).publish_policy(principal, body.yaml)

    @app.get(
        "/v1/policies",
        response_model=PolicyListResponse,
        tags=["policies"],
    )
    def list_policies(
        request: Request,
        principal: Principal = Depends(require_operator()),
    ) -> dict[str, Any]:
        return service(request).list_policies(principal)

    @app.post(
        "/v1/policies/simulate",
        response_model=SimulationResponse,
        tags=["policies"],
    )
    def simulate_policy(
        request: Request,
        body: PolicySimulateRequest,
        principal: Principal = Depends(require_operator(*POLICY_ROLES)),
    ) -> dict[str, Any]:
        return service(request).simulate_policy(principal, body)

    # ------------------------------------------------------------------
    # Audit
    # ------------------------------------------------------------------

    @app.get(
        "/v1/audit/verify",
        response_model=VerifyAuditResponse,
        tags=["audit"],
    )
    def verify_audit(
        request: Request,
        principal: Principal = Depends(require_operator(*AUDIT_ROLES)),
    ) -> dict[str, Any]:
        return service(request).verify_audit(principal)

    @app.get("/v1/audit", tags=["audit"], response_model=None)
    def get_audit(
        request: Request,
        export: Literal["json", "csv"] = Query(default="json"),
        call_id: str | None = Query(default=None, max_length=64),
        event_type: str | None = Query(default=None, alias="type", max_length=64),
        since: datetime | None = Query(default=None),
        until: datetime | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        order: Literal["asc", "desc"] = Query(default="asc"),
        principal: Principal = Depends(require_operator(*AUDIT_ROLES)),
    ) -> Any:
        if export == "csv":
            content = service(request).export_audit_csv(
                principal,
                call_id=call_id,
                event_type=event_type,
                since=since,
                until=until,
                limit=limit,
            )
            return Response(
                content=content,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="agent-firewall-audit.csv"'},
            )
        return service(request).search_audit(
            principal,
            call_id=call_id,
            event_type=event_type,
            since=since,
            until=until,
            limit=limit,
            offset=offset,
            order=order,
        )

    return app


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

app = create_app()
