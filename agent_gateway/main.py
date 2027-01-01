import os
import time
import uuid
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
import psycopg

from .auth import is_auth_configured, verify_bearer_token
from .models import CreateTaskRequest, Identity, ResolveExecutionRequest, ToolExecutionRequest
from .policy import PolicyEngine, PolicyRequest, PolicyDecision
from .postgres_store import (
    AdminStoreUnavailable,
    PostgresGatewayStore,
    RuntimeRoleMismatch,
    StoreConflict,
    StoreNotFound,
    ToolPolicyDenied,
)
from .redis_stream import RedisTaskStream
from .store import GatewayStore
from .telemetry import (
    REQUEST_DURATION_SECONDS,
    REQUESTS_TOTAL,
    TRACER,
    configure_telemetry,
    extract_traceparent_context,
    inject_current_traceparent,
    parse_or_create_traceparent,
    status_class,
)


RUNTIME_JWT_AUDIENCE = "agent-gateway-api"
ADMIN_JWT_AUDIENCE = "agent-gateway-admin-api"


def _resolve_gateway_mode() -> str:
    raw = os.getenv("GATEWAY_MODE")
    if raw is None or not raw.strip():
        return "runtime" if os.getenv("GATEWAY_REQUIRE_PERSISTENCE") == "1" else "all"
    mode = raw.strip().lower()
    if mode not in ("runtime", "admin", "all"):
        raise ValueError(f"Invalid GATEWAY_MODE: {raw!r}")
    return mode


def create_app() -> FastAPI:
    mode = _resolve_gateway_mode()
    if mode == "runtime":
        if os.getenv("GATEWAY_ADMIN_DATABASE_URL") is not None:
            raise RuntimeError("Forbidden environment variable for runtime mode: GATEWAY_ADMIN_DATABASE_URL")
        if os.getenv("JWT_AUDIENCE") == ADMIN_JWT_AUDIENCE:
            raise RuntimeError("runtime gateway must not use admin JWT_AUDIENCE")
    elif mode == "admin":
        for forbidden in (
            "GATEWAY_DATABASE_URL",
            "TASK_CONTEXT_PRIVATE_KEY_PEM",
            "TASK_CONTEXT_SIGNING_KEYRING_FILE",
            "TASK_CONTEXT_KEY_ID",
        ):
            if os.getenv(forbidden) is not None:
                raise RuntimeError(f"Forbidden environment variable for admin mode: {forbidden}")
        if os.getenv("JWT_AUDIENCE") != ADMIN_JWT_AUDIENCE:
            raise RuntimeError("admin gateway requires JWT_AUDIENCE=agent-gateway-admin-api")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            yield
        finally:
            if isinstance(app.state.store, PostgresGatewayStore):
                app.state.store.close()
            tracer_provider = getattr(app.state, "tracer_provider", None)
            if tracer_provider is not None and hasattr(tracer_provider, "shutdown"):
                tracer_provider.shutdown()

    app = FastAPI(
        title="Agent Gateway",
        version="0.1.0-p0",
        description="Minimal security and observability foundation for controlled AI agents.",
        lifespan=lifespan,
    )
    app.state.mode = mode
    database_url = os.getenv("GATEWAY_DATABASE_URL")
    admin_database_url = os.getenv("GATEWAY_ADMIN_DATABASE_URL")
    max_calls = int(os.getenv("AGENT_MAX_TOOL_CALLS", "50"))
    max_budget = float(os.getenv("AGENT_MAX_BUDGET_USD", "2.0"))
    if mode == "admin":
        if admin_database_url:
            app.state.store = PostgresGatewayStore(
                None,
                max_calls,
                max_budget,
                admin_database_url=admin_database_url,
            )
        elif os.getenv("GATEWAY_REQUIRE_PERSISTENCE") == "1":
            raise RuntimeError("GATEWAY_ADMIN_DATABASE_URL is required in admin mode")
        else:
            app.state.store = GatewayStore()
    else:
        app.state.store = (
            PostgresGatewayStore(
                database_url,
                max_calls,
                max_budget,
                admin_database_url=admin_database_url if mode == "all" else None,
            )
            if database_url
            else GatewayStore()
        )
    app.state.policy = PolicyEngine(default_allow=False)
    app.state.task_stream = RedisTaskStream()
    app.state.max_tool_calls = max_calls
    app.state.max_budget_usd = max_budget

    app.state.tracer_provider = (
        configure_telemetry("agent-gateway")
        if os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        else None
    )

    @app.middleware("http")
    async def trace_context(request: Request, call_next):
        trace_id, traceparent = parse_or_create_traceparent(request.headers.get("traceparent"))
        request.state.trace_id = trace_id
        request.state.traceparent = traceparent
        if request.url.path == "/metrics":
            return await call_next(request)
        started = time.perf_counter()
        parent_ctx = extract_traceparent_context(traceparent)
        with TRACER.start_as_current_span(f"http.{request.method}", context=parent_ctx) as span:
            active_tp = inject_current_traceparent(fallback=traceparent)
            if active_tp:
                request.state.traceparent = active_tp
                traceparent = active_tp
            span.set_attribute("http.method", request.method)
            span.set_attribute("trace.id", trace_id)
            response = await call_next(request)
            elapsed = time.perf_counter() - started
            REQUEST_DURATION_SECONDS.observe(elapsed)
            REQUESTS_TOTAL.labels(status_class=status_class(response.status_code)).inc()
            span.set_attribute("http.status_code", response.status_code)
        response.headers["x-trace-id"] = trace_id
        response.headers["traceparent"] = traceparent
        return response

    @app.get("/metrics")
    def metrics():
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/health/live")
    async def live():
        return {"status": "ok"}

    @app.get("/health/ready")
    def ready():
        if not is_auth_configured():
            return JSONResponse(status_code=503, content={"status": "not-ready"})
        if os.getenv("GATEWAY_REQUIRE_PERSISTENCE") == "1" and not isinstance(app.state.store, PostgresGatewayStore):
            return JSONResponse(status_code=503, content={"status": "not-ready"})
        if isinstance(app.state.store, PostgresGatewayStore) and not app.state.store.ready(mode=mode):
            return JSONResponse(status_code=503, content={"status": "not-ready"})
        return {"status": "ready"}

    def _register_runtime_routes() -> None:
        @app.post("/tasks", status_code=201)
        def create_task(
            body: CreateTaskRequest,
            identity: Annotated[Identity, Depends(verify_bearer_token)],
            request: Request,
        ):
            if identity.agent_id != body.agent_id:
                raise HTTPException(status_code=403, detail="Agent identity mismatch")
            try:
                if isinstance(app.state.store, PostgresGatewayStore):
                    task = app.state.store.create_task(
                        identity.tenant_id,
                        body.agent_id,
                        body.name,
                        body.idempotency_key,
                        identity.subject,
                    )
                else:
                    task = app.state.store.create_task(
                        identity.tenant_id,
                        body.agent_id,
                        body.name,
                        body.idempotency_key,
                    )
                    app.state.task_stream.publish_task(task, request.state.trace_id)
            except StoreNotFound:
                raise HTTPException(status_code=404, detail="Agent not found")
            except StoreConflict as exc:
                raise HTTPException(status_code=409, detail=str(exc))
            except ValueError:
                raise HTTPException(status_code=401, detail="Invalid tenant or agent identity")
            except (psycopg.Error, RuntimeRoleMismatch):
                raise HTTPException(status_code=503, detail="Task store unavailable")
            return task

        @app.get("/tasks/{task_id}")
        def get_task(
            task_id: str,
            identity: Annotated[Identity, Depends(verify_bearer_token)],
        ):
            task = app.state.store.get_task(identity.tenant_id, task_id)
            if not task:
                raise HTTPException(status_code=404, detail="Task not found")
            return task

        @app.post("/tasks/{task_id}/cancel")
        def cancel_task(
            task_id: str,
            identity: Annotated[Identity, Depends(verify_bearer_token)],
        ):
            try:
                task = app.state.store.cancel_task(
                    identity.tenant_id,
                    task_id,
                    identity.subject,
                    ("gateway.admin" in identity.roles) if mode == "all" else False,
                )
            except StoreConflict as exc:
                raise HTTPException(status_code=409, detail={"decision": "BLOCK", "reason": str(exc)})
            except (psycopg.Error, RuntimeRoleMismatch):
                raise HTTPException(status_code=503, detail="Task store unavailable")
            if not task:
                raise HTTPException(status_code=404, detail="Task not found")
            return task

        @app.post("/tasks/{task_id}/tools/execute")
        def execute_tool(
            task_id: str,
            body: ToolExecutionRequest,
            identity: Annotated[Identity, Depends(verify_bearer_token)],
            request: Request,
        ):
            task = app.state.store.get_task(identity.tenant_id, task_id)
            if not task:
                raise HTTPException(status_code=404, detail="Task not found")
            if identity.agent_id != task["agent_id"]:
                raise HTTPException(status_code=403, detail="Agent identity mismatch")

            policy_request = PolicyRequest(
                tenant_id=identity.tenant_id,
                agent_id=task["agent_id"],
                tool=body.tool,
                action=body.action,
            )
            try:
                decision, reason = app.state.policy.decide(policy_request, identity.permissions)
            except Exception:
                decision, reason = PolicyDecision.DENY, "policy-engine-error"
            if decision != PolicyDecision.ALLOW:
                try:
                    app.state.store.audit_event(
                        "policy.denied",
                        identity.tenant_id,
                        task["agent_id"],
                        task_id,
                        {
                            "tool": body.tool,
                            "action": body.action,
                            "decision": decision.value,
                            "reason": reason,
                            "trace_id": request.state.trace_id,
                            "actor": identity.subject,
                        },
                    )
                except psycopg.Error:
                    raise HTTPException(status_code=503, detail="Task store unavailable")
                raise HTTPException(
                    status_code=403,
                    detail={"decision": "DENY", "reason": reason},
                )

            if not isinstance(app.state.store, PostgresGatewayStore):
                app.state.store.audit_event(
                    "policy.allowed",
                    identity.tenant_id,
                    task["agent_id"],
                    task_id,
                    {
                        "tool": body.tool,
                        "action": body.action,
                        "decision": decision.value,
                        "reason": reason,
                        "trace_id": request.state.trace_id,
                        "actor": identity.subject,
                    },
                )

            if isinstance(app.state.store, PostgresGatewayStore):
                try:
                    execution = app.state.store.queue_tool_execution(
                        tenant_id=identity.tenant_id,
                        agent_id=task["agent_id"],
                        subject=identity.subject,
                        permissions=identity.permissions,
                        task_id=task_id,
                        tool=body.tool,
                        action=body.action,
                        arguments=body.arguments,
                        cost_usd=body.cost_usd,
                        idempotency_key=body.idempotency_key,
                        trace_id=request.state.trace_id,
                        traceparent=request.state.traceparent,
                    )
                except ToolPolicyDenied as exc:
                    try:
                        app.state.store.audit_event(
                            "policy.denied", identity.tenant_id, identity.agent_id, task_id,
                            {"tool": body.tool, "reason": str(exc), "actor": identity.subject},
                        )
                    except psycopg.Error:
                        raise HTTPException(status_code=503, detail="Task store unavailable")
                    raise HTTPException(status_code=403, detail={"decision": "DENY", "reason": str(exc)})
                except StoreConflict as exc:
                    raise HTTPException(status_code=409, detail={"decision": "BLOCK", "reason": str(exc)})
                except StoreNotFound:
                    raise HTTPException(status_code=404, detail="Task not found")
                except ValueError:
                    raise HTTPException(status_code=404, detail="Task not found")
                except RuntimeError:
                    raise HTTPException(status_code=503, detail="Task context signer unavailable")
                except psycopg.Error:
                    raise HTTPException(status_code=503, detail="Task store unavailable")
                return {"task": task, "execution": "ACCEPTED", "execution_id": execution["execution_id"]}

            updated, limit_reason = app.state.store.execute_tool(
                identity.tenant_id,
                task["agent_id"],
                task_id,
                body.tool,
                body.action,
                cost_usd=body.cost_usd,
                max_tool_calls=app.state.max_tool_calls,
                max_budget_usd=app.state.max_budget_usd,
                idempotency_key=body.idempotency_key,
            )
            if limit_reason not in {"executed", "executed-idempotently"}:
                app.state.store.audit_event(
                    "task.limit_blocked",
                    identity.tenant_id,
                    task["agent_id"],
                    task_id,
                    {
                        "tool": body.tool,
                        "reason": limit_reason,
                        "trace_id": request.state.trace_id,
                        "actor": identity.subject,
                    },
                )
                raise HTTPException(
                    status_code=409,
                    detail={"decision": "BLOCK", "reason": limit_reason},
                )

            app.state.store.audit_event(
                "tool.executed",
                identity.tenant_id,
                task["agent_id"],
                task_id,
                {
                    "tool": body.tool,
                    "action": body.action,
                    "trace_id": request.state.trace_id,
                    "actor": identity.subject,
                },
            )
            return {"task": updated, "execution": "ACCEPTED"}

        @app.get("/tasks/{task_id}/executions/{execution_id}")
        def get_execution(
            task_id: str,
            execution_id: str,
            identity: Annotated[Identity, Depends(verify_bearer_token)],
        ):
            if not isinstance(app.state.store, PostgresGatewayStore):
                raise HTTPException(status_code=404, detail="Execution not found")
            try:
                execution = app.state.store.get_execution(identity.tenant_id, task_id, execution_id)
            except ValueError:
                raise HTTPException(status_code=404, detail="Execution not found")
            except psycopg.Error:
                raise HTTPException(status_code=503, detail="Execution store unavailable")
            if execution is None or execution["agent_id"] != identity.agent_id:
                raise HTTPException(status_code=404, detail="Execution not found")
            execution.pop("agent_id")
            return execution

        @app.post("/tasks/{task_id}/executions/{execution_id}/refresh-context")
        def refresh_execution_context(
            task_id: str,
            execution_id: str,
            identity: Annotated[Identity, Depends(verify_bearer_token)],
            request: Request,
        ):
            if not isinstance(app.state.store, PostgresGatewayStore):
                raise HTTPException(status_code=404, detail="Execution not found")
            try:
                return app.state.store.refresh_execution_context(
                    tenant_id=identity.tenant_id,
                    agent_id=identity.agent_id,
                    subject=identity.subject,
                    permissions=identity.permissions,
                    task_id=task_id,
                    execution_id=execution_id,
                    trace_id=request.state.trace_id,
                    is_admin=("gateway.admin" in identity.roles) if mode == "all" else False,
                )
            except (StoreNotFound, ValueError):
                raise HTTPException(status_code=404, detail="Execution not found")
            except ToolPolicyDenied as exc:
                raise HTTPException(status_code=403, detail={"decision": "DENY", "reason": str(exc)})
            except StoreConflict as exc:
                raise HTTPException(status_code=409, detail={"decision": "BLOCK", "reason": str(exc)})
            except RuntimeError:
                raise HTTPException(status_code=503, detail="Task context signer unavailable")
            except psycopg.Error:
                raise HTTPException(status_code=503, detail="Execution store unavailable")

        @app.get("/audit")
        def audit(
            identity: Annotated[Identity, Depends(verify_bearer_token)],
            after_seq: int = Query(default=0, ge=0),
            limit: int = Query(default=100, ge=1, le=500),
        ):
            if "gateway.audit.read" not in identity.permissions:
                raise HTTPException(status_code=403, detail="Audit read permission required")
            if isinstance(app.state.store, PostgresGatewayStore):
                events, next_cursor = app.state.store.list_audit(
                    identity.tenant_id,
                    after_seq=after_seq,
                    limit=limit,
                )
            else:
                all_events = [
                    event
                    for event in app.state.store.audit
                    if event["tenant_id"] == identity.tenant_id
                ]
                events = all_events[after_seq : after_seq + limit]
                next_cursor = (after_seq + len(events)) if len(events) == limit else None
            return {"events": events, "next_cursor": next_cursor}

    def _register_admin_routes() -> None:
        @app.post("/admin/tasks/{task_id}/cancel")
        def admin_cancel_task(
            task_id: str,
            identity: Annotated[Identity, Depends(verify_bearer_token)],
        ):
            if "gateway.admin" not in identity.roles:
                raise HTTPException(status_code=403, detail="Admin role required")
            tenant_id = identity.tenant_id
            try:
                task = app.state.store.cancel_task(
                    tenant_id,
                    task_id,
                    identity.subject,
                    admin=True,
                )
            except StoreConflict as exc:
                raise HTTPException(status_code=409, detail={"decision": "BLOCK", "reason": str(exc)})
            except AdminStoreUnavailable:
                raise HTTPException(status_code=503, detail="Admin store unavailable")
            except (psycopg.Error, RuntimeRoleMismatch):
                raise HTTPException(status_code=503, detail="Task store unavailable")
            if not task:
                raise HTTPException(status_code=404, detail="Task not found")
            return task

        @app.post("/admin/tasks/{task_id}/executions/{execution_id}/resolve")
        def admin_resolve_execution(
            task_id: str,
            execution_id: str,
            body: ResolveExecutionRequest,
            identity: Annotated[Identity, Depends(verify_bearer_token)],
            request: Request,
        ):
            if "gateway.admin" not in identity.roles:
                raise HTTPException(status_code=403, detail="Admin role required")
            if not isinstance(app.state.store, PostgresGatewayStore):
                raise HTTPException(status_code=404, detail="Execution not found")
            try:
                return app.state.store.resolve_outcome_unknown(
                    tenant_id=identity.tenant_id,
                    task_id=task_id,
                    execution_id=execution_id,
                    outcome=body.outcome,
                    result=body.result,
                    reason=body.reason,
                    actor=identity.subject,
                    trace_id=request.state.trace_id,
                )
            except (StoreNotFound, ValueError):
                raise HTTPException(status_code=404, detail="Execution not found")
            except StoreConflict as exc:
                raise HTTPException(status_code=409, detail={"decision": "BLOCK", "reason": str(exc)})
            except AdminStoreUnavailable:
                raise HTTPException(status_code=503, detail="Admin store unavailable")
            except psycopg.Error:
                raise HTTPException(status_code=503, detail="Execution store unavailable")

    if mode in ("runtime", "all"):
        _register_runtime_routes()
    if mode in ("admin", "all"):
        _register_admin_routes()

    return app


app = create_app()
