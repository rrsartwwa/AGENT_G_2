use std::{sync::Arc, time::Instant};

use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
#[cfg(feature = "runtime")]
use rust_decimal::Decimal;
use uuid::Uuid;

#[cfg(feature = "runtime")]
use crate::context_signer::SigningKeyringProvider;
#[cfg(feature = "admin")]
use crate::models::{ApprovalDecisionRequest, ResolveExecutionRequest};
#[cfg(feature = "runtime")]
use crate::models::{AuditEvent, CreateTaskRequest, ToolExecutionRequest};
#[cfg(feature = "runtime")]
use crate::policy::{PolicyDecision, PolicyEngine};
#[cfg(feature = "runtime")]
use crate::rate_limit::RateLimiter;
use crate::{
    auth::{AuthError, AuthProvider},
    config::GatewayConfig,
    models::Identity,
    store::{StoreBackend, StoreError, memory::MemoryGatewayStore, postgres::PostgresGatewayStore},
    telemetry::{Telemetry, parse_or_create_traceparent},
};

#[derive(Clone)]
pub struct TraceContext {
    pub trace_id: String,
    pub traceparent: String,
}

pub struct AppState {
    pub auth: AuthProvider,
    #[cfg(feature = "runtime")]
    pub signer: SigningKeyringProvider,
    #[cfg(feature = "runtime")]
    pub policy: PolicyEngine,
    #[cfg(feature = "runtime")]
    pub rate_limiter: RateLimiter,
    pub store: StoreBackend,
    pub telemetry: Telemetry,
    pub require_persistence: bool,
    #[cfg(feature = "runtime")]
    pub max_tool_calls: u32,
    #[cfg(feature = "runtime")]
    pub max_budget_usd: Decimal,
}

impl AppState {
    #[cfg(feature = "runtime")]
    pub async fn from_config(config: GatewayConfig) -> Result<Arc<Self>, String> {
        let auth = AuthProvider::from_config(&config).map_err(|e| e.to_string())?;
        let signer = if let Some(path) = config.task_context_keyring_file {
            SigningKeyringProvider::from_file(path)
        } else if let (Some(kid), Some(pem)) = (
            config.task_context_key_id,
            config.task_context_private_key_pem,
        ) {
            SigningKeyringProvider::from_static(kid, pem)
        } else {
            SigningKeyringProvider::unconfigured()
        };

        let store = if let Some(db_url) = config.database_url {
            let pg = PostgresGatewayStore::connect_runtime(
                &db_url,
                config.max_tool_calls,
                config.max_budget_usd,
                config.task_context_issuer,
                config.task_context_audience,
            )
            .await
            .map_err(|e| e.to_string())?;
            StoreBackend::Postgres(pg)
        } else {
            StoreBackend::Memory(MemoryGatewayStore::new())
        };

        Ok(Arc::new(Self {
            auth,
            signer,
            policy: PolicyEngine::new(false),
            rate_limiter: RateLimiter::new(
                config.rate_limit_rps,
                config.rate_limit_burst,
                config.rate_limit_max_entries,
            ),
            store,
            telemetry: Telemetry::new(),
            require_persistence: config.require_persistence,
            max_tool_calls: config.max_tool_calls,
            max_budget_usd: config.max_budget_usd,
        }))
    }

    #[cfg(feature = "admin")]
    pub async fn from_config(config: GatewayConfig) -> Result<Arc<Self>, String> {
        let auth = AuthProvider::from_config(&config).map_err(|e| e.to_string())?;
        let store = if let Some(admin_url) = config.admin_database_url {
            let pg = PostgresGatewayStore::connect_admin(&admin_url)
                .await
                .map_err(|e| e.to_string())?;
            StoreBackend::Postgres(pg)
        } else if config.require_persistence {
            return Err("GATEWAY_ADMIN_DATABASE_URL is required in admin binary".to_string());
        } else {
            StoreBackend::Memory(MemoryGatewayStore::new())
        };

        Ok(Arc::new(Self {
            auth,
            store,
            telemetry: Telemetry::new(),
            require_persistence: config.require_persistence,
        }))
    }
}

pub fn build_metrics_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .with_state(state)
}

#[cfg(feature = "runtime")]
pub fn build_router(state: Arc<AppState>) -> Router {
    let middleware_state = state.clone();
    Router::new()
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
        .route("/tasks", post(create_task))
        .route("/tasks/{task_id}", get(get_task))
        .route("/tasks/{task_id}/cancel", post(cancel_task))
        .route("/tasks/{task_id}/tools/execute", post(execute_tool))
        .route(
            "/tasks/{task_id}/executions/{execution_id}",
            get(get_execution),
        )
        .route(
            "/tasks/{task_id}/executions/{execution_id}/refresh-context",
            post(refresh_execution_context),
        )
        .route("/audit", get(list_audit))
        .layer(middleware::from_fn_with_state(
            middleware_state,
            trace_and_metrics_middleware,
        ))
        .with_state(state)
}

#[cfg(feature = "admin")]
pub fn build_router(state: Arc<AppState>) -> Router {
    let middleware_state = state.clone();
    Router::new()
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
        .route("/admin/executions", get(admin_list_executions))
        .route("/admin/tasks/{task_id}/cancel", post(admin_cancel_task))
        .route(
            "/admin/tasks/{task_id}/executions/{execution_id}/resolve",
            post(admin_resolve_execution),
        )
        .route(
            "/admin/tasks/{task_id}/executions/{execution_id}/approve",
            post(admin_approve_execution),
        )
        .route(
            "/admin/tasks/{task_id}/executions/{execution_id}/reject",
            post(admin_reject_execution),
        )
        .layer(middleware::from_fn_with_state(
            middleware_state,
            trace_and_metrics_middleware,
        ))
        .with_state(state)
}

async fn trace_and_metrics_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let raw_tp = req
        .headers()
        .get("traceparent")
        .and_then(|v| v.to_str().ok());
    let (trace_id, traceparent) = parse_or_create_traceparent(raw_tp);
    let parent_span_id =
        crate::telemetry::parse_traceparent_parts(&traceparent).map(|(_, span_id)| span_id);
    let path = req.uri().path();
    let is_metrics = path == "/metrics";
    let is_health = path == "/health/live" || path == "/health/ready";
    req.extensions_mut().insert(TraceContext {
        trace_id: trace_id.clone(),
        traceparent: traceparent.clone(),
    });

    // Gate all API traffic behind verified DB role identity (fail-closed 503 until confirmed).
    if !is_health
        && !is_metrics
        && let Err(err) = state.store.ensure_role_verified().await
    {
        if matches!(err, StoreError::RoleMismatch(_)) {
            tracing::error!(
                error_kind = "db_role_mismatch",
                "fatal database role mismatch detected after startup"
            );
        }
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "Task store unavailable")
            .into_response();
    }

    let span = tracing::info_span!(
        "http_request",
        trace_id = %trace_id,
        status_class = tracing::field::Empty
    );
    let started = Instant::now();
    let start_ns = crate::telemetry::now_unix_nanos();
    let _guard = span.enter();
    let mut response = next.run(req).await;
    if !is_metrics {
        let status = response.status().as_u16();
        let elapsed = started.elapsed().as_secs_f64();
        let end_ns = crate::telemetry::now_unix_nanos();
        span.record("status_class", crate::telemetry::status_class(status));
        state.telemetry.observe_request(status, elapsed);
        if let Some(otlp) = &state.telemetry.otlp {
            otlp.export_span(
                "http.request",
                trace_id.clone(),
                parent_span_id,
                start_ns,
                end_ns,
                status,
            );
        }
    }

    if let Ok(val) = HeaderValue::from_str(&trace_id) {
        response.headers_mut().insert("x-trace-id", val);
    }
    if let Ok(val) = HeaderValue::from_str(&traceparent) {
        response.headers_mut().insert("traceparent", val);
    }
    response
}

fn api_error(status: StatusCode, detail: impl Into<serde_json::Value>) -> Response {
    (status, Json(serde_json::json!({ "detail": detail.into() }))).into_response()
}

#[cfg(feature = "runtime")]
fn enforce_rate_limit(state: &AppState, identity: &Identity) -> Result<(), Response> {
    match state
        .rate_limiter
        .check(&identity.tenant_id, &identity.agent_id)
    {
        Ok(()) => Ok(()),
        Err(retry_after) => {
            state.telemetry.rate_limited_total.inc();
            let mut resp = api_error(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            Err(resp)
        }
    }
}

fn map_auth_error(err: AuthError) -> Response {
    match err {
        AuthError::NotConfigured | AuthError::ProviderUnavailable => {
            api_error(StatusCode::SERVICE_UNAVAILABLE, err.to_string())
        }
        AuthError::MissingToken | AuthError::InvalidToken | AuthError::InvalidIdentity => {
            api_error(StatusCode::UNAUTHORIZED, err.to_string())
        }
    }
}

fn map_store_error(err: StoreError) -> Response {
    match err {
        StoreError::NotFound(msg) => api_error(StatusCode::NOT_FOUND, msg),
        StoreError::PolicyDenied(reason) => api_error(
            StatusCode::FORBIDDEN,
            serde_json::json!({ "decision": "DENY", "reason": reason }),
        ),
        StoreError::Conflict(reason) => api_error(
            StatusCode::CONFLICT,
            serde_json::json!({ "decision": "BLOCK", "reason": reason }),
        ),
        StoreError::SignerUnavailable(_msg) => {
            tracing::error!(
                error_kind = "signer_unavailable",
                "task context signer unavailable"
            );
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Task context signer unavailable",
            )
        }
        StoreError::RoleMismatch(_msg) => {
            tracing::error!(error_kind = "db_role_mismatch", "database role mismatch");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "Task store unavailable")
        }
        StoreError::Unavailable(_msg) => {
            tracing::error!(error_kind = "store_unavailable", "task store unavailable");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "Task store unavailable")
        }
    }
}

async fn authenticate_headers(state: &AppState, headers: &HeaderMap) -> Result<Identity, Response> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    state.auth.authenticate(raw).await.map_err(map_auth_error)
}

async fn live() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn ready(State(state): State<Arc<AppState>>) -> (StatusCode, Json<serde_json::Value>) {
    if !state.auth.is_configured() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "not-ready" })),
        );
    }
    if state.require_persistence && !state.store.is_persistent() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "not-ready" })),
        );
    }
    #[cfg(feature = "runtime")]
    let store_ok = state.store.ready(&state.signer).await;
    #[cfg(feature = "admin")]
    let store_ok = state.store.ready().await;

    if !store_ok {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "not-ready" })),
        );
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "ready" })),
    )
}

async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    match state.telemetry.encode_metrics() {
        Ok(body) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "metrics unavailable").into_response(),
    }
}

#[cfg(feature = "runtime")]
async fn create_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(trace): axum::extract::Extension<TraceContext>,
    Json(body): Json<CreateTaskRequest>,
) -> Result<(StatusCode, Json<crate::models::Task>), Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    enforce_rate_limit(&state, &identity)?;
    if identity.agent_id != body.agent_id {
        return Err(api_error(StatusCode::FORBIDDEN, "Agent identity mismatch"));
    }
    let task = state
        .store
        .create_task(
            &identity.tenant_id,
            &body.agent_id,
            &body.name,
            body.idempotency_key.as_deref(),
            &identity.subject,
            &trace.trace_id,
        )
        .await
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(task)))
}

#[cfg(feature = "runtime")]
async fn get_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(task_id): Path<Uuid>,
) -> Result<Json<crate::models::Task>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    enforce_rate_limit(&state, &identity)?;
    let task = state
        .store
        .get_task(&identity.tenant_id, task_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Task not found"))?;
    Ok(Json(task))
}

#[cfg(feature = "runtime")]
async fn cancel_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(trace): axum::extract::Extension<TraceContext>,
    Path(task_id): Path<Uuid>,
) -> Result<Json<crate::models::Task>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    enforce_rate_limit(&state, &identity)?;
    let admin = identity.roles.iter().any(|r| r == "gateway.admin");
    let task = state
        .store
        .cancel_task(
            &identity.tenant_id,
            task_id,
            &identity.subject,
            admin,
            &trace.trace_id,
        )
        .await
        .map_err(map_store_error)?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Task not found"))?;
    Ok(Json(task))
}

#[cfg(feature = "admin")]
async fn admin_cancel_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(trace): axum::extract::Extension<TraceContext>,
    Path(task_id): Path<Uuid>,
) -> Result<Json<crate::models::Task>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    if !identity.roles.iter().any(|r| r == "gateway.admin") {
        return Err(api_error(StatusCode::FORBIDDEN, "Admin role required"));
    }
    let task = state
        .store
        .admin_cancel_task(
            &identity.tenant_id,
            task_id,
            &identity.subject,
            &trace.trace_id,
        )
        .await
        .map_err(map_store_error)?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Task not found"))?;
    Ok(Json(task))
}

#[cfg(feature = "runtime")]
async fn execute_tool(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(trace): axum::extract::Extension<TraceContext>,
    Path(task_id): Path<Uuid>,
    Json(body): Json<ToolExecutionRequest>,
) -> Result<Json<serde_json::Value>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    enforce_rate_limit(&state, &identity)?;
    let task = state
        .store
        .get_task(&identity.tenant_id, task_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Task not found"))?;
    if identity.agent_id != task.agent_id {
        return Err(api_error(StatusCode::FORBIDDEN, "Agent identity mismatch"));
    }

    let (decision, reason) = if state.store.is_persistent() {
        state.policy.decide_precheck(&identity, &body.tool)
    } else {
        state.policy.decide(&identity, &body.tool)
    };
    if decision != PolicyDecision::Allow {
        state
            .store
            .audit_event(AuditEvent {
                event_type: "policy.denied".to_string(),
                tenant_id: identity.tenant_id.clone(),
                agent_id: task.agent_id.clone(),
                task_id,
                decision: Some("DENY".to_string()),
                reason: Some(reason.to_string()),
                trace_id: Some(trace.trace_id.clone()),
            })
            .await
            .map_err(map_store_error)?;
        return Err(api_error(
            StatusCode::FORBIDDEN,
            serde_json::json!({ "decision": "DENY", "reason": reason }),
        ));
    }
    if !state.store.is_persistent() {
        state
            .store
            .audit_event(AuditEvent {
                event_type: "policy.allowed".to_string(),
                tenant_id: identity.tenant_id.clone(),
                agent_id: task.agent_id.clone(),
                task_id,
                decision: Some("ALLOW".to_string()),
                reason: Some(reason.to_string()),
                trace_id: Some(trace.trace_id.clone()),
            })
            .await
            .map_err(map_store_error)?;
    }

    let record = state
        .store
        .queue_tool_execution(
            &identity.tenant_id,
            &task.agent_id,
            &identity.subject,
            &identity.permissions,
            task_id,
            &body.tool,
            &body.action,
            &body.arguments,
            body.cost_usd,
            state.max_tool_calls,
            state.max_budget_usd,
            body.idempotency_key.as_deref(),
            &trace.trace_id,
            Some(&trace.traceparent),
            &state.signer,
        )
        .await
        .map_err(map_store_error)?;

    Ok(Json(serde_json::json!({
        "task": record.task,
        "execution": "ACCEPTED",
        "execution_id": record.execution_id,
        "status": record.status,
        "idempotent": record.idempotent,
    })))
}

#[cfg(feature = "runtime")]
async fn get_execution(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((task_id, execution_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<crate::store::ExecutionDetails>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    enforce_rate_limit(&state, &identity)?;
    let details = state
        .store
        .get_execution(&identity.tenant_id, task_id, execution_id)
        .await
        .map_err(map_store_error)?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "Execution not found"))?;
    if details.agent_id.to_string() != identity.agent_id {
        return Err(api_error(StatusCode::NOT_FOUND, "Execution not found"));
    }
    Ok(Json(details))
}

#[cfg(feature = "runtime")]
async fn refresh_execution_context(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(trace): axum::extract::Extension<TraceContext>,
    Path((task_id, execution_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<crate::store::RefreshContextResult>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    enforce_rate_limit(&state, &identity)?;
    let is_admin = identity.roles.iter().any(|r| r == "gateway.admin");
    let res = state
        .store
        .refresh_execution_context(
            &identity.tenant_id,
            &identity.agent_id,
            &identity.subject,
            &identity.permissions,
            task_id,
            execution_id,
            &trace.trace_id,
            is_admin,
            &state.signer,
        )
        .await
        .map_err(map_store_error)?;
    Ok(Json(res))
}

#[cfg(feature = "admin")]
async fn admin_resolve_execution(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(trace): axum::extract::Extension<TraceContext>,
    Path((task_id, execution_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<ResolveExecutionRequest>,
) -> Result<Json<crate::store::ResolveOutcomeResult>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    if !identity.roles.iter().any(|r| r == "gateway.admin") {
        return Err(api_error(StatusCode::FORBIDDEN, "Admin role required"));
    }
    let res = state
        .store
        .resolve_outcome_unknown(
            &identity.tenant_id,
            task_id,
            execution_id,
            &body.outcome,
            body.result.as_ref(),
            body.reason.as_deref(),
            &identity.subject,
            &trace.trace_id,
        )
        .await
        .map_err(map_store_error)?;
    Ok(Json(res))
}

#[cfg(feature = "admin")]
async fn admin_approve_execution(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(trace): axum::extract::Extension<TraceContext>,
    Path((task_id, execution_id)): Path<(Uuid, Uuid)>,
    body: Option<Json<ApprovalDecisionRequest>>,
) -> Result<Json<crate::store::ApprovalDecisionResult>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    if !identity.roles.iter().any(|r| r == "gateway.admin") {
        return Err(api_error(StatusCode::FORBIDDEN, "Admin role required"));
    }
    let reason = body.and_then(|Json(b)| b.reason);
    let res = state
        .store
        .decide_approval(
            &identity.tenant_id,
            task_id,
            execution_id,
            true,
            reason.as_deref(),
            &identity.subject,
            &trace.trace_id,
            Some(&trace.traceparent),
        )
        .await
        .map_err(map_store_error)?;
    Ok(Json(res))
}

#[cfg(feature = "admin")]
async fn admin_reject_execution(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::Extension(trace): axum::extract::Extension<TraceContext>,
    Path((task_id, execution_id)): Path<(Uuid, Uuid)>,
    body: Option<Json<ApprovalDecisionRequest>>,
) -> Result<Json<crate::store::ApprovalDecisionResult>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    if !identity.roles.iter().any(|r| r == "gateway.admin") {
        return Err(api_error(StatusCode::FORBIDDEN, "Admin role required"));
    }
    let reason = body.and_then(|Json(b)| b.reason);
    let res = state
        .store
        .decide_approval(
            &identity.tenant_id,
            task_id,
            execution_id,
            false,
            reason.as_deref(),
            &identity.subject,
            &trace.trace_id,
            Some(&trace.traceparent),
        )
        .await
        .map_err(map_store_error)?;
    Ok(Json(res))
}

#[cfg(feature = "admin")]
#[derive(Debug, serde::Deserialize)]
struct AdminExecutionsQuery {
    status: Option<String>,
    limit: Option<String>,
}

#[cfg(feature = "admin")]
async fn admin_list_executions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AdminExecutionsQuery>,
) -> Result<Json<crate::models::AdminExecutionListResponse>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    if !identity.roles.iter().any(|r| r == "gateway.admin") {
        return Err(api_error(StatusCode::FORBIDDEN, "Admin role required"));
    }

    let status = query
        .status
        .unwrap_or_else(|| "AWAITING_APPROVAL".to_string());
    if !matches!(status.as_str(), "AWAITING_APPROVAL" | "OUTCOME_UNKNOWN") {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "Invalid status; allowed values: AWAITING_APPROVAL, OUTCOME_UNKNOWN",
        ));
    }

    let limit: i64 = match query.limit {
        None => 50,
        Some(raw) => match raw.trim().parse::<i64>() {
            Ok(v) if (1..=100).contains(&v) => v,
            _ => {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "Invalid limit; expected integer in range 1..=100",
                ));
            }
        },
    };

    let resp = state
        .store
        .list_admin_executions(&identity.tenant_id, &status, limit)
        .await
        .map_err(map_store_error)?;
    Ok(Json(resp))
}

#[cfg(feature = "runtime")]
#[derive(Debug, serde::Deserialize)]
struct AuditQueryParams {
    after_seq: Option<i64>,
    limit: Option<i64>,
}

#[cfg(feature = "runtime")]
async fn list_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AuditQueryParams>,
) -> Result<Json<crate::models::AuditListResponse>, Response> {
    let identity = authenticate_headers(&state, &headers).await?;
    enforce_rate_limit(&state, &identity)?;
    if !identity
        .permissions
        .iter()
        .any(|p| p == "gateway.audit.read")
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "Audit read permission required",
        ));
    }
    let after_seq = query.after_seq.unwrap_or(0).max(0);
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let resp = state
        .store
        .list_audit(&identity.tenant_id, after_seq, limit)
        .await
        .map_err(map_store_error)?;
    Ok(Json(resp))
}

#[cfg(test)]
mod tests {
    use std::{
        str::FromStr,
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    #[cfg(feature = "runtime")]
    use http_body_util::BodyExt;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use rust_decimal::Decimal;
    use serde::Serialize;
    #[cfg(feature = "runtime")]
    use serde_json::Value;
    use tower::ServiceExt;
    use uuid::Uuid;

    use super::{AppState, build_metrics_router, build_router};
    #[cfg(feature = "admin")]
    use crate::config::ADMIN_JWT_AUDIENCE;
    use crate::{
        auth::AuthProvider,
        config::{GatewayConfig, RUNTIME_JWT_AUDIENCE},
        store::{StoreBackend, memory::MemoryGatewayStore},
        telemetry::Telemetry,
    };
    #[cfg(feature = "runtime")]
    use crate::{
        context_signer::SigningKeyringProvider, models::TaskStatus, policy::PolicyEngine,
        rate_limit::RateLimiter,
    };

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        tenant_id: String,
        agent_id: String,
        permissions: Vec<String>,
        roles: Vec<String>,
        iss: String,
        aud: String,
        iat: u64,
        exp: u64,
    }

    fn sign_token(secret: &str, aud: &str, roles: Vec<&str>) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "user-1".to_string(),
                tenant_id: "tenant-a".to_string(),
                agent_id: "agent-a".to_string(),
                permissions: vec!["tool:math.add".to_string()],
                roles: roles.into_iter().map(str::to_string).collect(),
                iss: "unit-iss".to_string(),
                aud: aud.to_string(),
                iat: now,
                exp: now + 300,
            },
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    #[cfg(feature = "runtime")]
    fn build_test_app(allow_hs256: bool) -> (axum::Router, Arc<AppState>, String) {
        let secret = "rust-unit-test-secret-at-least-32-bytes";
        let cfg = GatewayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            metrics_bind_addr: "127.0.0.1:0".to_string(),
            database_url: None,
            admin_database_url: None,
            require_persistence: false,
            jwt_secret: Some(secret.to_string()),
            jwt_allow_hs256: allow_hs256,
            jwt_jwks_file: None,
            jwt_jwks_url: None,
            jwt_jwks_allow_http: false,
            jwt_jwks_allowed_hosts: vec![],
            jwt_issuer: Some("unit-iss".to_string()),
            jwt_audience: Some(RUNTIME_JWT_AUDIENCE.to_string()),
            jwt_jwks_cache_ttl_seconds: 300,
            jwt_jwks_refresh_cooldown_seconds: 0,
            jwt_jwks_timeout_seconds: 5,
            task_context_keyring_file: None,
            task_context_key_id: None,
            task_context_private_key_pem: None,
            task_context_issuer: Some("agent-gateway".to_string()),
            task_context_audience: Some("agent-worker".to_string()),
            max_tool_calls: 5,
            max_budget_usd: Decimal::from_str("1.0").unwrap(),
            rate_limit_rps: 100.0,
            rate_limit_burst: 200,
            rate_limit_max_entries: 10_000,
        };
        let state = Arc::new(AppState {
            auth: AuthProvider::from_config(&cfg).unwrap(),
            signer: SigningKeyringProvider::unconfigured(),
            policy: PolicyEngine::new(false),
            rate_limiter: RateLimiter::new(
                cfg.rate_limit_rps,
                cfg.rate_limit_burst,
                cfg.rate_limit_max_entries,
            ),
            store: StoreBackend::Memory(MemoryGatewayStore::new()),
            telemetry: Telemetry::new(),
            require_persistence: false,
            max_tool_calls: cfg.max_tool_calls,
            max_budget_usd: cfg.max_budget_usd,
        });
        let token = sign_token(secret, RUNTIME_JWT_AUDIENCE, vec![]);
        (build_router(state.clone()), state, token)
    }

    #[cfg(feature = "admin")]
    fn build_admin_test_app() -> (axum::Router, Arc<AppState>, String, String) {
        let secret = "rust-unit-test-secret-at-least-32-bytes";
        let cfg = GatewayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            metrics_bind_addr: "127.0.0.1:0".to_string(),
            database_url: None,
            admin_database_url: None,
            require_persistence: false,
            jwt_secret: Some(secret.to_string()),
            jwt_allow_hs256: true,
            jwt_jwks_file: None,
            jwt_jwks_url: None,
            jwt_jwks_allow_http: false,
            jwt_jwks_allowed_hosts: vec![],
            jwt_issuer: Some("unit-iss".to_string()),
            jwt_audience: Some(ADMIN_JWT_AUDIENCE.to_string()),
            jwt_jwks_cache_ttl_seconds: 300,
            jwt_jwks_refresh_cooldown_seconds: 0,
            jwt_jwks_timeout_seconds: 5,
            task_context_keyring_file: None,
            task_context_key_id: None,
            task_context_private_key_pem: None,
            task_context_issuer: None,
            task_context_audience: None,
            max_tool_calls: 5,
            max_budget_usd: Decimal::from_str("1.0").unwrap(),
            rate_limit_rps: 100.0,
            rate_limit_burst: 200,
            rate_limit_max_entries: 10_000,
        };
        let state = Arc::new(AppState {
            auth: AuthProvider::from_config(&cfg).unwrap(),
            store: StoreBackend::Memory(MemoryGatewayStore::new()),
            telemetry: Telemetry::new(),
            require_persistence: false,
        });
        let admin_tok = sign_token(secret, ADMIN_JWT_AUDIENCE, vec!["gateway.admin"]);
        let runtime_tok = sign_token(secret, RUNTIME_JWT_AUDIENCE, vec!["gateway.admin"]);
        (build_router(state.clone()), state, admin_tok, runtime_tok)
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn runtime_router_returns_404_for_admin_routes_and_metrics_is_separate() {
        let (app, state, token) = build_test_app(true);
        let id = Uuid::new_v4();
        for uri in [
            "/admin/executions".to_string(),
            format!("/admin/tasks/{id}/cancel"),
            format!("/admin/tasks/{id}/cancel/"),
            format!("/admin/tasks/{id}/executions/{id}/resolve"),
            format!("/admin/tasks/{id}/executions/{id}/resolve/"),
            "/metrics".to_string(),
        ] {
            let method = if uri == "/metrics" || uri == "/admin/executions" {
                "GET"
            } else {
                "POST"
            };
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(&uri)
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "uri={uri}");
        }

        let metrics_resp = build_metrics_router(state)
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn runtime_rate_limiter_enforces_429_retry_after_metrics_and_skips_health() {
        let secret = "rust-unit-test-secret-at-least-32-bytes";
        let cfg = GatewayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            metrics_bind_addr: "127.0.0.1:0".to_string(),
            database_url: None,
            admin_database_url: None,
            require_persistence: false,
            jwt_secret: Some(secret.to_string()),
            jwt_allow_hs256: true,
            jwt_jwks_file: None,
            jwt_jwks_url: None,
            jwt_jwks_allow_http: false,
            jwt_jwks_allowed_hosts: vec![],
            jwt_issuer: Some("unit-iss".to_string()),
            jwt_audience: Some(RUNTIME_JWT_AUDIENCE.to_string()),
            jwt_jwks_cache_ttl_seconds: 300,
            jwt_jwks_refresh_cooldown_seconds: 0,
            jwt_jwks_timeout_seconds: 5,
            task_context_keyring_file: None,
            task_context_key_id: None,
            task_context_private_key_pem: None,
            task_context_issuer: Some("agent-gateway".to_string()),
            task_context_audience: Some("agent-worker".to_string()),
            max_tool_calls: 5,
            max_budget_usd: Decimal::from_str("1.0").unwrap(),
            rate_limit_rps: 1.0,
            rate_limit_burst: 2,
            rate_limit_max_entries: 100,
        };
        let state = Arc::new(AppState {
            auth: AuthProvider::from_config(&cfg).unwrap(),
            signer: SigningKeyringProvider::unconfigured(),
            policy: PolicyEngine::new(false),
            rate_limiter: RateLimiter::new(1.0, 2, 100),
            store: StoreBackend::Memory(MemoryGatewayStore::new()),
            telemetry: Telemetry::new(),
            require_persistence: false,
            max_tool_calls: cfg.max_tool_calls,
            max_budget_usd: cfg.max_budget_usd,
        });
        let app = build_router(state.clone());
        let token_a = sign_token(secret, RUNTIME_JWT_AUDIENCE, vec![]);

        // First 2 requests consume burst -> 201 Created.
        for i in 0..2 {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/tasks")
                        .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({"agent_id": "agent-a", "name": format!("rl-{i}")})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
        }

        // 3rd request hits 429 Too Many Requests with integer Retry-After >= 1.
        let limited = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/tasks")
                    .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({"agent_id": "agent-a", "name": "rl-2"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = limited
            .headers()
            .get(header::RETRY_AFTER)
            .expect("Retry-After header required")
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(retry_after >= 1);

        // Health endpoint is never rate-limited.
        let live_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(live_resp.status(), StatusCode::OK);

        // Metric incremented without high-cardinality labels.
        let m_body = build_metrics_router(state)
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let m_text = String::from_utf8(m_body.to_vec()).unwrap();
        assert!(m_text.contains("agent_gateway_rate_limited_total 1"));
        assert!(!m_text.contains("tenant_id"));
        assert!(!m_text.contains("agent_id"));
    }

    #[cfg(feature = "admin")]
    #[tokio::test]
    async fn admin_router_returns_404_for_runtime_routes_and_rejects_runtime_audience() {
        let (app, state, admin_tok, runtime_tok) = build_admin_test_app();
        // Validate GET /admin/executions parameter validation (400 Bad Request) and auth.
        for bad_uri in [
            "/admin/executions?status=RUNNING",
            "/admin/executions?status=PENDING",
            "/admin/executions?status=",
            "/admin/executions?status=AWAITING_APPROVAL&limit=0",
            "/admin/executions?status=AWAITING_APPROVAL&limit=101",
            "/admin/executions?status=AWAITING_APPROVAL&limit=-5",
            "/admin/executions?status=AWAITING_APPROVAL&limit=abc",
        ] {
            let bad_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(bad_uri)
                        .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                bad_resp.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_uri}"
            );
        }
        let ok_q = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/admin/executions?status=OUTCOME_UNKNOWN&limit=10")
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_q.status(), StatusCode::OK);
        let id = Uuid::new_v4();
        for (method, uri) in [
            ("POST", "/tasks".to_string()),
            ("POST", "/tasks/".to_string()),
            ("GET", format!("/tasks/{id}")),
            ("POST", format!("/tasks/{id}/cancel")),
            ("POST", format!("/tasks/{id}/tools/execute")),
            ("GET", "/audit".to_string()),
            ("GET", "/metrics".to_string()),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(&uri)
                        .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "uri={uri}");
        }

        // Runtime audience token must be rejected with 401 on admin endpoint.
        let cross_aud = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/tasks/{id}/cancel"))
                    .header(header::AUTHORIZATION, format!("Bearer {runtime_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_aud.status(), StatusCode::UNAUTHORIZED);

        // Admin metrics listener works independently on dedicated router.
        let metrics_resp = build_metrics_router(state)
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn execute_tool_fails_closed_with_sanitized_503_when_audit_write_fails() {
        let (app, state, token) = build_test_app(true);
        let mem = match &state.store {
            StoreBackend::Memory(m) => m,
            StoreBackend::Postgres(_) => unreachable!(),
        };
        let task = mem
            .create_task("tenant-a", "agent-a", "audit-fail", None, "user-1", "t1")
            .unwrap();
        mem.set_fail_audit(true);

        let allow_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{}/tools/execute", task.task_id))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"tool":"math.add","action":"add","cost_usd":"0.1"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allow_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value =
            serde_json::from_slice(&allow_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(body["detail"], "Task store unavailable");
        assert!(
            !body.to_string().contains("simulated-audit-failure"),
            "internal store error leaked in HTTP response"
        );
        let after = mem.get_task("tenant-a", task.task_id).unwrap().unwrap();
        assert_eq!(after.tool_calls, 0);
        assert_eq!(after.budget_usd, Decimal::ZERO);

        let deny_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{}/tools/execute", task.task_id))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"tool":"kubernetes.delete","action":"del"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let deny_body: Value =
            serde_json::from_slice(&deny_resp.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(deny_body["detail"], "Task store unavailable");
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn cancel_task_endpoint_returns_409_for_terminal_states() {
        let (app, state, token) = build_test_app(true);
        let mem = match &state.store {
            StoreBackend::Memory(m) => m,
            StoreBackend::Postgres(_) => unreachable!(),
        };
        for terminal in [
            TaskStatus::Succeeded,
            TaskStatus::Failed,
            TaskStatus::Cancelled,
            TaskStatus::TimedOut,
        ] {
            let task = mem
                .create_task("tenant-a", "agent-a", "term-http", None, "user-1", "t1")
                .unwrap();
            mem.set_task_status(task.task_id, terminal);
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/tasks/{}/cancel", task.task_id))
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::CONFLICT);
        }
    }

    #[cfg(feature = "runtime")]
    #[tokio::test]
    async fn hs256_disabled_is_not_ready_and_rejects_requests() {
        let (app, _state, token) = build_test_app(false);
        let ready = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);

        let create = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/tasks")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"agent_id":"agent-a","name":"t"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
