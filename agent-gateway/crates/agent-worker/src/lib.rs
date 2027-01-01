pub mod circuit_breaker;
pub mod fs_tools;
pub mod mcp_tools;
pub mod redis_streams;
pub mod task_context;
pub mod tools;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use prometheus::{Encoder, IntCounter, IntCounterVec, Opts, Registry, TextEncoder};
use rust_decimal::Decimal;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row, Transaction};
use thiserror::Error;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};
use crate::fs_tools::{
    FsToolsConfig, VaultReadHandler, WorkspaceReadHandler, WorkspaceWriteHandler,
};
use crate::mcp_tools::{McpConfig, McpToolHandler};
use crate::redis_streams::{RedisEndpoint, RedisStreamsClient, StreamEntry};
use crate::task_context::{TaskContextError, TaskContextVerifierConfig, verify_task_context};
use crate::tools::{ToolContext, ToolError, ToolRegistry};

pub const TERMINAL_OR_AMBIGUOUS_STATUSES: &[&str] = &[
    "SUCCEEDED",
    "DENIED",
    "CANCELLED",
    "FAILED",
    "OUTCOME_UNKNOWN",
];

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("redis error: {0}")]
    Redis(#[from] redis_streams::RedisError),
    #[error("task context error: {0}")]
    TaskContext(#[from] TaskContextError),
    #[error("stale execution lease: {0}")]
    StaleLease(String),
    #[error("invalid message: {0}")]
    InvalidMessage(String),
}

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub database_url: String,
    pub redis: RedisEndpoint,
    pub stream_name: String,
    pub dlq_name: String,
    pub consumer_group: String,
    pub consumer_name: String,
    pub max_attempts: i32,
    pub lease_seconds: i64,
    pub heartbeat_interval_seconds: f64,
    pub claim_idle_ms: u64,
    pub claim_count: usize,
    pub task_context: TaskContextVerifierConfig,
    pub circuit_breaker: CircuitBreakerConfig,
    pub fs_tools: FsToolsConfig,
    pub mcp: McpConfig,
    pub metrics_bind_addr: String,
    pub metrics_port: u16,
}

#[derive(Clone)]
pub struct WorkerRuntime {
    pub registry: ToolRegistry,
    pub circuit_breaker: Arc<CircuitBreaker>,
}

impl WorkerRuntime {
    pub fn new(cb_cfg: &CircuitBreakerConfig) -> Result<Self, WorkerError> {
        let circuit_breaker =
            Arc::new(CircuitBreaker::new(cb_cfg.clone()).map_err(WorkerError::Config)?);
        Ok(Self {
            registry: ToolRegistry::with_builtins(),
            circuit_breaker,
        })
    }

    pub fn from_config(cfg: &WorkerConfig) -> Result<Self, WorkerError> {
        let mut runtime = Self::new(&cfg.circuit_breaker)?;
        if let Some(ws_root) = &cfg.fs_tools.workspace_root {
            runtime.registry.register(Arc::new(
                WorkspaceReadHandler::new(ws_root.clone()).map_err(WorkerError::Config)?,
            ));
            runtime.registry.register(Arc::new(
                WorkspaceWriteHandler::new(ws_root.clone()).map_err(WorkerError::Config)?,
            ));
        }
        if let Some(vault_root) = &cfg.fs_tools.vault_root {
            runtime.registry.register(Arc::new(
                VaultReadHandler::new(vault_root.clone()).map_err(WorkerError::Config)?,
            ));
        }
        for spec in &cfg.mcp.tools {
            runtime
                .registry
                .register(Arc::new(McpToolHandler::new(spec.clone())));
        }
        Ok(runtime)
    }
}

impl WorkerConfig {
    pub fn from_env() -> Result<Self, WorkerError> {
        let database_url = std::env::var("DATABASE_URL")
            .map_err(|_| WorkerError::Config("DATABASE_URL is required".into()))?;
        let redis_url = std::env::var("REDIS_URL")
            .map_err(|_| WorkerError::Config("REDIS_URL is required".into()))?;
        let ca_cert = std::env::var("REDIS_TLS_CA_CERT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let require_tls = std::env::var("REDIS_REQUIRE_TLS").as_deref() == Ok("1");
        let redis = RedisEndpoint::parse(&redis_url, ca_cert, require_tls)?;

        let stream_name =
            std::env::var("STREAM_NAME").unwrap_or_else(|_| "gateway.tasks".to_string());
        let dlq_name = format!("{stream_name}.dlq");
        let consumer_group =
            std::env::var("CONSUMER_GROUP").unwrap_or_else(|_| "gateway-workers".to_string());
        let prefix = std::env::var("WORKER_ID").unwrap_or_else(|_| "worker".to_string());
        let consumer_name = format!("{prefix}:{}", Uuid::new_v4());
        let max_attempts = parse_pos_i64("MAX_ATTEMPTS", 3) as i32;
        let lease_seconds = parse_pos_i64("EXECUTION_LEASE_SECONDS", 30);
        let default_hb = (lease_seconds as f64 / 3.0).max(1.0);
        let heartbeat_interval_seconds = std::env::var("EXECUTION_HEARTBEAT_INTERVAL_SECONDS")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|&v| v.is_finite() && v >= 0.05)
            .unwrap_or(default_hb);
        let claim_idle_ms = std::env::var("CLAIM_IDLE_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(60_000);
        let claim_count = parse_pos_i64("CLAIM_COUNT", 20) as usize;
        let task_context = TaskContextVerifierConfig::from_env()?;
        let circuit_breaker = CircuitBreakerConfig::from_env().map_err(WorkerError::Config)?;
        let fs_tools = FsToolsConfig::from_env().map_err(WorkerError::Config)?;
        let mcp = McpConfig::from_env().map_err(WorkerError::Config)?;
        let metrics_bind_addr =
            std::env::var("METRICS_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0".to_string());
        let metrics_port = std::env::var("METRICS_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(9090);

        Ok(Self {
            database_url,
            redis,
            stream_name,
            dlq_name,
            consumer_group,
            consumer_name,
            max_attempts,
            lease_seconds,
            heartbeat_interval_seconds,
            claim_idle_ms,
            claim_count,
            task_context,
            circuit_breaker,
            fs_tools,
            mcp,
            metrics_bind_addr,
            metrics_port,
        })
    }
}

fn parse_pos_i64(var: &str, default: i64) -> i64 {
    std::env::var(var)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(default)
}

#[derive(Clone)]
pub struct WorkerMetrics {
    registry: Registry,
    pub jobs_total: IntCounterVec,
    pub circuit_breaker_rejections_total: IntCounter,
}

impl WorkerMetrics {
    pub fn new() -> Self {
        let registry = Registry::new();
        let jobs_total = IntCounterVec::new(
            Opts::new(
                "agent_gateway_worker_jobs_total",
                "Worker execution outcomes",
            ),
            &["outcome"],
        )
        .expect("valid prometheus counter");
        let circuit_breaker_rejections_total = IntCounter::new(
            "agent_gateway_worker_circuit_breaker_rejections_total",
            "Total tool executions fast-failed to RETRY_WAIT due to open per-host circuit breaker",
        )
        .expect("valid prometheus counter");
        registry
            .register(Box::new(jobs_total.clone()))
            .expect("register counter");
        registry
            .register(Box::new(circuit_breaker_rejections_total.clone()))
            .expect("register counter");
        Self {
            registry,
            jobs_total,
            circuit_breaker_rejections_total,
        }
    }

    pub fn render(&self) -> String {
        let encoder = TextEncoder::new();
        let mut buf = Vec::new();
        let families = self.registry.gather();
        let _ = encoder.encode(&families, &mut buf);
        String::from_utf8(buf).unwrap_or_default()
    }
}

impl Default for WorkerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

pub fn build_metrics_router(metrics: Arc<WorkerMetrics>) -> Router {
    Router::new()
        .route("/health/live", get(|| async { (StatusCode::OK, "ok") }))
        .route(
            "/metrics",
            get(move || {
                let m = metrics.clone();
                async move { (StatusCode::OK, m.render()) }
            }),
        )
}

pub async fn connect_pool(database_url: &str) -> Result<PgPool, WorkerError> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(database_url)
        .await?;
    Ok(pool)
}

pub async fn list_tenants(pool: &PgPool) -> Result<Vec<Uuid>, WorkerError> {
    let rows = sqlx::query("SELECT id FROM app.list_tenant_ids()")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| r.get::<Uuid, _>("id")).collect())
}

async fn begin_tenant_tx(
    pool: &PgPool,
    tenant_id: Uuid,
) -> Result<Transaction<'_, Postgres>, WorkerError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

async fn write_audit(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    task_id: Uuid,
    action: &str,
    execution_id: Uuid,
    context_jti: Option<&str>,
) -> Result<(), WorkerError> {
    sqlx::query(
        "INSERT INTO security_audit(tenant_id, task_id, action, metadata) VALUES ($1, $2, $3, $4)",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(action)
    .bind(json!({
        "execution_id": execution_id.to_string(),
        "context_jti": context_jti,
    }))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn enqueue_outbox(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    task_id: Uuid,
    execution_id: Uuid,
    event_type: &str,
) -> Result<(), WorkerError> {
    sqlx::query(
        "INSERT INTO outbox_events(tenant_id, task_id, event_type, payload) VALUES ($1, $2, $3, $4)",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(event_type)
    .bind(json!({ "execution_id": execution_id.to_string() }))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn reserve_budget(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    task_id: Uuid,
    execution_id: Uuid,
    cost: Decimal,
    fencing_token: i64,
) -> Result<bool, WorkerError> {
    let existing = sqlx::query(
        "SELECT status, amount, fencing_token FROM budget_reservations WHERE tenant_id = $1 AND execution_id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(execution_id)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(row) = existing {
        let status: String = row.get("status");
        let existing_amount: Decimal = row.get("amount");
        if status == "RESERVED" {
            let adopted = sqlx::query(
                "UPDATE budget_reservations SET fencing_token = $1 \
                 WHERE tenant_id = $2 AND execution_id = $3 AND status = 'RESERVED' AND fencing_token < $1 \
                 RETURNING id",
            )
            .bind(fencing_token)
            .bind(tenant_id)
            .bind(execution_id)
            .fetch_optional(&mut **tx)
            .await?;
            if adopted.is_none() {
                return Err(WorkerError::StaleLease(
                    "Could not adopt active budget reservation".into(),
                ));
            }
            return Ok(true);
        }
        if status == "SETTLED" {
            return Err(WorkerError::StaleLease(
                "Budget reservation is already settled".into(),
            ));
        }
        // RELEASED: re-reserve atomically on tasks
        let bumped = sqlx::query(
            "UPDATE tasks SET used_tool_calls = used_tool_calls + 1, \
             budget_reserved = budget_reserved + $1, updated_at = now() \
             WHERE tenant_id = $2 AND id = $3 AND status IN ('PENDING', 'QUEUED', 'RUNNING') \
               AND cancel_requested_at IS NULL AND used_tool_calls < max_tool_calls \
               AND budget_reserved + budget_spent + $1 <= budget_limit \
             RETURNING id",
        )
        .bind(cost)
        .bind(tenant_id)
        .bind(task_id)
        .fetch_optional(&mut **tx)
        .await?;
        if bumped.is_none() {
            return Ok(false);
        }
        if existing_amount != cost {
            return Err(WorkerError::InvalidMessage(
                "Released budget reservation amount mismatch".into(),
            ));
        }
        let re_res = sqlx::query(
            "UPDATE budget_reservations SET status = 'RESERVED', fencing_token = $1 \
             WHERE tenant_id = $2 AND execution_id = $3 AND status = 'RELEASED' AND fencing_token < $1 \
             RETURNING id",
        )
        .bind(fencing_token)
        .bind(tenant_id)
        .bind(execution_id)
        .fetch_optional(&mut **tx)
        .await?;
        if re_res.is_none() {
            return Err(WorkerError::StaleLease(
                "Could not re-reserve budget reservation".into(),
            ));
        }
        sqlx::query(
            "UPDATE tool_executions SET reserved_cost = $1 WHERE tenant_id = $2 AND id = $3",
        )
        .bind(cost)
        .bind(tenant_id)
        .bind(execution_id)
        .execute(&mut **tx)
        .await?;
        return Ok(true);
    }

    let bumped = sqlx::query(
        "UPDATE tasks SET used_tool_calls = used_tool_calls + 1, \
         budget_reserved = budget_reserved + $1, updated_at = now() \
         WHERE tenant_id = $2 AND id = $3 AND status IN ('PENDING', 'QUEUED', 'RUNNING') \
           AND cancel_requested_at IS NULL AND used_tool_calls < max_tool_calls \
           AND budget_reserved + budget_spent + $1 <= budget_limit \
         RETURNING id",
    )
    .bind(cost)
    .bind(tenant_id)
    .bind(task_id)
    .fetch_optional(&mut **tx)
    .await?;
    if bumped.is_none() {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO budget_reservations(tenant_id, execution_id, amount, status, fencing_token) \
         VALUES ($1, $2, $3, 'RESERVED', $4)",
    )
    .bind(tenant_id)
    .bind(execution_id)
    .bind(cost)
    .bind(fencing_token)
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE tool_executions SET reserved_cost = $1 WHERE tenant_id = $2 AND id = $3")
        .bind(cost)
        .bind(tenant_id)
        .bind(execution_id)
        .execute(&mut **tx)
        .await?;
    Ok(true)
}

async fn release_or_settle_budget(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    task_id: Uuid,
    execution_id: Uuid,
    success: bool,
    fencing_token: i64,
) -> Result<(), WorkerError> {
    let new_status = if success { "SETTLED" } else { "RELEASED" };
    let row = sqlx::query(
        "UPDATE budget_reservations SET status = $1 \
         WHERE tenant_id = $2 AND execution_id = $3 AND status = 'RESERVED' AND fencing_token = $4 \
         RETURNING amount",
    )
    .bind(new_status)
    .bind(tenant_id)
    .bind(execution_id)
    .bind(fencing_token)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(r) = row else {
        return Err(WorkerError::StaleLease(
            "Budget reservation lease/token mismatch".into(),
        ));
    };
    let amount: Decimal = r.get("amount");
    let spent_delta = if success { amount } else { Decimal::ZERO };
    sqlx::query(
        "UPDATE tasks SET budget_reserved = budget_reserved - $1, \
         budget_spent = budget_spent + $2, updated_at = now() \
         WHERE tenant_id = $3 AND id = $4",
    )
    .bind(amount)
    .bind(spent_delta)
    .bind(tenant_id)
    .bind(task_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn acquire_execution_lease(
    pool: &PgPool,
    tenant_id: Uuid,
    task_id: Uuid,
    execution_id: Uuid,
    owner: &str,
    lease_seconds: i64,
) -> Result<Option<i64>, WorkerError> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let row = sqlx::query(
        r#"
        UPDATE tool_executions
        SET status = 'RUNNING',
            lease_owner = $1,
            lease_until = now() + (interval '1 second' * $2),
            fencing_token = fencing_token + 1,
            attempt_count = attempt_count + 1
        WHERE tenant_id = $3 AND task_id = $4 AND id = $5
          AND status IN ('PENDING', 'RUNNING')
          AND (lease_until IS NULL OR lease_until <= now())
        RETURNING fencing_token
        "#,
    )
    .bind(owner)
    .bind(lease_seconds)
    .bind(tenant_id)
    .bind(task_id)
    .bind(execution_id)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(r) = row {
        let token: i64 = r.get("fencing_token");
        tx.commit().await?;
        return Ok(Some(token));
    }

    let current = sqlx::query(
        "SELECT status FROM tool_executions WHERE tenant_id = $1 AND task_id = $2 AND id = $3",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(execution_id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;

    if current.is_none() {
        return Err(WorkerError::InvalidMessage(
            "Unknown execution / tenant".into(),
        ));
    }
    Ok(None)
}

async fn release_execution_lease(
    pool: &PgPool,
    tenant_id: Uuid,
    task_id: Uuid,
    execution_id: Uuid,
    owner: &str,
    token: i64,
) -> Result<bool, WorkerError> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let row = sqlx::query(
        "UPDATE tool_executions SET status = 'PENDING', lease_owner = NULL, lease_until = NULL \
         WHERE tenant_id = $1 AND task_id = $2 AND id = $3 AND status = 'RUNNING' \
           AND lease_owner = $4 AND fencing_token = $5 RETURNING id",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(execution_id)
    .bind(owner)
    .bind(token)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.is_some())
}

async fn renew_execution_lease(
    pool: &PgPool,
    tenant_id: Uuid,
    task_id: Uuid,
    execution_id: Uuid,
    owner: &str,
    token: i64,
    lease_seconds: i64,
) -> Result<bool, WorkerError> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let row = sqlx::query(
        "UPDATE tool_executions SET lease_until = now() + (interval '1 second' * $1) \
         WHERE tenant_id = $2 AND task_id = $3 AND id = $4 AND status = 'RUNNING' \
           AND lease_owner = $5 AND fencing_token = $6 AND lease_until > now() \
         RETURNING lease_until",
    )
    .bind(lease_seconds)
    .bind(tenant_id)
    .bind(task_id)
    .bind(execution_id)
    .bind(owner)
    .bind(token)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.is_some())
}

#[allow(clippy::too_many_arguments)]
async fn finalize_execution(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    task_id: Uuid,
    execution_id: Uuid,
    owner: &str,
    token: i64,
    outcome: &str,
    result: Option<&Value>,
) -> Result<bool, WorkerError> {
    let row = sqlx::query(
        r#"
        UPDATE tool_executions
        SET status = $1,
            completed_at = now(),
            result = $2,
            lease_owner = NULL,
            lease_until = NULL
        WHERE tenant_id = $3 AND task_id = $4 AND id = $5
          AND status = 'RUNNING' AND lease_owner = $6 AND fencing_token = $7
          AND lease_until > now()
        RETURNING id
        "#,
    )
    .bind(outcome)
    .bind(result)
    .bind(tenant_id)
    .bind(task_id)
    .bind(execution_id)
    .bind(owner)
    .bind(token)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.is_some())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessOutcome {
    Succeeded,
    Denied,
    Cancelled,
    Failed,
    RetryWait,
    OutcomeUnknown,
    Terminal,
    Waiting,
    LeaseConflict,
}

pub async fn process_message(
    pool: &PgPool,
    fields: &BTreeMap<String, String>,
    cfg: &WorkerConfig,
    metrics: &WorkerMetrics,
) -> Result<ProcessOutcome, WorkerError> {
    let runtime = WorkerRuntime::from_config(cfg)?;
    process_message_with_runtime(pool, fields, cfg, metrics, &runtime).await
}

pub async fn process_message_with_runtime(
    pool: &PgPool,
    fields: &BTreeMap<String, String>,
    cfg: &WorkerConfig,
    metrics: &WorkerMetrics,
    runtime: &WorkerRuntime,
) -> Result<ProcessOutcome, WorkerError> {
    let tenant_id = parse_field_uuid(fields, "tenant_id")?;
    let task_id = parse_field_uuid(fields, "task_id")?;
    let execution_id = parse_field_uuid(fields, "execution_id")?;
    let owner = &cfg.consumer_name;

    let Some(fencing_token) = acquire_execution_lease(
        pool,
        tenant_id,
        task_id,
        execution_id,
        owner,
        cfg.lease_seconds,
    )
    .await?
    else {
        let mut tx = begin_tenant_tx(pool, tenant_id).await?;
        let row = sqlx::query(
            "SELECT status FROM tool_executions WHERE tenant_id = $1 AND task_id = $2 AND id = $3",
        )
        .bind(tenant_id)
        .bind(task_id)
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let Some(r) = row else {
            return Err(WorkerError::InvalidMessage(
                "Unknown execution / tenant".into(),
            ));
        };
        let status: String = r.get("status");
        if TERMINAL_OR_AMBIGUOUS_STATUSES.contains(&status.as_str()) {
            return Ok(ProcessOutcome::Terminal);
        }
        if status == "RETRY_WAIT" {
            return Ok(ProcessOutcome::Waiting);
        }
        metrics
            .jobs_total
            .with_label_values(&["lease_conflict"])
            .inc();
        return Ok(ProcessOutcome::LeaseConflict);
    };

    // Tx 1: Canonical lock order (tasks FOR UPDATE -> tool_executions FOR UPDATE), verify JWT & policy, reserve budget.
    let (prepared, estimated_cost, context_jti) = {
        let mut tx = begin_tenant_tx(pool, tenant_id).await?;
        let task_row = sqlx::query(
            "SELECT status, cancel_requested_at IS NOT NULL AS is_cancelled, agent_id \
             FROM tasks WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(tr) = task_row else {
            return Err(WorkerError::InvalidMessage(
                "Unknown execution / tenant".into(),
            ));
        };
        let task_status: String = tr.get("status");
        let is_cancelled: bool = tr.get("is_cancelled");
        let task_agent: Uuid = tr.get("agent_id");

        let exec_row = sqlx::query(
            "SELECT status, tool_name, request_payload, estimated_cost, policy_version, \
             signed_task_context, lease_owner, lease_until IS NOT NULL AS has_lease, fencing_token \
             FROM tool_executions WHERE tenant_id = $1 AND task_id = $2 AND id = $3 FOR UPDATE",
        )
        .bind(tenant_id)
        .bind(task_id)
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(er) = exec_row else {
            return Err(WorkerError::InvalidMessage(
                "Unknown execution / tenant".into(),
            ));
        };
        let status: String = er.get("status");
        let tool: String = er.get("tool_name");
        let request_payload: Value = er.get("request_payload");
        let estimated_cost: Decimal = er.get("estimated_cost");
        let execution_policy: String = er.get("policy_version");
        let stored_context: String = er.get("signed_task_context");
        let lease_owner: Option<String> = er.get("lease_owner");
        let has_lease: bool = er.get("has_lease");
        let current_token: i64 = er.get("fencing_token");

        let pol_row = sqlx::query(
            "SELECT enabled, policy_version FROM tenant_tool_policies WHERE tenant_id = $1 AND tool_name = $2",
        )
        .bind(tenant_id)
        .bind(&tool)
        .fetch_optional(&mut *tx)
        .await?;
        let (policy_enabled, current_policy) = match pol_row {
            Some(pr) => (
                Some(pr.get::<bool, _>("enabled")),
                Some(pr.get::<String, _>("policy_version")),
            ),
            None => (None, None),
        };

        if TERMINAL_OR_AMBIGUOUS_STATUSES.contains(&status.as_str()) {
            tx.commit().await?;
            return Ok(ProcessOutcome::Terminal);
        }
        if status == "RETRY_WAIT" {
            tx.commit().await?;
            return Ok(ProcessOutcome::Waiting);
        }
        if status != "RUNNING"
            || lease_owner.as_deref() != Some(owner.as_str())
            || current_token != fencing_token
            || !has_lease
        {
            return Err(WorkerError::StaleLease(
                "Execution requires reconciliation".into(),
            ));
        }

        let context = match verify_task_context(
            &stored_context,
            tenant_id,
            task_id,
            execution_id,
            &request_payload,
            &cfg.task_context,
        ) {
            Ok(c) => c,
            Err(e @ (TaskContextError::Config(_) | TaskContextError::Expired)) => {
                drop(tx);
                let _ = release_execution_lease(
                    pool,
                    tenant_id,
                    task_id,
                    execution_id,
                    owner,
                    fencing_token,
                )
                .await;
                return Err(WorkerError::TaskContext(e));
            }
            Err(TaskContextError::Invalid(_)) => {
                if !finalize_execution(
                    &mut tx,
                    tenant_id,
                    task_id,
                    execution_id,
                    owner,
                    fencing_token,
                    "DENIED",
                    None,
                )
                .await?
                {
                    return Err(WorkerError::StaleLease(
                        "Execution lease expired before denial commit".into(),
                    ));
                }
                write_audit(
                    &mut tx,
                    tenant_id,
                    task_id,
                    "worker.context_denied",
                    execution_id,
                    None,
                )
                .await?;
                tx.commit().await?;
                return Ok(ProcessOutcome::Denied);
            }
        };

        let required_tool_perm = format!("tool:{tool}");
        let mut early_outcome: Option<&'static str> = None;
        if is_cancelled || task_status == "CANCEL_REQUESTED" {
            early_outcome = Some("CANCELLED");
        } else if context.agent_id != task_agent.to_string()
            || context.policy_version != execution_policy
            || current_policy.as_deref() != Some(execution_policy.as_str())
            || policy_enabled != Some(true)
            || !context.permissions.iter().any(|p| p == "tools:execute")
            || !context.permissions.iter().any(|p| p == &required_tool_perm)
            || !context.allowed_tools.iter().any(|t| t == &tool)
            || !runtime.registry.is_supported(&tool)
        {
            early_outcome = Some("DENIED");
        }

        let prepared = if early_outcome.is_none() {
            match runtime.registry.validate(&tool, &request_payload) {
                Ok(p) => {
                    if !reserve_budget(
                        &mut tx,
                        tenant_id,
                        task_id,
                        execution_id,
                        estimated_cost,
                        fencing_token,
                    )
                    .await?
                    {
                        early_outcome = Some("DENIED");
                        None
                    } else {
                        Some(p)
                    }
                }
                Err(_) => {
                    early_outcome = Some("DENIED");
                    None
                }
            }
        } else {
            None
        };

        if let Some(outcome) = early_outcome {
            if !finalize_execution(
                &mut tx,
                tenant_id,
                task_id,
                execution_id,
                owner,
                fencing_token,
                outcome,
                None,
            )
            .await?
            {
                return Err(WorkerError::StaleLease(
                    "Execution lease expired before result commit".into(),
                ));
            }
            let action = format!("worker.{}", outcome.to_ascii_lowercase());
            write_audit(
                &mut tx,
                tenant_id,
                task_id,
                &action,
                execution_id,
                Some(&context.jti),
            )
            .await?;
            tx.commit().await?;
            return Ok(if outcome == "CANCELLED" {
                ProcessOutcome::Cancelled
            } else {
                ProcessOutcome::Denied
            });
        }

        tx.commit().await?;
        (
            prepared.expect("validated tool"),
            estimated_cost,
            context.jti,
        )
    };

    // Phase 2: Execute tool outside PostgreSQL transaction with async lease heartbeat.
    let lease_lost = Arc::new(AtomicBool::new(false));
    let hb_stop = Arc::new(AtomicBool::new(false));
    let hb_handle = {
        let pool_c = pool.clone();
        let owner_c = owner.clone();
        let lost_c = lease_lost.clone();
        let stop_c = hb_stop.clone();
        let interval = Duration::from_secs_f64(cfg.heartbeat_interval_seconds);
        let lease_secs = cfg.lease_seconds;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                if stop_c.load(Ordering::Relaxed) {
                    break;
                }
                match renew_execution_lease(
                    &pool_c,
                    tenant_id,
                    task_id,
                    execution_id,
                    &owner_c,
                    fencing_token,
                    lease_secs,
                )
                .await
                {
                    Ok(true) => {}
                    _ => {
                        lost_c.store(true, Ordering::SeqCst);
                        break;
                    }
                }
            }
        })
    };

    let tool_ctx = ToolContext {
        tenant_id,
        task_id,
        execution_id,
        fencing_token,
        circuit_breaker: runtime.circuit_breaker.clone(),
    };
    let exec_res = runtime.registry.execute(prepared, &tool_ctx).await;
    hb_stop.store(true, Ordering::SeqCst);
    hb_handle.abort();

    let result = match exec_res {
        Ok(val) => {
            if lease_lost.load(Ordering::SeqCst) {
                return Err(WorkerError::StaleLease(
                    "Execution lease lost during tool execution".into(),
                ));
            }
            val
        }
        Err(ToolError::StaleFencingToken) => {
            return Err(WorkerError::StaleLease(
                "External target rejected stale fencing token".into(),
            ));
        }
        Err(ToolError::CircuitOpen {
            host,
            retry_after_secs,
        }) => {
            // Safe fail-fast transition: no external network request was sent, so moving to
            // RETRY_WAIT preserves budget_reservations in RESERVED without risking duplicate
            // side effects or burning used_tool_calls.
            let mut tx = begin_tenant_tx(pool, tenant_id).await?;
            let delay_secs = retry_after_secs.clamp(1, 3600) as i64;
            let err_short: String = format!("circuit_open:{host}")
                .chars()
                .filter(|c| !c.is_control())
                .take(128)
                .collect();
            let row = sqlx::query(
                "UPDATE tool_executions SET status = 'RETRY_WAIT', \
                 next_attempt_at = now() + (interval '1 second' * $1), \
                 last_error = $2, lease_owner = NULL, lease_until = NULL \
                 WHERE tenant_id = $3 AND task_id = $4 AND id = $5 AND status = 'RUNNING' \
                   AND lease_owner = $6 AND fencing_token = $7 AND lease_until > now() \
                 RETURNING id",
            )
            .bind(delay_secs)
            .bind(&err_short)
            .bind(tenant_id)
            .bind(task_id)
            .bind(execution_id)
            .bind(owner)
            .bind(fencing_token)
            .fetch_optional(&mut *tx)
            .await?;
            if row.is_none() {
                return Err(WorkerError::StaleLease(
                    "Execution lease expired before RETRY_WAIT commit".into(),
                ));
            }
            write_audit(
                &mut tx,
                tenant_id,
                task_id,
                "worker.circuit_open_retry",
                execution_id,
                Some(&context_jti),
            )
            .await?;
            tx.commit().await?;
            metrics.circuit_breaker_rejections_total.inc();
            metrics
                .jobs_total
                .with_label_values(&["circuit_open_retry"])
                .inc();
            return Ok(ProcessOutcome::RetryWait);
        }
        Err(ToolError::ExternalUnknown(msg)) => {
            let mut tx = begin_tenant_tx(pool, tenant_id).await?;
            let err_short: String = msg.chars().take(128).collect();
            let row = sqlx::query(
                "UPDATE tool_executions SET status = 'OUTCOME_UNKNOWN', last_error = $1, \
                 lease_owner = NULL, lease_until = NULL \
                 WHERE tenant_id = $2 AND task_id = $3 AND id = $4 AND status = 'RUNNING' \
                   AND lease_owner = $5 AND fencing_token = $6 AND lease_until > now() \
                 RETURNING id",
            )
            .bind(&err_short)
            .bind(tenant_id)
            .bind(task_id)
            .bind(execution_id)
            .bind(owner)
            .bind(fencing_token)
            .fetch_optional(&mut *tx)
            .await?;
            if row.is_none() {
                return Err(WorkerError::StaleLease(
                    "Execution lease expired before OUTCOME_UNKNOWN commit".into(),
                ));
            }
            // Keep budget_reservations frozen in RESERVED until operator resolution.
            write_audit(
                &mut tx,
                tenant_id,
                task_id,
                "worker.outcome_unknown",
                execution_id,
                Some(&context_jti),
            )
            .await?;
            tx.commit().await?;
            metrics
                .jobs_total
                .with_label_values(&["outcome_unknown"])
                .inc();
            return Ok(ProcessOutcome::OutcomeUnknown);
        }
        Err(ToolError::ExternalClient(msg)) | Err(ToolError::InvalidArguments(msg)) => {
            let mut tx = begin_tenant_tx(pool, tenant_id).await?;
            if !finalize_execution(
                &mut tx,
                tenant_id,
                task_id,
                execution_id,
                owner,
                fencing_token,
                "FAILED",
                None,
            )
            .await?
            {
                return Err(WorkerError::StaleLease(
                    "Execution lease expired before client-error commit".into(),
                ));
            }
            let err_short: String = msg.chars().take(128).collect();
            sqlx::query(
                "UPDATE tool_executions SET last_error = $1 WHERE tenant_id = $2 AND task_id = $3 AND id = $4",
            )
            .bind(&err_short)
            .bind(tenant_id)
            .bind(task_id)
            .bind(execution_id)
            .execute(&mut *tx)
            .await?;
            release_or_settle_budget(
                &mut tx,
                tenant_id,
                task_id,
                execution_id,
                false,
                fencing_token,
            )
            .await?;
            write_audit(
                &mut tx,
                tenant_id,
                task_id,
                "worker.failed",
                execution_id,
                Some(&context_jti),
            )
            .await?;
            tx.commit().await?;
            metrics.jobs_total.with_label_values(&["failed"]).inc();
            return Ok(ProcessOutcome::Failed);
        }
    };

    // Tx 3: Finalize SUCCEEDED + settle budget + audit.
    let _ = estimated_cost;
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    if !finalize_execution(
        &mut tx,
        tenant_id,
        task_id,
        execution_id,
        owner,
        fencing_token,
        "SUCCEEDED",
        Some(&result),
    )
    .await?
    {
        return Err(WorkerError::StaleLease(
            "Execution lease expired before result commit".into(),
        ));
    }
    release_or_settle_budget(
        &mut tx,
        tenant_id,
        task_id,
        execution_id,
        true,
        fencing_token,
    )
    .await?;
    write_audit(
        &mut tx,
        tenant_id,
        task_id,
        "worker.succeeded",
        execution_id,
        Some(&context_jti),
    )
    .await?;
    tx.commit().await?;
    metrics.jobs_total.with_label_values(&["succeeded"]).inc();
    Ok(ProcessOutcome::Succeeded)
}

pub async fn reschedule_due(pool: &PgPool, tenants: &[Uuid]) -> Result<usize, WorkerError> {
    let mut rescheduled = 0usize;
    for &tenant_id in tenants {
        let mut tx = begin_tenant_tx(pool, tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT e.id, e.task_id
            FROM tool_executions e
            JOIN tasks t ON t.tenant_id = e.tenant_id AND t.id = e.task_id
            WHERE e.tenant_id = $1
              AND e.status = 'RETRY_WAIT'
              AND e.next_attempt_at <= now()
              AND t.status IN ('PENDING', 'QUEUED', 'RUNNING', 'RETRY_WAIT')
              AND t.cancel_requested_at IS NULL
            FOR UPDATE OF e SKIP LOCKED
            LIMIT 20
            "#,
        )
        .bind(tenant_id)
        .fetch_all(&mut *tx)
        .await?;

        for r in rows {
            let execution_id: Uuid = r.get("id");
            let task_id: Uuid = r.get("task_id");
            let updated = sqlx::query(
                "UPDATE tool_executions SET status = 'PENDING', next_attempt_at = NULL, \
                 lease_owner = NULL, lease_until = NULL, fencing_token = fencing_token + 1 \
                 WHERE id = $1 AND tenant_id = $2 AND status = 'RETRY_WAIT' AND next_attempt_at <= now() \
                 RETURNING id",
            )
            .bind(execution_id)
            .bind(tenant_id)
            .fetch_optional(&mut *tx)
            .await?;
            if updated.is_some() {
                enqueue_outbox(&mut tx, tenant_id, task_id, execution_id, "execution.ready")
                    .await?;
                rescheduled += 1;
            }
        }
        tx.commit().await?;
    }
    Ok(rescheduled)
}

async fn process_entries(
    pool: &PgPool,
    redis: &mut RedisStreamsClient,
    cfg: &WorkerConfig,
    metrics: &WorkerMetrics,
    runtime: &WorkerRuntime,
    entries: Vec<StreamEntry>,
) -> Result<usize, WorkerError> {
    let mut processed = 0usize;
    for (message_id, fields) in entries {
        match process_message_with_runtime(pool, &fields, cfg, metrics, runtime).await {
            Ok(ProcessOutcome::LeaseConflict) => {
                info!(%message_id, "Active execution lease held by another worker; leave message pending");
                continue;
            }
            Ok(_) => {}
            Err(WorkerError::TaskContext(
                TaskContextError::Config(_) | TaskContextError::Expired,
            )) => {
                warn!(%message_id, "Task context unavailable/expired; leave message pending");
                continue;
            }
            Err(WorkerError::StaleLease(msg)) => {
                warn!(%message_id, reason = %msg, "Execution lease lost; leave message pending");
                continue;
            }
            Err(WorkerError::InvalidMessage(msg)) => {
                let _ = redis
                    .xadd(
                        &cfg.dlq_name,
                        &[
                            ("message_id", message_id.clone()),
                            ("reason", msg.chars().take(64).collect()),
                        ],
                    )
                    .await;
            }
            Err(e) => {
                error!(%message_id, error = %e, "Worker processing failure; leave pending for recovery");
                continue;
            }
        }
        redis
            .xack(&cfg.stream_name, &cfg.consumer_group, &message_id)
            .await?;
        processed += 1;
    }
    Ok(processed)
}

pub async fn consume_once(
    pool: &PgPool,
    redis: &mut RedisStreamsClient,
    cfg: &WorkerConfig,
    metrics: &WorkerMetrics,
    block_ms: u64,
) -> Result<usize, WorkerError> {
    let runtime = WorkerRuntime::from_config(cfg)?;
    consume_once_with_runtime(pool, redis, cfg, metrics, &runtime, block_ms).await
}

pub async fn consume_once_with_runtime(
    pool: &PgPool,
    redis: &mut RedisStreamsClient,
    cfg: &WorkerConfig,
    metrics: &WorkerMetrics,
    runtime: &WorkerRuntime,
    block_ms: u64,
) -> Result<usize, WorkerError> {
    let reclaimed = redis
        .xautoclaim(
            &cfg.stream_name,
            &cfg.consumer_group,
            &cfg.consumer_name,
            cfg.claim_idle_ms,
            "0-0",
            cfg.claim_count,
        )
        .await?;
    let n1 = process_entries(pool, redis, cfg, metrics, runtime, reclaimed).await?;

    let fresh = redis
        .xreadgroup(
            &cfg.consumer_group,
            &cfg.consumer_name,
            &cfg.stream_name,
            1,
            block_ms,
        )
        .await?;
    let n2 = process_entries(pool, redis, cfg, metrics, runtime, fresh).await?;
    Ok(n1 + n2)
}

fn parse_field_uuid(fields: &BTreeMap<String, String>, key: &str) -> Result<Uuid, WorkerError> {
    let raw = fields
        .get(key)
        .ok_or_else(|| WorkerError::InvalidMessage(format!("missing field '{key}'")))?;
    Uuid::parse_str(raw)
        .map_err(|_| WorkerError::InvalidMessage(format!("invalid UUID for '{key}'")))
}
