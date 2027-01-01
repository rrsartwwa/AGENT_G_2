use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use prometheus::{Encoder, IntCounterVec, Opts, Registry, TextEncoder};
use rust_decimal::Decimal;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row, Transaction};
use thiserror::Error;
use tracing::warn;
use uuid::Uuid;

pub const PURE_IDEMPOTENT_TOOLS: &[&str] = &["system.noop", "math.add"];
pub const TERMINAL_STATUSES: &[&str] = &["SUCCEEDED", "DENIED", "CANCELLED", "FAILED"];

#[derive(Debug, Error)]
pub enum ReconcilerError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, Clone)]
pub struct ReconcilerConfig {
    pub database_url: String,
    pub reconciler_id: String,
    pub max_attempts: i32,
    pub batch_size: i64,
    pub interval_seconds: f64,
    pub metrics_bind_addr: String,
    pub metrics_port: u16,
}

impl ReconcilerConfig {
    pub fn from_env() -> Result<Self, ReconcilerError> {
        let database_url = std::env::var("RECONCILER_DATABASE_URL")
            .map_err(|_| ReconcilerError::Config("RECONCILER_DATABASE_URL is required".into()))?;
        let prefix = std::env::var("RECONCILER_ID").unwrap_or_else(|_| "reconciler".to_string());
        let reconciler_id = format!("{prefix}:{}", Uuid::new_v4());
        let max_attempts = parse_pos_i64("MAX_ATTEMPTS", 3) as i32;
        let batch_size = parse_pos_i64("RECONCILER_BATCH_SIZE", 50);
        let interval_seconds = std::env::var("RECONCILER_INTERVAL_SECONDS")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|&v| v.is_finite() && v >= 1.0)
            .unwrap_or(10.0);
        let metrics_bind_addr =
            std::env::var("METRICS_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0".to_string());
        let metrics_port = std::env::var("METRICS_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(9090);

        Ok(Self {
            database_url,
            reconciler_id,
            max_attempts,
            batch_size,
            interval_seconds,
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

pub fn is_pure_idempotent(tool_name: &str) -> bool {
    PURE_IDEMPOTENT_TOOLS.contains(&tool_name)
}

#[derive(Clone)]
pub struct ReconcilerMetrics {
    registry: Registry,
    pub actions_total: IntCounterVec,
}

impl ReconcilerMetrics {
    pub fn new() -> Self {
        let registry = Registry::new();
        let actions_total = IntCounterVec::new(
            Opts::new(
                "agent_gateway_reconciler_actions_total",
                "Reconciler repair and audit actions",
            ),
            &["action"],
        )
        .expect("valid prometheus counter");
        registry
            .register(Box::new(actions_total.clone()))
            .expect("register counter");
        Self {
            registry,
            actions_total,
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

impl Default for ReconcilerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

pub fn build_metrics_router(metrics: Arc<ReconcilerMetrics>) -> Router {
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileSummary {
    pub dead_outbox: u64,
    pub expired_running: u64,
    pub orphaned_reservations: u64,
    pub budget_drift: u64,
    pub outcome_unknown: u64,
}

impl ReconcileSummary {
    pub fn any(&self) -> bool {
        self.dead_outbox > 0
            || self.expired_running > 0
            || self.orphaned_reservations > 0
            || self.budget_drift > 0
            || self.outcome_unknown > 0
    }
}

pub async fn connect_pool(database_url: &str) -> Result<PgPool, ReconcilerError> {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(database_url)
        .await?;
    Ok(pool)
}

pub async fn list_tenants(pool: &PgPool) -> Result<Vec<Uuid>, ReconcilerError> {
    let rows = sqlx::query("SELECT id FROM app.list_tenant_ids()")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| r.get::<Uuid, _>("id")).collect())
}

async fn begin_tenant_tx(
    pool: &PgPool,
    tenant_id: Uuid,
) -> Result<Transaction<'_, Postgres>, ReconcilerError> {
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
    mut metadata: Value,
    reconciler_id: &str,
) -> Result<(), ReconcilerError> {
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "reconciler_id".to_string(),
            Value::String(reconciler_id.to_string()),
        );
    }
    sqlx::query(
        "INSERT INTO security_audit(tenant_id, task_id, action, metadata) VALUES ($1, $2, $3, $4)",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(action)
    .bind(metadata)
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
) -> Result<(), ReconcilerError> {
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

async fn release_reservation(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: Uuid,
    task_id: Uuid,
    execution_id: Uuid,
    success: bool,
) -> Result<Option<(Decimal, i64)>, ReconcilerError> {
    let new_status = if success { "SETTLED" } else { "RELEASED" };
    let row = sqlx::query(
        r#"
        UPDATE budget_reservations SET status = $1
        WHERE tenant_id = $2 AND execution_id = $3 AND status = 'RESERVED'
        RETURNING amount, fencing_token
        "#,
    )
    .bind(new_status)
    .bind(tenant_id)
    .bind(execution_id)
    .fetch_optional(&mut **tx)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    let amount: Decimal = r.get("amount");
    let token: i64 = r.get("fencing_token");
    let spent_delta = if success { amount } else { Decimal::ZERO };

    sqlx::query(
        r#"
        UPDATE tasks
        SET budget_reserved = budget_reserved - $1,
            budget_spent = budget_spent + $2,
            updated_at = now()
        WHERE tenant_id = $3 AND id = $4
        "#,
    )
    .bind(amount)
    .bind(spent_delta)
    .bind(tenant_id)
    .bind(task_id)
    .execute(&mut **tx)
    .await?;

    Ok(Some((amount, token)))
}

pub async fn reconcile_dead_outbox(
    pool: &PgPool,
    tenant_id: Uuid,
    cfg: &ReconcilerConfig,
) -> Result<u64, ReconcilerError> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let rows = sqlx::query(
        r#"
        SELECT o.id AS outbox_id, o.task_id, e.id AS execution_id, e.fencing_token
        FROM outbox_events o
        JOIN tool_executions e
          ON e.tenant_id = o.tenant_id
         AND e.task_id = o.task_id
         AND e.id::text = o.payload->>'execution_id'
        WHERE o.tenant_id = $1
          AND o.status = 'dead'
          AND o.event_type = 'execution.ready'
          AND e.status = 'PENDING'
          AND NOT EXISTS (
              SELECT 1 FROM outbox_events o2
              WHERE o2.tenant_id = o.tenant_id
                AND o2.task_id = o.task_id
                AND o2.event_type = 'execution.ready'
                AND o2.payload->>'execution_id' = o.payload->>'execution_id'
                AND o2.status IN ('pending', 'publishing', 'published')
          )
        ORDER BY o.created_at, o.id
        LIMIT $2
        FOR UPDATE OF e SKIP LOCKED
        "#,
    )
    .bind(tenant_id)
    .bind(cfg.batch_size)
    .fetch_all(&mut *tx)
    .await?;

    let mut repaired = 0u64;
    for r in rows {
        let outbox_id: Uuid = r.get("outbox_id");
        let task_id: Uuid = r.get("task_id");
        let execution_id: Uuid = r.get("execution_id");
        let current_token: i64 = r.get("fencing_token");

        let updated = sqlx::query(
            r#"
            UPDATE tool_executions
            SET status = 'FAILED',
                last_error = 'outbox_dead',
                completed_at = now(),
                lease_owner = NULL,
                lease_until = NULL,
                fencing_token = fencing_token + 1
            WHERE tenant_id = $1 AND task_id = $2 AND id = $3
              AND status = 'PENDING' AND fencing_token = $4
            RETURNING fencing_token
            "#,
        )
        .bind(tenant_id)
        .bind(task_id)
        .bind(execution_id)
        .bind(current_token)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(u) = updated else {
            continue;
        };
        let new_token: i64 = u.get("fencing_token");
        let released =
            release_reservation(&mut tx, tenant_id, task_id, execution_id, false).await?;
        write_audit(
            &mut tx,
            tenant_id,
            task_id,
            "reconciler.outbox_dead_failed",
            json!({
                "outbox_event_id": outbox_id.to_string(),
                "execution_id": execution_id.to_string(),
                "fencing_token": new_token,
                "released_amount": released.map(|(a, _)| a.to_string()),
            }),
            &cfg.reconciler_id,
        )
        .await?;
        repaired += 1;
    }

    tx.commit().await?;
    Ok(repaired)
}

pub async fn reconcile_expired_running(
    pool: &PgPool,
    tenant_id: Uuid,
    cfg: &ReconcilerConfig,
) -> Result<u64, ReconcilerError> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let rows = sqlx::query(
        r#"
        SELECT id, task_id, tool_name, attempt_count, fencing_token
        FROM tool_executions
        WHERE tenant_id = $1 AND status = 'RUNNING' AND lease_until < now()
        ORDER BY lease_until, id
        LIMIT $2
        FOR UPDATE SKIP LOCKED
        "#,
    )
    .bind(tenant_id)
    .bind(cfg.batch_size)
    .fetch_all(&mut *tx)
    .await?;

    let mut repaired = 0u64;
    for r in rows {
        let execution_id: Uuid = r.get("id");
        let task_id: Uuid = r.get("task_id");
        let tool_name: String = r.get("tool_name");
        let attempts: i32 = r.get("attempt_count");
        let current_token: i64 = r.get("fencing_token");

        let can_retry = is_pure_idempotent(&tool_name) && attempts < cfg.max_attempts;
        if can_retry {
            let updated = sqlx::query(
                r#"
                UPDATE tool_executions
                SET status = 'PENDING',
                    last_error = 'lease_expired_recovered',
                    next_attempt_at = NULL,
                    lease_owner = NULL,
                    lease_until = NULL,
                    fencing_token = fencing_token + 1
                WHERE tenant_id = $1 AND task_id = $2 AND id = $3
                  AND status = 'RUNNING' AND fencing_token = $4 AND lease_until < now()
                RETURNING fencing_token
                "#,
            )
            .bind(tenant_id)
            .bind(task_id)
            .bind(execution_id)
            .bind(current_token)
            .fetch_optional(&mut *tx)
            .await?;

            let Some(u) = updated else {
                continue;
            };
            let new_token: i64 = u.get("fencing_token");
            let released =
                release_reservation(&mut tx, tenant_id, task_id, execution_id, false).await?;
            enqueue_outbox(&mut tx, tenant_id, task_id, execution_id, "execution.ready").await?;
            write_audit(
                &mut tx,
                tenant_id,
                task_id,
                "reconciler.expired_lease_requeued",
                json!({
                    "execution_id": execution_id.to_string(),
                    "tool_name": tool_name,
                    "attempt_count": attempts,
                    "fencing_token": new_token,
                    "released_amount": released.map(|(a, _)| a.to_string()),
                }),
                &cfg.reconciler_id,
            )
            .await?;
        } else if !is_pure_idempotent(&tool_name) {
            let reason = "lease_expired_non_idempotent";
            let updated = sqlx::query(
                r#"
                UPDATE tool_executions
                SET status = 'OUTCOME_UNKNOWN',
                    last_error = $1,
                    lease_owner = NULL,
                    lease_until = NULL,
                    fencing_token = fencing_token + 1
                WHERE tenant_id = $2 AND task_id = $3 AND id = $4
                  AND status = 'RUNNING' AND fencing_token = $5 AND lease_until < now()
                RETURNING fencing_token
                "#,
            )
            .bind(reason)
            .bind(tenant_id)
            .bind(task_id)
            .bind(execution_id)
            .bind(current_token)
            .fetch_optional(&mut *tx)
            .await?;

            let Some(u) = updated else {
                continue;
            };
            let new_token: i64 = u.get("fencing_token");
            // Keep budget_reservations frozen in RESERVED for operator resolution.
            write_audit(
                &mut tx,
                tenant_id,
                task_id,
                "reconciler.expired_lease_outcome_unknown",
                json!({
                    "execution_id": execution_id.to_string(),
                    "tool_name": tool_name,
                    "reason": reason,
                    "attempt_count": attempts,
                    "fencing_token": new_token,
                }),
                &cfg.reconciler_id,
            )
            .await?;
        } else {
            let reason = "lease_expired_exhausted";
            let updated = sqlx::query(
                r#"
                UPDATE tool_executions
                SET status = 'FAILED',
                    last_error = $1,
                    completed_at = now(),
                    lease_owner = NULL,
                    lease_until = NULL,
                    fencing_token = fencing_token + 1
                WHERE tenant_id = $2 AND task_id = $3 AND id = $4
                  AND status = 'RUNNING' AND fencing_token = $5 AND lease_until < now()
                RETURNING fencing_token
                "#,
            )
            .bind(reason)
            .bind(tenant_id)
            .bind(task_id)
            .bind(execution_id)
            .bind(current_token)
            .fetch_optional(&mut *tx)
            .await?;

            let Some(u) = updated else {
                continue;
            };
            let new_token: i64 = u.get("fencing_token");
            let released =
                release_reservation(&mut tx, tenant_id, task_id, execution_id, false).await?;
            enqueue_outbox(&mut tx, tenant_id, task_id, execution_id, "execution.dead").await?;
            write_audit(
                &mut tx,
                tenant_id,
                task_id,
                "reconciler.expired_lease_failed",
                json!({
                    "execution_id": execution_id.to_string(),
                    "tool_name": tool_name,
                    "reason": reason,
                    "attempt_count": attempts,
                    "fencing_token": new_token,
                    "released_amount": released.map(|(a, _)| a.to_string()),
                }),
                &cfg.reconciler_id,
            )
            .await?;
        }
        repaired += 1;
    }

    tx.commit().await?;
    Ok(repaired)
}

pub async fn reconcile_orphaned_reservations(
    pool: &PgPool,
    tenant_id: Uuid,
    cfg: &ReconcilerConfig,
) -> Result<u64, ReconcilerError> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let statuses: Vec<String> = TERMINAL_STATUSES.iter().map(|s| (*s).to_string()).collect();
    let rows = sqlx::query(
        r#"
        SELECT r.execution_id, e.task_id, e.status, r.amount, r.fencing_token
        FROM budget_reservations r
        JOIN tool_executions e
          ON e.tenant_id = r.tenant_id AND e.id = r.execution_id
        WHERE r.tenant_id = $1
          AND r.status = 'RESERVED'
          AND e.status = ANY($2)
        ORDER BY r.created_at, r.id
        LIMIT $3
        FOR UPDATE OF r SKIP LOCKED
        "#,
    )
    .bind(tenant_id)
    .bind(&statuses)
    .bind(cfg.batch_size)
    .fetch_all(&mut *tx)
    .await?;

    let mut repaired = 0u64;
    for r in rows {
        let execution_id: Uuid = r.get("execution_id");
        let task_id: Uuid = r.get("task_id");
        let exec_status: String = r.get("status");
        let amount: Decimal = r.get("amount");
        let token: i64 = r.get("fencing_token");

        let success = exec_status == "SUCCEEDED";
        let released =
            release_reservation(&mut tx, tenant_id, task_id, execution_id, success).await?;
        if released.is_none() {
            continue;
        }
        write_audit(
            &mut tx,
            tenant_id,
            task_id,
            "reconciler.reservation_reconciled",
            json!({
                "execution_id": execution_id.to_string(),
                "execution_status": exec_status,
                "new_reservation_status": if success { "SETTLED" } else { "RELEASED" },
                "amount": amount.to_string(),
                "fencing_token": token,
            }),
            &cfg.reconciler_id,
        )
        .await?;
        repaired += 1;
    }

    tx.commit().await?;
    Ok(repaired)
}

pub async fn detect_budget_drift(
    pool: &PgPool,
    tenant_id: Uuid,
    cfg: &ReconcilerConfig,
) -> Result<u64, ReconcilerError> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let rows = sqlx::query(
        r#"
        WITH sums AS (
            SELECT e.task_id,
                   COALESCE(SUM(CASE WHEN r.status = 'RESERVED' THEN r.amount ELSE 0 END), 0) AS expected_reserved,
                   COALESCE(SUM(CASE WHEN r.status = 'SETTLED' THEN r.amount ELSE 0 END), 0) AS expected_spent
            FROM budget_reservations r
            JOIN tool_executions e
              ON e.tenant_id = r.tenant_id AND e.id = r.execution_id
            WHERE r.tenant_id = $1
            GROUP BY e.task_id
        )
        SELECT t.id, t.budget_reserved, t.budget_spent,
               COALESCE(s.expected_reserved, 0) AS expected_reserved,
               COALESCE(s.expected_spent, 0) AS expected_spent
        FROM tasks t
        LEFT JOIN sums s ON s.task_id = t.id
        WHERE t.tenant_id = $1
          AND (t.budget_reserved <> COALESCE(s.expected_reserved, 0)
               OR t.budget_spent <> COALESCE(s.expected_spent, 0))
        ORDER BY t.created_at, t.id
        LIMIT $2
        "#,
    )
    .bind(tenant_id)
    .bind(cfg.batch_size)
    .fetch_all(&mut *tx)
    .await?;

    let mut detected = 0u64;
    for r in rows {
        let task_id: Uuid = r.get("id");
        let actual_reserved: Decimal = r.get("budget_reserved");
        let actual_spent: Decimal = r.get("budget_spent");
        let expected_reserved: Decimal = r.get("expected_reserved");
        let expected_spent: Decimal = r.get("expected_spent");

        write_audit(
            &mut tx,
            tenant_id,
            task_id,
            "reconciler.budget_drift_detected",
            json!({
                "actual_reserved": actual_reserved.to_string(),
                "expected_reserved": expected_reserved.to_string(),
                "actual_spent": actual_spent.to_string(),
                "expected_spent": expected_spent.to_string(),
            }),
            &cfg.reconciler_id,
        )
        .await?;
        warn!(
            tenant = %tenant_id,
            task = %task_id,
            actual_reserved = %actual_reserved,
            expected_reserved = %expected_reserved,
            actual_spent = %actual_spent,
            expected_spent = %expected_spent,
            "Budget drift detected"
        );
        detected += 1;
    }

    tx.commit().await?;
    Ok(detected)
}

pub async fn audit_outcome_unknown(
    pool: &PgPool,
    tenant_id: Uuid,
    cfg: &ReconcilerConfig,
) -> Result<u64, ReconcilerError> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let rows = sqlx::query(
        r#"
        SELECT id, task_id, tool_name, last_error, fencing_token
        FROM tool_executions e
        WHERE e.tenant_id = $1 AND e.status = 'OUTCOME_UNKNOWN'
          AND NOT EXISTS (
              SELECT 1 FROM security_audit a
              WHERE a.tenant_id = e.tenant_id
                AND a.task_id = e.task_id
                AND a.action = 'reconciler.outcome_unknown_requires_operator'
                AND a.metadata->>'execution_id' = e.id::text
                AND (a.metadata->>'fencing_token')::bigint = e.fencing_token
          )
        ORDER BY e.created_at, e.id
        LIMIT $2
        "#,
    )
    .bind(tenant_id)
    .bind(cfg.batch_size)
    .fetch_all(&mut *tx)
    .await?;

    let mut flagged = 0u64;
    for r in rows {
        let execution_id: Uuid = r.get("id");
        let task_id: Uuid = r.get("task_id");
        let tool_name: String = r.get("tool_name");
        let last_error: Option<String> = r.get("last_error");
        let token: i64 = r.get("fencing_token");

        write_audit(
            &mut tx,
            tenant_id,
            task_id,
            "reconciler.outcome_unknown_requires_operator",
            json!({
                "execution_id": execution_id.to_string(),
                "tool_name": tool_name,
                "last_error": last_error,
                "fencing_token": token,
            }),
            &cfg.reconciler_id,
        )
        .await?;
        flagged += 1;
    }

    tx.commit().await?;
    Ok(flagged)
}

pub async fn reconcile_once(
    pool: &PgPool,
    cfg: &ReconcilerConfig,
    metrics: &ReconcilerMetrics,
    tenants_override: Option<&[Uuid]>,
) -> Result<ReconcileSummary, ReconcilerError> {
    let tenants = match tenants_override {
        Some(list) => list.to_vec(),
        None => list_tenants(pool).await?,
    };
    let mut summary = ReconcileSummary::default();

    for tenant_id in tenants {
        let dead = reconcile_dead_outbox(pool, tenant_id, cfg).await?;
        let expired = reconcile_expired_running(pool, tenant_id, cfg).await?;
        let orphaned = reconcile_orphaned_reservations(pool, tenant_id, cfg).await?;
        let drift = detect_budget_drift(pool, tenant_id, cfg).await?;
        let unknown = audit_outcome_unknown(pool, tenant_id, cfg).await?;

        if dead > 0 {
            metrics
                .actions_total
                .with_label_values(&["dead_outbox"])
                .inc_by(dead);
        }
        if expired > 0 {
            metrics
                .actions_total
                .with_label_values(&["expired_running"])
                .inc_by(expired);
        }
        if orphaned > 0 {
            metrics
                .actions_total
                .with_label_values(&["orphaned_reservation"])
                .inc_by(orphaned);
        }
        if drift > 0 {
            metrics
                .actions_total
                .with_label_values(&["budget_drift"])
                .inc_by(drift);
        }
        if unknown > 0 {
            metrics
                .actions_total
                .with_label_values(&["outcome_unknown"])
                .inc_by(unknown);
        }

        summary.dead_outbox += dead;
        summary.expired_running += expired;
        summary.orphaned_reservations += orphaned;
        summary.budget_drift += drift;
        summary.outcome_unknown += unknown;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_idempotent_allowlist_matches_python_reconciler() {
        assert!(is_pure_idempotent("system.noop"));
        assert!(is_pure_idempotent("math.add"));
        assert!(!is_pure_idempotent("external.webhook"));
        assert!(!is_pure_idempotent("payments.charge"));
    }

    #[test]
    fn summary_any_reflects_nonzero_fields() {
        let mut s = ReconcileSummary::default();
        assert!(!s.any());
        s.budget_drift = 1;
        assert!(s.any());
    }
}
