pub mod redis_resp;

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use prometheus::{Encoder, IntCounterVec, Opts, Registry, TextEncoder};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use thiserror::Error;
use tracing::{error, warn};
use uuid::Uuid;

use crate::redis_resp::{RedisEndpoint, RedisStreamClient};

#[derive(Debug, Error)]
pub enum PublisherError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("redis error: {0}")]
    Redis(#[from] redis_resp::RedisError),
    #[error("invalid outbox payload: {0}")]
    InvalidPayload(String),
}

#[derive(Debug, Clone)]
pub struct PublisherConfig {
    pub database_url: String,
    pub redis: RedisEndpoint,
    pub stream_name: String,
    pub dlq_name: String,
    pub publisher_id: String,
    pub batch_size: i64,
    pub lease_seconds: i64,
    pub max_attempts: i32,
    pub retry_base_seconds: i64,
    pub retry_max_seconds: i64,
    pub metrics_bind_addr: String,
    pub metrics_port: u16,
}

impl PublisherConfig {
    pub fn from_env() -> Result<Self, PublisherError> {
        let database_url = std::env::var("PUBLISHER_DATABASE_URL")
            .map_err(|_| PublisherError::Config("PUBLISHER_DATABASE_URL is required".into()))?;
        let redis_url = std::env::var("REDIS_URL")
            .map_err(|_| PublisherError::Config("REDIS_URL is required".into()))?;
        let ca_cert = std::env::var("REDIS_TLS_CA_CERT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let require_tls = std::env::var("REDIS_REQUIRE_TLS").as_deref() == Ok("1");
        let redis = RedisEndpoint::parse(&redis_url, ca_cert, require_tls)?;

        let stream_name =
            std::env::var("STREAM_NAME").unwrap_or_else(|_| "gateway.tasks".to_string());
        let dlq_name = format!("{stream_name}.dlq");
        let prefix = std::env::var("PUBLISHER_ID").unwrap_or_else(|_| "publisher".to_string());
        let publisher_id = format!("{prefix}:{}", Uuid::new_v4());
        let batch_size = parse_pos_i64("PUBLISHER_BATCH_SIZE", 100);
        let lease_seconds = parse_pos_i64("PUBLISHER_LEASE_SECONDS", 30);
        let max_attempts = parse_pos_i64("PUBLISHER_MAX_ATTEMPTS", 8) as i32;
        let retry_base_seconds = parse_pos_i64("PUBLISHER_RETRY_BASE_SECONDS", 1);
        let retry_max_seconds =
            parse_pos_i64("PUBLISHER_RETRY_MAX_SECONDS", 300).max(retry_base_seconds);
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
            publisher_id,
            batch_size,
            lease_seconds,
            max_attempts,
            retry_base_seconds,
            retry_max_seconds,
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
pub struct PublisherMetrics {
    registry: Registry,
    pub outbox_events_total: IntCounterVec,
}

impl PublisherMetrics {
    pub fn new() -> Self {
        let registry = Registry::new();
        let outbox_events_total = IntCounterVec::new(
            Opts::new(
                "agent_gateway_outbox_events_total",
                "Outbox publication outcomes",
            ),
            &["status"],
        )
        .expect("valid prometheus counter");
        registry
            .register(Box::new(outbox_events_total.clone()))
            .expect("register counter");
        Self {
            registry,
            outbox_events_total,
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

impl Default for PublisherMetrics {
    fn default() -> Self {
        Self::new()
    }
}

pub fn build_metrics_router(metrics: Arc<PublisherMetrics>) -> Router {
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

#[derive(Debug, Clone)]
pub struct ClaimedOutboxEvent {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub task_id: Uuid,
    pub event_type: String,
    pub payload: Value,
    pub attempts: i32,
    pub fencing_token: i64,
    pub lease_owner: String,
}

pub fn retry_delay_seconds(attempt: i32, base_seconds: i64, max_seconds: i64) -> f64 {
    let shift = attempt.saturating_sub(1).clamp(0, 16) as u32;
    let factor = 1_i64.checked_shl(shift).unwrap_or(i64::MAX);
    let ceiling = base_seconds.saturating_mul(factor).min(max_seconds).max(1);
    // Deterministic jitter in [0.5, 1.5] using UUID entropy without extra rng crate
    let byte = Uuid::new_v4().as_bytes()[0] as f64 / 255.0;
    let jitter = 0.5 + byte;
    (jitter * ceiling as f64).max(1.0)
}

pub async fn connect_pool(database_url: &str) -> Result<PgPool, PublisherError> {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(database_url)
        .await?;
    Ok(pool)
}

pub async fn list_tenants(pool: &PgPool) -> Result<Vec<Uuid>, PublisherError> {
    let rows = sqlx::query("SELECT id FROM app.list_tenant_ids()")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| r.get::<Uuid, _>("id")).collect())
}

pub async fn claim_batch(
    pool: &PgPool,
    tenant_id: Uuid,
    publisher_id: &str,
    batch_size: i64,
    lease_seconds: i64,
) -> Result<Vec<ClaimedOutboxEvent>, PublisherError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;

    let rows = sqlx::query(
        r#"
        WITH candidates AS (
            SELECT id FROM outbox_events
            WHERE tenant_id = $1 AND next_attempt_at <= now()
              AND (status = 'pending' OR (status = 'publishing' AND lease_until < now()))
            ORDER BY created_at, id
            LIMIT $2 FOR UPDATE SKIP LOCKED
        )
        UPDATE outbox_events AS o
        SET status = 'publishing',
            lease_owner = $3,
            lease_until = now() + (interval '1 second' * $4),
            fencing_token = o.fencing_token + 1,
            attempts = o.attempts + 1
        FROM candidates AS c
        WHERE o.tenant_id = $1 AND o.id = c.id
        RETURNING o.id, o.tenant_id, o.task_id, o.event_type, o.payload, o.attempts, o.fencing_token, o.lease_owner
        "#,
    )
    .bind(tenant_id)
    .bind(batch_size)
    .bind(publisher_id)
    .bind(lease_seconds)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(rows
        .into_iter()
        .map(|r| ClaimedOutboxEvent {
            id: r.get("id"),
            tenant_id: r.get("tenant_id"),
            task_id: r.get("task_id"),
            event_type: r.get("event_type"),
            payload: r.get("payload"),
            attempts: r.get("attempts"),
            fencing_token: r.get("fencing_token"),
            lease_owner: r.get("lease_owner"),
        })
        .collect())
}

pub async fn finalize_published(
    pool: &PgPool,
    tenant_id: Uuid,
    event_id: Uuid,
    fencing_token: i64,
    message_id: &str,
    publisher_id: &str,
) -> Result<bool, PublisherError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;

    let row = sqlx::query(
        r#"
        UPDATE outbox_events
        SET status = 'published',
            published_at = now(),
            redis_message_id = $1,
            lease_owner = NULL,
            lease_until = NULL,
            last_error = NULL
        WHERE tenant_id = $2 AND id = $3 AND status = 'publishing'
          AND lease_owner = $4 AND fencing_token = $5 AND lease_until > now()
        RETURNING id
        "#,
    )
    .bind(message_id)
    .bind(tenant_id)
    .bind(event_id)
    .bind(publisher_id)
    .bind(fencing_token)
    .fetch_optional(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(row.is_some())
}

pub async fn record_publish_failure(
    pool: &PgPool,
    event: &ClaimedOutboxEvent,
    error_label: &str,
    max_attempts: i32,
    retry_base_seconds: i64,
    retry_max_seconds: i64,
) -> Result<bool, PublisherError> {
    let dead = event.attempts >= max_attempts;
    let delay = retry_delay_seconds(event.attempts, retry_base_seconds, retry_max_seconds);
    let next_status = if dead { "dead" } else { "pending" };

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(event.tenant_id.to_string())
        .execute(&mut *tx)
        .await?;

    let row = sqlx::query(
        r#"
        UPDATE outbox_events
        SET status = $1,
            next_attempt_at = CASE WHEN $2 THEN now() ELSE now() + (interval '1 second' * $3) END,
            lease_owner = NULL,
            lease_until = NULL,
            last_error = $4
        WHERE tenant_id = $5 AND id = $6 AND status = 'publishing'
          AND lease_owner = $7 AND fencing_token = $8 AND lease_until > now()
        RETURNING status
        "#,
    )
    .bind(next_status)
    .bind(dead)
    .bind(delay)
    .bind(error_label)
    .bind(event.tenant_id)
    .bind(event.id)
    .bind(&event.lease_owner)
    .bind(event.fencing_token)
    .fetch_optional(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(row.is_some() && dead)
}

async fn publish_event(
    pool: &PgPool,
    redis: &mut RedisStreamClient,
    cfg: &PublisherConfig,
    metrics: &PublisherMetrics,
    event: &ClaimedOutboxEvent,
) -> Result<bool, PublisherError> {
    let execution_id = event
        .payload
        .get("execution_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            PublisherError::InvalidPayload("Outbox event missing execution_id".into())
        })?;

    let destination = if event.event_type == "execution.dead" {
        cfg.dlq_name.as_str()
    } else {
        cfg.stream_name.as_str()
    };

    let mut fields: Vec<(&str, String)> = vec![
        ("event_id", event.id.to_string()),
        ("tenant_id", event.tenant_id.to_string()),
        ("task_id", event.task_id.to_string()),
        ("execution_id", execution_id.to_string()),
    ];
    if let Some(tp) = event
        .payload
        .get("traceparent")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.starts_with("00-"))
    {
        fields.push(("traceparent", tp));
    }

    let message_id = redis.xadd(destination, &fields).await?;
    let finalized = finalize_published(
        pool,
        event.tenant_id,
        event.id,
        event.fencing_token,
        &message_id,
        &event.lease_owner,
    )
    .await?;

    if !finalized {
        warn!(
            event_id = %event.id,
            "Outbox lease lost after XADD; duplicate delivery is possible"
        );
        return Ok(false);
    }

    metrics
        .outbox_events_total
        .with_label_values(&["published"])
        .inc();
    Ok(true)
}

pub async fn publish_once(
    pool: &PgPool,
    redis: &mut RedisStreamClient,
    cfg: &PublisherConfig,
    metrics: &PublisherMetrics,
    tenants_override: Option<&[Uuid]>,
) -> Result<usize, PublisherError> {
    let tenants = match tenants_override {
        Some(list) => list.to_vec(),
        None => list_tenants(pool).await?,
    };

    let mut published = 0usize;
    for tenant_id in tenants {
        let batch = claim_batch(
            pool,
            tenant_id,
            &cfg.publisher_id,
            cfg.batch_size,
            cfg.lease_seconds,
        )
        .await?;

        for event in batch {
            match publish_event(pool, redis, cfg, metrics, &event).await {
                Ok(true) => published += 1,
                Ok(false) => {}
                Err(exc) => {
                    let err_label = match exc {
                        PublisherError::InvalidPayload(_) => "InvalidPayload",
                        PublisherError::Redis(_) => "RedisError",
                        PublisherError::Db(_) => "DbError",
                        PublisherError::Config(_) => "ConfigError",
                    };
                    error!(event_id = %event.id, error = %exc, "Outbox publication failed");
                    match record_publish_failure(
                        pool,
                        &event,
                        err_label,
                        cfg.max_attempts,
                        cfg.retry_base_seconds,
                        cfg.retry_max_seconds,
                    )
                    .await
                    {
                        Ok(dead) => {
                            metrics
                                .outbox_events_total
                                .with_label_values(&[if dead { "dead" } else { "retry" }])
                                .inc();
                            if dead {
                                let exec_str = event
                                    .payload
                                    .get("execution_id")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("None")
                                    .to_string();
                                let dlq_fields = vec![
                                    ("event_id", event.id.to_string()),
                                    ("tenant_id", event.tenant_id.to_string()),
                                    ("task_id", event.task_id.to_string()),
                                    ("execution_id", exec_str),
                                    ("reason", "outbox-publish-exhausted".to_string()),
                                ];
                                if let Err(dlq_err) = redis.xadd(&cfg.dlq_name, &dlq_fields).await {
                                    error!(
                                        event_id = %event.id,
                                        error = %dlq_err,
                                        "Could not publish dead event reference; DB status is durable"
                                    );
                                }
                            }
                        }
                        Err(persist_err) => {
                            error!(
                                event_id = %event.id,
                                error = %persist_err,
                                "Could not persist Outbox retry state; lease expiry enables recovery"
                            );
                        }
                    }
                }
            }
        }
    }
    Ok(published)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_stays_within_bounds() {
        for attempt in 1..=20 {
            let d = retry_delay_seconds(attempt, 2, 300);
            assert!(d >= 1.0);
            assert!(d <= 450.0);
        }
    }
}
