use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde_json::{Value, json};
#[cfg(feature = "runtime")]
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction, postgres::PgPoolOptions};
use uuid::Uuid;

#[cfg(feature = "runtime")]
use crate::context_signer::{
    SigningKeyringProvider, TaskContextInput, canonical_args_hash, sign_task_context,
};
#[cfg(feature = "admin")]
use crate::models::{AdminExecutionItem, AdminExecutionListResponse};
#[cfg(feature = "runtime")]
use crate::models::{AuditEvent, AuditListResponse, AuditRecord};
use crate::models::{Task, TaskStatus};
#[cfg(feature = "runtime")]
use crate::policy::HARD_DENIED_TOOLS;
use crate::store::StoreError;
#[cfg(feature = "admin")]
use crate::store::{ApprovalDecisionResult, ResolveOutcomeResult};
#[cfg(feature = "runtime")]
use crate::store::{ExecutionDetails, RefreshContextResult, ToolExecutionRecord};

#[cfg(feature = "admin")]
const ADMIN_QUEUE_ALLOWED_STATUSES: [&str; 2] = ["AWAITING_APPROVAL", "OUTCOME_UNKNOWN"];
#[cfg(feature = "admin")]
const ADMIN_LAST_ERROR_MAX_CHARS: usize = 160;

const CANCELLABLE_TASK_STATUSES: [&str; 4] = ["PENDING", "QUEUED", "RUNNING", "RETRY_WAIT"];
const ADMISSIBLE_TASK_STATUSES: [&str; 4] = ["PENDING", "QUEUED", "RUNNING", "RETRY_WAIT"];
#[cfg(feature = "runtime")]
const REFRESHABLE_EXECUTION_STATUSES: [&str; 3] = ["PENDING", "RUNNING", "RETRY_WAIT"];
#[cfg(feature = "runtime")]
const EXPECTED_ROLE: &str = "gateway_runtime";
#[cfg(feature = "runtime")]
const FORBIDDEN_ROLE: &str = "gateway_admin_runtime";
#[cfg(feature = "admin")]
const EXPECTED_ROLE: &str = "gateway_admin_runtime";
#[cfg(feature = "admin")]
const FORBIDDEN_ROLE: &str = "gateway_runtime";

pub struct PostgresGatewayStore {
    pool: PgPool,
    role_verified: AtomicBool,
    #[cfg(feature = "runtime")]
    max_tool_calls: i32,
    #[cfg(feature = "runtime")]
    max_budget_usd: Decimal,
    #[cfg(feature = "runtime")]
    task_context_issuer: Option<String>,
    #[cfg(feature = "runtime")]
    task_context_audience: Option<String>,
}

impl PostgresGatewayStore {
    #[cfg(feature = "runtime")]
    pub async fn connect_runtime(
        database_url: &str,
        max_tool_calls: u32,
        max_budget_usd: Decimal,
        task_context_issuer: Option<String>,
        task_context_audience: Option<String>,
    ) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_lazy(database_url)
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let store = Self {
            pool,
            role_verified: AtomicBool::new(false),
            max_tool_calls: max_tool_calls as i32,
            max_budget_usd,
            task_context_issuer,
            task_context_audience,
        };
        // Fail-fast if DB is reachable with the wrong role; tolerate transient outage (ready=false + 503).
        match store.verify_pool_role().await {
            Ok(()) => {}
            Err(StoreError::RoleMismatch(msg)) => return Err(StoreError::RoleMismatch(msg)),
            Err(_) => {}
        }
        Ok(store)
    }

    #[cfg(feature = "admin")]
    pub async fn connect_admin(admin_database_url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_lazy(admin_database_url)
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let store = Self {
            pool,
            role_verified: AtomicBool::new(false),
        };
        match store.verify_pool_role().await {
            Ok(()) => {}
            Err(StoreError::RoleMismatch(msg)) => return Err(StoreError::RoleMismatch(msg)),
            Err(_) => {}
        }
        Ok(store)
    }

    async fn verify_role_on_tx(tx: &mut Transaction<'_, Postgres>) -> Result<(), StoreError> {
        let row = sqlx::query(
            "SELECT current_user::text AS cur_u, \
                    session_user::text AS ses_u, \
                    COALESCE((SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = session_user), true) AS is_priv, \
                    CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1) \
                         THEN pg_has_role(session_user, $1, 'MEMBER') \
                         ELSE false END AS has_forbidden",
        )
        .bind(FORBIDDEN_ROLE)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        let cur_u: String = row.get("cur_u");
        let ses_u: String = row.get("ses_u");
        let is_priv: bool = row.get("is_priv");
        let has_forbidden: bool = row.get("has_forbidden");
        if cur_u != EXPECTED_ROLE || ses_u != EXPECTED_ROLE || is_priv || has_forbidden {
            return Err(StoreError::RoleMismatch(format!(
                "expected exact non-privileged role {EXPECTED_ROLE}"
            )));
        }
        Ok(())
    }

    pub async fn verify_pool_role(&self) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Self::verify_role_on_tx(&mut tx).await?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        self.role_verified.store(true, Ordering::Release);
        Ok(())
    }

    pub async fn ensure_role_verified(&self) -> Result<(), StoreError> {
        if self.role_verified.load(Ordering::Acquire) {
            return Ok(());
        }
        self.verify_pool_role().await
    }

    async fn begin_tenant_tx(
        &self,
        tenant_id: Uuid,
    ) -> Result<Transaction<'_, Postgres>, StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Self::verify_role_on_tx(&mut tx).await?;
        self.role_verified.store(true, Ordering::Release);
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(tx)
    }

    #[cfg(feature = "runtime")]
    pub async fn ready(&self, signer: &SigningKeyringProvider) -> bool {
        if self.task_context_issuer.is_none()
            || self.task_context_audience.is_none()
            || !signer.is_configured()
        {
            return false;
        }
        if self.verify_pool_role().await.is_err() {
            return false;
        }
        sqlx::query("SELECT 1 FROM tasks LIMIT 0")
            .execute(&self.pool)
            .await
            .is_ok()
    }

    #[cfg(feature = "admin")]
    pub async fn ready(&self) -> bool {
        if self.verify_pool_role().await.is_err() {
            return false;
        }
        sqlx::query("SELECT 1 FROM tasks LIMIT 0")
            .execute(&self.pool)
            .await
            .is_ok()
    }

    fn parse_uuid(raw: &str, label: &str) -> Result<Uuid, StoreError> {
        Uuid::parse_str(raw).map_err(|_| StoreError::NotFound(format!("invalid {label}")))
    }

    fn map_task_status(raw: &str) -> TaskStatus {
        match raw {
            "RUNNING" => TaskStatus::Running,
            "SUCCEEDED" => TaskStatus::Succeeded,
            "FAILED" => TaskStatus::Failed,
            "CANCEL_REQUESTED" => TaskStatus::CancelRequested,
            "CANCELLED" => TaskStatus::Cancelled,
            "TIMED_OUT" => TaskStatus::TimedOut,
            _ => TaskStatus::Queued,
        }
    }

    fn map_task_row(row: &sqlx::postgres::PgRow) -> Task {
        let task_id: Uuid = row.get("id");
        let tenant_id: Uuid = row.get("tenant_id");
        let agent_id: Uuid = row.get("agent_id");
        let name: String = row.get("name");
        let status: String = row.get("status");
        let used: i32 = row.get("used_tool_calls");
        let spent: Decimal = row.get("budget_spent");
        Task {
            task_id,
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            name,
            status: Self::map_task_status(&status),
            tool_calls: used.max(0) as u32,
            budget_usd: spent,
        }
    }

    #[cfg(feature = "runtime")]
    fn canonical_request_hash_v1(tool: &str, payload: &Value, cost: Decimal) -> String {
        let canonical = json!({
            "cost_usd": cost.normalize().to_string(),
            "payload": payload,
            "tool": tool,
        });
        let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
        let digest = Sha256::digest(encoded);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[cfg(feature = "runtime")]
    fn canonical_request_hash_v2(tool: &str, payload: &Value, cost: Decimal) -> String {
        let canonical = json!({
            "cost_usd": format!("{cost:.6}"),
            "payload": payload,
            "tool": tool,
        });
        let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
        let digest = Sha256::digest(encoded);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        format!("v2:{hex}")
    }

    #[cfg(feature = "runtime")]
    fn canonical_create_task_hash(agent_id: &str, name: &str) -> String {
        let canonical = json!({
            "agent_id": agent_id,
            "name": name,
        });
        let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
        let digest = Sha256::digest(encoded);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        format!("v1:{hex}")
    }

    #[cfg(feature = "admin")]
    fn sanitize_last_error(raw: Option<String>) -> Option<String> {
        let s = raw?;
        let cleaned: String = s
            .chars()
            .filter(|c| !c.is_control())
            .take(ADMIN_LAST_ERROR_MAX_CHARS)
            .collect();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    #[cfg(feature = "admin")]
    pub(crate) fn sanitize_request_payload_preview(raw: &Value) -> Option<String> {
        const MAX_PREVIEW_BYTES: usize = 1024;
        const REDACTED_KEY_FRAGMENTS: &[&str] =
            &["token", "secret", "password", "authorization", "api_key"];

        fn value_contains_secret_pattern(s: &str) -> bool {
            let lower = s.to_ascii_lowercase();
            lower.contains("bearer ")
                || s.contains("sk-")
                || s.contains("ghp_")
                || s.contains("-----BEGIN")
        }

        fn redact_value(val: &Value) -> Value {
            match val {
                Value::Object(map) => {
                    let mut out = serde_json::Map::with_capacity(map.len());
                    for (k, v) in map {
                        let k_lower = k.to_ascii_lowercase();
                        if REDACTED_KEY_FRAGMENTS
                            .iter()
                            .any(|frag| k_lower.contains(frag))
                        {
                            out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                        } else {
                            out.insert(k.clone(), redact_value(v));
                        }
                    }
                    Value::Object(out)
                }
                Value::Array(arr) => Value::Array(arr.iter().map(redact_value).collect()),
                Value::String(s) => {
                    if value_contains_secret_pattern(s) {
                        Value::String("[REDACTED]".to_string())
                    } else {
                        Value::String(s.clone())
                    }
                }
                other => other.clone(),
            }
        }

        if raw.is_null() {
            return None;
        }
        let redacted = redact_value(raw);
        let serialized = serde_json::to_string(&redacted).ok()?;
        let mut out = String::new();
        for ch in serialized.chars().filter(|c| !c.is_control()) {
            if out.len() + ch.len_utf8() > MAX_PREVIEW_BYTES {
                break;
            }
            out.push(ch);
        }
        let trimmed = out.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    #[cfg(feature = "runtime")]
    pub async fn create_task(
        &self,
        tenant_id: &str,
        agent_id: &str,
        name: &str,
        idempotency_key: Option<&str>,
        actor: &str,
        trace_id: &str,
    ) -> Result<Task, StoreError> {
        let tenant = Self::parse_uuid(tenant_id, "tenant_id")?;
        let agent = Self::parse_uuid(agent_id, "agent_id")?;
        let request_hash = Self::canonical_create_task_hash(agent_id, name);
        let mut tx = self.begin_tenant_tx(tenant).await?;

        let agent_exists = sqlx::query("SELECT 1 FROM agents WHERE tenant_id = $1 AND id = $2")
            .bind(tenant)
            .bind(agent)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if agent_exists.is_none() {
            return Err(StoreError::NotFound("Agent not found".into()));
        }

        // Race-safe idempotent insert: ON CONFLICT DO NOTHING -> SELECT -> compare hash -> 409 on mismatch.
        let inserted = sqlx::query(
            "INSERT INTO tasks \
             (tenant_id, agent_id, name, create_idempotency_key, create_request_hash, \
              max_tool_calls, budget_limit) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (tenant_id, agent_id, create_idempotency_key) \
               WHERE create_idempotency_key IS NOT NULL \
               DO NOTHING \
             RETURNING id, tenant_id, agent_id, name, status, used_tool_calls, budget_spent",
        )
        .bind(tenant)
        .bind(agent)
        .bind(name)
        .bind(idempotency_key)
        .bind(&request_hash)
        .bind(self.max_tool_calls)
        .bind(self.max_budget_usd)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        let Some(row) = inserted else {
            let key = idempotency_key
                .ok_or_else(|| StoreError::Conflict("task idempotency conflict".into()))?;
            let existing = sqlx::query(
                "SELECT id, tenant_id, agent_id, name, status, used_tool_calls, budget_spent, \
                        create_request_hash \
                 FROM tasks WHERE tenant_id = $1 AND agent_id = $2 AND create_idempotency_key = $3",
            )
            .bind(tenant)
            .bind(agent)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?
            .ok_or_else(|| StoreError::Conflict("task idempotency conflict".into()))?;

            let existing_hash: Option<String> = existing.get("create_request_hash");
            if let Some(ref prev_hash) = existing_hash
                && prev_hash != &request_hash
            {
                return Err(StoreError::Conflict(
                    "Idempotency key reused with different request".into(),
                ));
            }
            let task = Self::map_task_row(&existing);
            tx.commit()
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            return Ok(task);
        };
        let task = Self::map_task_row(&row);

        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, 'gateway.task_created', $3)",
        )
        .bind(tenant)
        .bind(task.task_id)
        .bind(json!({ "actor": actor, "trace_id": trace_id }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(task)
    }

    #[cfg(feature = "runtime")]
    pub async fn get_task(
        &self,
        tenant_id: &str,
        task_id: Uuid,
    ) -> Result<Option<Task>, StoreError> {
        let Ok(tenant) = Uuid::parse_str(tenant_id) else {
            return Ok(None);
        };
        let mut tx = self.begin_tenant_tx(tenant).await?;
        let row = sqlx::query(
            "SELECT id, tenant_id, agent_id, name, status, used_tool_calls, budget_spent \
             FROM tasks WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(row.as_ref().map(Self::map_task_row))
    }

    #[cfg(feature = "runtime")]
    pub async fn cancel_task(
        &self,
        tenant_id: &str,
        task_id: Uuid,
        actor: &str,
        admin: bool,
        trace_id: &str,
    ) -> Result<Option<Task>, StoreError> {
        let Ok(tenant) = Uuid::parse_str(tenant_id) else {
            return Ok(None);
        };
        let mut tx = self.begin_tenant_tx(tenant).await?;
        let current = sqlx::query(
            "SELECT id, tenant_id, agent_id, name, status, used_tool_calls, budget_spent \
             FROM tasks WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(current) = current else {
            return Ok(None);
        };
        let current_status: String = current.get("status");
        if current_status == "CANCEL_REQUESTED" {
            let task = Self::map_task_row(&current);
            tx.commit()
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            return Ok(Some(task));
        }
        if !CANCELLABLE_TASK_STATUSES.contains(&current_status.as_str()) {
            return Err(StoreError::Conflict(format!(
                "Task status {current_status} cannot be cancelled"
            )));
        }
        let row = sqlx::query(
            "UPDATE tasks \
             SET status = 'CANCEL_REQUESTED', \
                 cancel_requested_at = COALESCE(cancel_requested_at, now()), \
                 updated_at = now() \
             WHERE tenant_id = $1 AND id = $2 \
               AND status = ANY($3) \
             RETURNING id, tenant_id, agent_id, name, status, used_tool_calls, budget_spent",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(&CANCELLABLE_TASK_STATUSES[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(row) = row else {
            return Err(StoreError::Conflict(
                "Task status cannot be cancelled".into(),
            ));
        };
        let task = Self::map_task_row(&row);
        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(if admin {
            "gateway.task_cancel_requested.admin"
        } else {
            "gateway.task_cancel_requested"
        })
        .bind(json!({ "actor": actor, "admin": admin, "trace_id": trace_id }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(Some(task))
    }

    #[cfg(feature = "runtime")]
    #[allow(clippy::too_many_arguments)]
    pub async fn queue_tool_execution(
        &self,
        tenant_id: &str,
        agent_id: &str,
        subject: &str,
        permissions: &[String],
        task_id: Uuid,
        tool: &str,
        action: &str,
        arguments: &Value,
        cost_usd: Decimal,
        idempotency_key: Option<&str>,
        trace_id: &str,
        traceparent: Option<&str>,
        signer: &SigningKeyringProvider,
    ) -> Result<ToolExecutionRecord, StoreError> {
        let tenant = Self::parse_uuid(tenant_id, "tenant_id")?;
        let agent = Self::parse_uuid(agent_id, "agent_id")?;

        if cost_usd.is_sign_negative() || cost_usd < Decimal::ZERO {
            return Err(StoreError::Conflict("negative-cost-not-allowed".into()));
        }
        if cost_usd.scale() > 6 {
            return Err(StoreError::Conflict(
                "cost-precision-exceeds-6-decimals".into(),
            ));
        }
        let required_tool_perm = format!("tool:{tool}");
        if !permissions.iter().any(|p| p == "tools:execute")
            || !permissions.iter().any(|p| p == &required_tool_perm)
        {
            return Err(StoreError::PolicyDenied("Missing tool permission".into()));
        }

        let issuer = self
            .task_context_issuer
            .as_deref()
            .ok_or_else(|| StoreError::SignerUnavailable("TASK_CONTEXT_ISSUER missing".into()))?;
        let audience = self
            .task_context_audience
            .as_deref()
            .ok_or_else(|| StoreError::SignerUnavailable("TASK_CONTEXT_AUDIENCE missing".into()))?;

        let request_payload = json!({
            "action": action,
            "arguments": arguments,
        });
        let request_hash_v2 = Self::canonical_request_hash_v2(tool, &request_payload, cost_usd);
        let request_hash_v1 = Self::canonical_request_hash_v1(tool, &request_payload, cost_usd);
        let key = idempotency_key
            .map(str::to_string)
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let mut tx = self.begin_tenant_tx(tenant).await?;

        let task_row = sqlx::query(
            "SELECT id, tenant_id, agent_id, name, status, used_tool_calls, max_tool_calls, \
                    budget_limit, budget_reserved, budget_spent, cancel_requested_at \
             FROM tasks WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(task_row) = task_row else {
            return Err(StoreError::NotFound("Task not found".into()));
        };

        let task_agent: Uuid = task_row.get("agent_id");
        if task_agent != agent {
            return Err(StoreError::NotFound("Task not found".into()));
        }
        let task_status: String = task_row.get("status");
        let cancel_requested_at: Option<DateTime<Utc>> = task_row.get("cancel_requested_at");
        let used_calls: i32 = task_row.get("used_tool_calls");
        let max_calls: i32 = task_row.get("max_tool_calls");
        let budget_limit: Decimal = task_row.get("budget_limit");
        let budget_reserved: Decimal = task_row.get("budget_reserved");
        let budget_spent: Decimal = task_row.get("budget_spent");
        let task_dto = Self::map_task_row(&task_row);

        // Idempotent replay check before budget/cancellation gates.
        let existing_exec = sqlx::query(
            "SELECT id, status, request_hash FROM tool_executions \
             WHERE tenant_id = $1 AND task_id = $2 AND idempotency_key = $3",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if let Some(ex) = existing_exec {
            let existing_hash: String = ex.get("request_hash");
            if existing_hash != request_hash_v2 && existing_hash != request_hash_v1 {
                return Err(StoreError::Conflict(
                    "Idempotency key reused with different request".into(),
                ));
            }
            let exec_id: Uuid = ex.get("id");
            let status: String = ex.get("status");
            tx.commit()
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            return Ok(ToolExecutionRecord {
                task: task_dto,
                execution_id: exec_id,
                status,
                idempotent: true,
            });
        }

        if cancel_requested_at.is_some()
            || !ADMISSIBLE_TASK_STATUSES.contains(&task_status.as_str())
        {
            return Err(StoreError::Conflict("Task is cancelled or closed".into()));
        }

        // Defense-in-depth: hard denylist always overrides tenant_tool_policies.
        if HARD_DENIED_TOOLS.contains(&tool) {
            sqlx::query(
                "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
                 VALUES ($1, $2, 'policy.denied', $3)",
            )
            .bind(tenant)
            .bind(task_id)
            .bind(json!({
                "agent_id": agent.to_string(),
                "tool": tool,
                "decision": "DENY",
                "reason": "denied-tool",
                "trace_id": trace_id,
            }))
            .execute(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            return Err(StoreError::PolicyDenied("denied-tool".into()));
        }

        let policy_row = sqlx::query(
            "SELECT policy_version, enabled, requires_approval FROM tenant_tool_policies \
             WHERE tenant_id = $1 AND tool_name = $2",
        )
        .bind(tenant)
        .bind(tool)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let (policy_version, requires_approval): (String, bool) = match policy_row {
            Some(row) if row.get::<bool, _>("enabled") => (
                row.get("policy_version"),
                row.get::<bool, _>("requires_approval"),
            ),
            _ => {
                sqlx::query(
                    "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
                     VALUES ($1, $2, 'policy.denied', $3)",
                )
                .bind(tenant)
                .bind(task_id)
                .bind(json!({
                    "agent_id": agent.to_string(),
                    "tool": tool,
                    "decision": "DENY",
                    "reason": "tool-policy-disabled-or-missing",
                    "trace_id": trace_id,
                }))
                .execute(&mut *tx)
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?;
                tx.commit()
                    .await
                    .map_err(|e| StoreError::Unavailable(e.to_string()))?;
                return Err(StoreError::PolicyDenied(
                    "Tool policy disabled or missing".into(),
                ));
            }
        };

        // Pre-check call limit; authoritative atomic increment happens in Worker reserve().
        if used_calls >= max_calls {
            return Err(StoreError::Conflict("Tool call limit exceeded".into()));
        }
        let projected = budget_reserved
            .checked_add(budget_spent)
            .and_then(|s| s.checked_add(cost_usd))
            .ok_or_else(|| StoreError::Conflict("Budget overflow".into()))?;
        if projected > budget_limit {
            return Err(StoreError::Conflict("Budget exceeded".into()));
        }

        let (key_id, private_pem) = signer
            .load_active_key()
            .map_err(|e| StoreError::SignerUnavailable(e.to_string()))?;
        let execution_id = Uuid::new_v4();
        let scoped_permissions = vec!["tools:execute".to_string(), required_tool_perm];
        let signed_context = sign_task_context(
            &private_pem,
            &key_id,
            TaskContextInput {
                issuer,
                audience,
                subject,
                agent_id: agent,
                tenant_id: tenant,
                task_id,
                execution_id,
                permissions: scoped_permissions,
                allowed_tools: vec![tool.to_string()],
                policy_version: &policy_version,
                args_hash: Some(canonical_args_hash(&request_payload)),
                lifetime_seconds: 300,
                now: None,
            },
        )
        .map_err(|e| StoreError::SignerUnavailable(e.to_string()))?;

        let initial_status = if requires_approval {
            "AWAITING_APPROVAL"
        } else {
            "PENDING"
        };
        sqlx::query(
            "INSERT INTO tool_executions \
             (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, \
              policy_version, signed_task_context, request_payload, estimated_cost) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(execution_id)
        .bind(tenant)
        .bind(task_id)
        .bind(tool)
        .bind(&key)
        .bind(&request_hash_v2)
        .bind(initial_status)
        .bind(&policy_version)
        .bind(&signed_context)
        .bind(&request_payload)
        .bind(cost_usd)
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        if !requires_approval {
            let mut outbox_payload = json!({ "execution_id": execution_id.to_string() });
            if let Some(tp) = traceparent {
                outbox_payload["traceparent"] = json!(tp);
            }
            sqlx::query(
                "INSERT INTO outbox_events(tenant_id, task_id, event_type, payload) \
                 VALUES ($1, $2, 'execution.ready', $3)",
            )
            .bind(tenant)
            .bind(task_id)
            .bind(outbox_payload)
            .execute(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        }

        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, 'policy.allowed', $3)",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(json!({
            "agent_id": agent.to_string(),
            "tool": tool,
            "action": action,
            "decision": "ALLOW",
            "reason": "allowlisted-tool",
            "trace_id": trace_id,
        }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        let audit_action = if requires_approval {
            "gateway.execution_awaiting_approval"
        } else {
            "gateway.execution_admitted"
        };
        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(audit_action)
        .bind(json!({
            "execution_id": execution_id.to_string(),
            "tool": tool,
            "policy_version": policy_version,
            "requires_approval": requires_approval,
            "trace_id": trace_id,
            "actor": subject,
        }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        Ok(ToolExecutionRecord {
            task: task_dto,
            execution_id,
            status: initial_status.to_string(),
            idempotent: false,
        })
    }

    #[cfg(feature = "runtime")]
    pub async fn get_execution(
        &self,
        tenant_id: &str,
        task_id: Uuid,
        execution_id: Uuid,
    ) -> Result<Option<ExecutionDetails>, StoreError> {
        let Ok(tenant) = Uuid::parse_str(tenant_id) else {
            return Ok(None);
        };
        let mut tx = self.begin_tenant_tx(tenant).await?;
        let row = sqlx::query(
            "SELECT e.id, e.tool_name, e.status, e.result, e.created_at, e.completed_at, t.agent_id \
             FROM tool_executions e \
             JOIN tasks t ON t.tenant_id = e.tenant_id AND t.id = e.task_id \
             WHERE e.tenant_id = $1 AND e.task_id = $2 AND e.id = $3",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(row.map(|r| {
            let created_at: DateTime<Utc> = r.get("created_at");
            let completed_at: Option<DateTime<Utc>> = r.get("completed_at");
            ExecutionDetails {
                execution_id: r.get("id"),
                tool: r.get("tool_name"),
                status: r.get("status"),
                result: r.get("result"),
                created_at: created_at.to_rfc3339(),
                completed_at: completed_at.map(|d| d.to_rfc3339()),
                agent_id: r.get("agent_id"),
            }
        }))
    }

    #[cfg(feature = "runtime")]
    #[allow(clippy::too_many_arguments)]
    pub async fn refresh_execution_context(
        &self,
        tenant_id: &str,
        agent_id: &str,
        subject: &str,
        permissions: &[String],
        task_id: Uuid,
        execution_id: Uuid,
        trace_id: &str,
        is_admin: bool,
        signer: &SigningKeyringProvider,
    ) -> Result<RefreshContextResult, StoreError> {
        let tenant = Self::parse_uuid(tenant_id, "tenant_id")?;
        let agent = Self::parse_uuid(agent_id, "agent_id")?;
        let issuer = self
            .task_context_issuer
            .as_deref()
            .ok_or_else(|| StoreError::SignerUnavailable("TASK_CONTEXT_ISSUER missing".into()))?;
        let audience = self
            .task_context_audience
            .as_deref()
            .ok_or_else(|| StoreError::SignerUnavailable("TASK_CONTEXT_AUDIENCE missing".into()))?;

        let mut tx = self.begin_tenant_tx(tenant).await?;
        // Explicit lock order: task row first, then tool_execution row.
        let task_row = sqlx::query(
            "SELECT agent_id, status AS task_status, cancel_requested_at \
             FROM tasks \
             WHERE tenant_id = $1 AND id = $2 \
             FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(task_row) = task_row else {
            return Err(StoreError::NotFound("Execution not found".into()));
        };
        let task_agent: Uuid = task_row.get("agent_id");
        let task_status: String = task_row.get("task_status");
        let cancelled: Option<DateTime<Utc>> = task_row.get("cancel_requested_at");

        if !is_admin && task_agent != agent {
            return Err(StoreError::NotFound("Execution not found".into()));
        }
        if cancelled.is_some() || !ADMISSIBLE_TASK_STATUSES.contains(&task_status.as_str()) {
            return Err(StoreError::Conflict("Task is cancelled or closed".into()));
        }

        let exec_row = sqlx::query(
            "SELECT status, tool_name, policy_version, request_payload \
             FROM tool_executions \
             WHERE tenant_id = $1 AND task_id = $2 AND id = $3 \
             FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(exec_row) = exec_row else {
            return Err(StoreError::NotFound("Execution not found".into()));
        };
        let exec_status: String = exec_row.get("status");
        let tool_name: String = exec_row.get("tool_name");
        let exec_policy_version: String = exec_row.get("policy_version");
        let request_payload: Value = exec_row.get("request_payload");
        if !REFRESHABLE_EXECUTION_STATUSES.contains(&exec_status.as_str()) {
            return Err(StoreError::Conflict("Execution is already terminal".into()));
        }

        let policy_row = sqlx::query(
            "SELECT policy_version, enabled FROM tenant_tool_policies \
             WHERE tenant_id = $1 AND tool_name = $2",
        )
        .bind(tenant)
        .bind(&tool_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let valid_policy = policy_row
            .map(|p| {
                p.get::<bool, _>("enabled")
                    && p.get::<String, _>("policy_version") == exec_policy_version
            })
            .unwrap_or(false);
        if !valid_policy {
            return Err(StoreError::PolicyDenied(
                "Tool policy revoked or changed".into(),
            ));
        }
        let tool_perm = format!("tool:{tool_name}");
        if !is_admin
            && (!permissions.iter().any(|p| p == "tools:execute")
                || !permissions.iter().any(|p| p == &tool_perm))
        {
            return Err(StoreError::PolicyDenied(
                "Caller lacks permission to refresh context".into(),
            ));
        }

        let (key_id, private_pem) = signer
            .load_active_key()
            .map_err(|e| StoreError::SignerUnavailable(e.to_string()))?;
        let ctx_perms = vec!["tools:execute".to_string(), tool_perm];
        let signed = sign_task_context(
            &private_pem,
            &key_id,
            TaskContextInput {
                issuer,
                audience,
                subject,
                agent_id: task_agent,
                tenant_id: tenant,
                task_id,
                execution_id,
                permissions: ctx_perms,
                allowed_tools: vec![tool_name.clone()],
                policy_version: &exec_policy_version,
                args_hash: Some(canonical_args_hash(&request_payload)),
                lifetime_seconds: 300,
                now: None,
            },
        )
        .map_err(|e| StoreError::SignerUnavailable(e.to_string()))?;

        sqlx::query(
            "UPDATE tool_executions SET signed_task_context = $1 \
             WHERE tenant_id = $2 AND task_id = $3 AND id = $4",
        )
        .bind(&signed)
        .bind(tenant)
        .bind(task_id)
        .bind(execution_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, 'gateway.execution_context_refreshed', $3)",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(json!({
            "execution_id": execution_id.to_string(),
            "tool": tool_name,
            "key_id": key_id,
            "policy_version": exec_policy_version,
            "trace_id": trace_id,
            "actor": subject,
        }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        Ok(RefreshContextResult {
            execution_id,
            status: exec_status,
            key_id,
            refreshed: true,
        })
    }

    #[cfg(feature = "admin")]
    pub async fn admin_cancel_task(
        &self,
        tenant_id: &str,
        task_id: Uuid,
        actor: &str,
        trace_id: &str,
    ) -> Result<Option<Task>, StoreError> {
        let Ok(tenant) = Uuid::parse_str(tenant_id) else {
            return Ok(None);
        };
        let mut tx = self.begin_tenant_tx(tenant).await?;
        let current = sqlx::query(
            "SELECT id, tenant_id, agent_id, name, status, used_tool_calls, budget_spent \
             FROM tasks WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(current) = current else {
            return Ok(None);
        };
        let current_status: String = current.get("status");
        if current_status == "CANCEL_REQUESTED" {
            let task = Self::map_task_row(&current);
            tx.commit()
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            return Ok(Some(task));
        }
        if !CANCELLABLE_TASK_STATUSES.contains(&current_status.as_str()) {
            return Err(StoreError::Conflict(format!(
                "Task status {current_status} cannot be cancelled"
            )));
        }

        // Direct terminalization to CANCELLED when PENDING/QUEUED and no active execution exists.
        let has_active_exec: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM tool_executions \
                 WHERE tenant_id = $1 AND task_id = $2 \
                   AND status IN ('PENDING', 'RUNNING', 'RETRY_WAIT') \
             )",
        )
        .bind(tenant)
        .bind(task_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        let target_status =
            if matches!(current_status.as_str(), "PENDING" | "QUEUED") && !has_active_exec {
                "CANCELLED"
            } else {
                "CANCEL_REQUESTED"
            };

        let row = sqlx::query(
            "UPDATE tasks \
             SET status = $3, \
                 cancel_requested_at = COALESCE(cancel_requested_at, now()), \
                 updated_at = now() \
             WHERE tenant_id = $1 AND id = $2 \
               AND status = ANY($4) \
             RETURNING id, tenant_id, agent_id, name, status, used_tool_calls, budget_spent",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(target_status)
        .bind(&CANCELLABLE_TASK_STATUSES[..])
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(row) = row else {
            return Err(StoreError::Conflict(
                "Task status cannot be cancelled".into(),
            ));
        };
        let task = Self::map_task_row(&row);
        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, 'gateway.task_cancel_requested.admin', $3)",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(json!({
            "actor": actor,
            "admin": true,
            "target_status": target_status,
            "trace_id": trace_id,
        }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(Some(task))
    }

    #[cfg(feature = "admin")]
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_outcome_unknown(
        &self,
        tenant_id: &str,
        task_id: Uuid,
        execution_id: Uuid,
        outcome: &str,
        result: Option<&Value>,
        reason: Option<&str>,
        actor: &str,
        trace_id: &str,
    ) -> Result<ResolveOutcomeResult, StoreError> {
        let tenant = Self::parse_uuid(tenant_id, "tenant_id")?;
        if outcome != "SUCCEEDED" && outcome != "FAILED" {
            return Err(StoreError::Conflict("Invalid resolution outcome".into()));
        }
        let success = outcome == "SUCCEEDED";
        let mut tx = self.begin_tenant_tx(tenant).await?;

        // Explicit lock order: task row first, then tool_execution row.
        let task_exists = sqlx::query(
            "SELECT 1 FROM tasks \
             WHERE tenant_id = $1 AND id = $2 \
             FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if task_exists.is_none() {
            return Err(StoreError::NotFound("Execution not found".into()));
        }

        let row = sqlx::query(
            "SELECT status, tool_name, fencing_token \
             FROM tool_executions \
             WHERE tenant_id = $1 AND task_id = $2 AND id = $3 \
             FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(row) = row else {
            return Err(StoreError::NotFound("Execution not found".into()));
        };
        let status: String = row.get("status");
        let tool_name: String = row.get("tool_name");
        let token: i64 = row.get("fencing_token");
        if status != "OUTCOME_UNKNOWN" {
            return Err(StoreError::Conflict(format!(
                "Execution status is {status}, expected OUTCOME_UNKNOWN"
            )));
        }

        sqlx::query(
            "UPDATE tool_executions \
             SET status = $1, completed_at = now(), result = $2, last_error = $3, \
                 fencing_token = fencing_token + 1 \
             WHERE tenant_id = $4 AND task_id = $5 AND id = $6 AND status = 'OUTCOME_UNKNOWN'",
        )
        .bind(outcome)
        .bind(result)
        .bind(reason)
        .bind(tenant)
        .bind(task_id)
        .bind(execution_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        let res_status_target = if success { "SETTLED" } else { "RELEASED" };
        let res_row = sqlx::query(
            "UPDATE budget_reservations SET status = $1 \
             WHERE tenant_id = $2 AND execution_id = $3 AND status = 'RESERVED' \
             RETURNING amount",
        )
        .bind(res_status_target)
        .bind(tenant)
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        let mut reservation_status = None;
        let mut reservation_amount = None;
        if let Some(r) = res_row {
            let amount: Decimal = r.get("amount");
            let spent_delta = if success { amount } else { Decimal::ZERO };
            sqlx::query(
                "UPDATE tasks \
                 SET budget_reserved = budget_reserved - $1, \
                     budget_spent = budget_spent + $2, \
                     updated_at = now() \
                 WHERE tenant_id = $3 AND id = $4",
            )
            .bind(amount)
            .bind(spent_delta)
            .bind(tenant)
            .bind(task_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            reservation_status = Some(res_status_target.to_string());
            reservation_amount = Some(amount.to_string());
        }

        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, 'admin.outcome_unknown_resolved', $3)",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(json!({
            "execution_id": execution_id.to_string(),
            "tool": tool_name,
            "outcome": outcome,
            "reason": reason,
            "previous_fencing_token": token,
            "reservation_amount": reservation_amount,
            "actor": actor,
            "trace_id": trace_id,
        }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        Ok(ResolveOutcomeResult {
            execution_id,
            status: outcome.to_string(),
            reservation_status,
        })
    }

    #[cfg(feature = "admin")]
    #[allow(clippy::too_many_arguments)]
    pub async fn decide_approval(
        &self,
        tenant_id: &str,
        task_id: Uuid,
        execution_id: Uuid,
        approve: bool,
        reason: Option<&str>,
        actor: &str,
        trace_id: &str,
        traceparent: Option<&str>,
    ) -> Result<ApprovalDecisionResult, StoreError> {
        let tenant = Self::parse_uuid(tenant_id, "tenant_id")?;
        let mut tx = self.begin_tenant_tx(tenant).await?;

        // Canonical lock order: tasks FOR UPDATE -> tool_executions FOR UPDATE.
        let task_row = sqlx::query(
            "SELECT status, cancel_requested_at FROM tasks \
             WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(task_row) = task_row else {
            return Err(StoreError::NotFound("Execution not found".into()));
        };
        let task_status: String = task_row.get("status");
        let cancelled: Option<chrono::DateTime<chrono::Utc>> = task_row.get("cancel_requested_at");
        if approve
            && (cancelled.is_some() || !ADMISSIBLE_TASK_STATUSES.contains(&task_status.as_str()))
        {
            return Err(StoreError::Conflict(
                "Task is cancelled or closed; cannot approve execution".into(),
            ));
        }

        let exec_row = sqlx::query(
            "SELECT status, tool_name, fencing_token FROM tool_executions \
             WHERE tenant_id = $1 AND task_id = $2 AND id = $3 FOR UPDATE",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(execution_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let Some(exec_row) = exec_row else {
            return Err(StoreError::NotFound("Execution not found".into()));
        };
        let exec_status: String = exec_row.get("status");
        let tool_name: String = exec_row.get("tool_name");
        let prev_token: i64 = exec_row.get("fencing_token");
        if exec_status != "AWAITING_APPROVAL" {
            return Err(StoreError::Conflict(format!(
                "Execution status is {exec_status}, expected AWAITING_APPROVAL"
            )));
        }

        let (new_status, decision_label, audit_action) = if approve {
            ("PENDING", "APPROVED", "admin.execution_approved")
        } else {
            ("DENIED", "REJECTED", "admin.execution_rejected")
        };

        if approve {
            sqlx::query(
                "UPDATE tool_executions \
                 SET status = 'PENDING', approved_by = $1, approved_at = now(), \
                     approval_reason = $2, fencing_token = fencing_token + 1 \
                 WHERE tenant_id = $3 AND task_id = $4 AND id = $5 \
                   AND status = 'AWAITING_APPROVAL'",
            )
            .bind(actor)
            .bind(reason)
            .bind(tenant)
            .bind(task_id)
            .bind(execution_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;

            let mut outbox_payload = json!({ "execution_id": execution_id.to_string() });
            if let Some(tp) = traceparent {
                outbox_payload["traceparent"] = json!(tp);
            }
            sqlx::query(
                "INSERT INTO outbox_events(tenant_id, task_id, event_type, payload) \
                 VALUES ($1, $2, 'execution.ready', $3)",
            )
            .bind(tenant)
            .bind(task_id)
            .bind(outbox_payload)
            .execute(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        } else {
            sqlx::query(
                "UPDATE tool_executions \
                 SET status = 'DENIED', completed_at = now(), approved_by = $1, \
                     approved_at = now(), approval_reason = $2, \
                     last_error = 'rejected_by_operator', fencing_token = fencing_token + 1 \
                 WHERE tenant_id = $3 AND task_id = $4 AND id = $5 \
                   AND status = 'AWAITING_APPROVAL'",
            )
            .bind(actor)
            .bind(reason)
            .bind(tenant)
            .bind(task_id)
            .bind(execution_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        }

        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(tenant)
        .bind(task_id)
        .bind(audit_action)
        .bind(json!({
            "execution_id": execution_id.to_string(),
            "tool": tool_name,
            "decision": decision_label,
            "reason": reason,
            "previous_fencing_token": prev_token,
            "actor": actor,
            "trace_id": trace_id,
        }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        Ok(ApprovalDecisionResult {
            execution_id,
            status: new_status.to_string(),
            decision: decision_label.to_string(),
        })
    }

    #[cfg(feature = "admin")]
    pub async fn list_admin_executions(
        &self,
        tenant_id: &str,
        status: &str,
        limit: i64,
    ) -> Result<AdminExecutionListResponse, StoreError> {
        if !ADMIN_QUEUE_ALLOWED_STATUSES.contains(&status) || !(1..=100).contains(&limit) {
            return Err(StoreError::Conflict("Invalid admin queue query".into()));
        }
        let tenant = Self::parse_uuid(tenant_id, "tenant_id")?;
        let mut tx = self.begin_tenant_tx(tenant).await?;
        let rows = sqlx::query(
            "SELECT id, task_id, tool_name, status, estimated_cost, created_at, last_error, request_payload \
             FROM tool_executions \
             WHERE tenant_id = $1 AND status = $2 \
             ORDER BY created_at ASC, id ASC \
             LIMIT $3",
        )
        .bind(tenant)
        .bind(status)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;

        let executions = rows
            .into_iter()
            .map(|r| {
                let created_at: DateTime<Utc> = r.get("created_at");
                let raw_err: Option<String> = r.get("last_error");
                let raw_payload: Value = r.get("request_payload");
                AdminExecutionItem {
                    execution_id: r.get("id"),
                    task_id: r.get("task_id"),
                    tool: r.get("tool_name"),
                    status: r.get("status"),
                    estimated_cost: r.get("estimated_cost"),
                    created_at: created_at.to_rfc3339(),
                    last_error: Self::sanitize_last_error(raw_err),
                    request_payload_preview: Self::sanitize_request_payload_preview(&raw_payload),
                }
            })
            .collect();

        Ok(AdminExecutionListResponse { executions })
    }

    #[cfg(feature = "runtime")]
    pub async fn audit_event(&self, event: AuditEvent) -> Result<(), StoreError> {
        let tenant = Self::parse_uuid(&event.tenant_id, "tenant_id")?;
        let mut tx = self.begin_tenant_tx(tenant).await?;
        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(tenant)
        .bind(event.task_id)
        .bind(&event.event_type)
        .bind(json!({
            "agent_id": event.agent_id,
            "decision": event.decision,
            "reason": event.reason,
            "trace_id": event.trace_id,
        }))
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(())
    }

    #[cfg(feature = "runtime")]
    pub async fn list_audit_page(
        &self,
        tenant_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> Result<AuditListResponse, StoreError> {
        let Ok(tenant) = Uuid::parse_str(tenant_id) else {
            return Ok(AuditListResponse {
                events: vec![],
                next_cursor: None,
            });
        };
        let clamped_after = after_seq.max(0);
        let clamped_limit = limit.clamp(1, 500);
        let mut tx = self.begin_tenant_tx(tenant).await?;
        let rows = sqlx::query(
            "SELECT id, seq_no, task_id, action, metadata, occurred_at, prev_hash, entry_hash \
             FROM security_audit \
             WHERE tenant_id = $1 AND seq_no > $2 \
             ORDER BY seq_no ASC \
             LIMIT $3",
        )
        .bind(tenant)
        .bind(clamped_after)
        .bind(clamped_limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let events: Vec<AuditRecord> = rows
            .into_iter()
            .map(|r| {
                let id: Uuid = r.get("id");
                let seq_no: i64 = r.get("seq_no");
                let task_id: Option<Uuid> = r.get("task_id");
                let meta: Value = r.get("metadata");
                let occurred_at: DateTime<Utc> = r.get("occurred_at");
                let prev_hash: String = r.get("prev_hash");
                let entry_hash: String = r.get("entry_hash");
                AuditRecord {
                    event_id: Some(id),
                    seq_no,
                    tenant_id: tenant.to_string(),
                    task_id,
                    event_type: r.get("action"),
                    details: meta,
                    timestamp: Some(occurred_at.to_rfc3339()),
                    prev_hash: Some(prev_hash),
                    entry_hash: Some(entry_hash),
                }
            })
            .collect();
        let next_cursor = if events.len() as i64 == clamped_limit {
            events.last().map(|e| e.seq_no)
        } else {
            None
        };
        Ok(AuditListResponse {
            events,
            next_cursor,
        })
    }
}

#[cfg(all(test, feature = "admin"))]
mod admin_preview_tests {
    use super::*;

    #[test]
    fn redacts_secret_keys_and_value_patterns_and_caps_utf8_1kib() {
        let payload = json!({
            "arguments": {
                "path": "notes/plan.md",
                "access_token": "tok-12345",
                "client_secret": "sec-999",
                "db_password": "pw-abc",
                "Authorization": "Basic dXNlcjpwYXNz",
                "note_bearer": "use Bearer eyJhbGciOiJFZERTQSJ9.abc.def",
                "note_openai": "key sk-proj-1234567890",
                "note_github": "pat ghp_1234567890abcdef",
                "note_pem": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEG",
                "safe": "żółć 🚀"
            }
        });

        let preview =
            PostgresGatewayStore::sanitize_request_payload_preview(&payload).expect("preview");
        assert!(preview.len() <= 1024);
        for leaked in [
            "tok-12345",
            "sec-999",
            "pw-abc",
            "dXNlcjpwYXNz",
            "eyJhbGciOiJFZERTQSJ9",
            "sk-proj-1234567890",
            "ghp_1234567890abcdef",
            "MIGHAgEAMBMGByqGSM49AgEG",
        ] {
            assert!(
                !preview.contains(leaked),
                "leaked secret fragment: {leaked}"
            );
        }
        assert!(preview.contains("[REDACTED]"));
        assert!(preview.contains("notes/plan.md"));
        assert!(preview.contains("żółć 🚀"));

        // Verify strict <= 1024 byte UTF-8 boundary truncation with multi-byte chars
        let huge = json!({ "content": "ż".repeat(800) });
        let truncated =
            PostgresGatewayStore::sanitize_request_payload_preview(&huge).expect("truncated");
        assert!(truncated.len() <= 1024);
        assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());
    }
}
