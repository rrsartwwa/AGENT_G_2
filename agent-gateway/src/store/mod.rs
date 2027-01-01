pub mod memory;
pub mod postgres;

#[cfg(feature = "runtime")]
use rust_decimal::Decimal;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

#[cfg(feature = "runtime")]
use crate::context_signer::SigningKeyringProvider;
#[cfg(feature = "admin")]
use crate::models::AdminExecutionListResponse;
#[cfg(feature = "runtime")]
use crate::models::{AuditEvent, AuditListResponse};
use crate::{
    models::Task,
    store::{memory::MemoryGatewayStore, postgres::PostgresGatewayStore},
};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("signer unavailable: {0}")]
    SignerUnavailable(String),
    #[error("unavailable: {0}")]
    Unavailable(String),
    #[error("role mismatch: {0}")]
    RoleMismatch(String),
}

#[derive(Debug, Clone)]
pub struct ToolExecutionRecord {
    pub task: Task,
    pub execution_id: Uuid,
    pub status: String,
    pub idempotent: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutionDetails {
    pub execution_id: Uuid,
    pub tool: String,
    pub status: String,
    pub result: Option<Value>,
    pub created_at: String,
    pub completed_at: Option<String>,
    #[serde(skip_serializing)]
    pub agent_id: Uuid,
}

#[derive(Debug, Clone, Serialize)]
pub struct RefreshContextResult {
    pub execution_id: Uuid,
    pub status: String,
    pub key_id: String,
    pub refreshed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolveOutcomeResult {
    pub execution_id: Uuid,
    pub status: String,
    pub reservation_status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalDecisionResult {
    pub execution_id: Uuid,
    pub status: String,
    pub decision: String,
}

pub enum StoreBackend {
    Memory(MemoryGatewayStore),
    Postgres(PostgresGatewayStore),
}

impl StoreBackend {
    pub fn is_persistent(&self) -> bool {
        matches!(self, Self::Postgres(_))
    }

    pub async fn ensure_role_verified(&self) -> Result<(), StoreError> {
        match self {
            Self::Memory(_) => Ok(()),
            Self::Postgres(pg) => pg.ensure_role_verified().await,
        }
    }

    #[cfg(feature = "runtime")]
    pub async fn ready(&self, signer: &SigningKeyringProvider) -> bool {
        match self {
            Self::Memory(_) => true,
            Self::Postgres(pg) => pg.ready(signer).await,
        }
    }

    #[cfg(feature = "admin")]
    pub async fn ready(&self) -> bool {
        match self {
            Self::Memory(_) => true,
            Self::Postgres(pg) => pg.ready().await,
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
        match self {
            Self::Memory(m) => {
                m.create_task(tenant_id, agent_id, name, idempotency_key, actor, trace_id)
            }
            Self::Postgres(pg) => {
                pg.create_task(tenant_id, agent_id, name, idempotency_key, actor, trace_id)
                    .await
            }
        }
    }

    #[cfg(feature = "runtime")]
    pub async fn get_task(
        &self,
        tenant_id: &str,
        task_id: Uuid,
    ) -> Result<Option<Task>, StoreError> {
        match self {
            Self::Memory(m) => m.get_task(tenant_id, task_id),
            Self::Postgres(pg) => pg.get_task(tenant_id, task_id).await,
        }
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
        match self {
            Self::Memory(m) => m.cancel_task(tenant_id, task_id, actor, admin, trace_id),
            Self::Postgres(pg) => {
                pg.cancel_task(tenant_id, task_id, actor, admin, trace_id)
                    .await
            }
        }
    }

    #[cfg(feature = "admin")]
    pub async fn admin_cancel_task(
        &self,
        tenant_id: &str,
        task_id: Uuid,
        actor: &str,
        trace_id: &str,
    ) -> Result<Option<Task>, StoreError> {
        match self {
            Self::Memory(m) => m.cancel_task(tenant_id, task_id, actor, true, trace_id),
            Self::Postgres(pg) => {
                pg.admin_cancel_task(tenant_id, task_id, actor, trace_id)
                    .await
            }
        }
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
        max_tool_calls: u32,
        max_budget_usd: Decimal,
        idempotency_key: Option<&str>,
        trace_id: &str,
        traceparent: Option<&str>,
        signer: &SigningKeyringProvider,
    ) -> Result<ToolExecutionRecord, StoreError> {
        match self {
            Self::Memory(m) => m.execute_tool(
                tenant_id,
                agent_id,
                task_id,
                tool,
                action,
                cost_usd,
                max_tool_calls,
                max_budget_usd,
                idempotency_key,
                subject,
                trace_id,
            ),
            Self::Postgres(pg) => {
                pg.queue_tool_execution(
                    tenant_id,
                    agent_id,
                    subject,
                    permissions,
                    task_id,
                    tool,
                    action,
                    arguments,
                    cost_usd,
                    idempotency_key,
                    trace_id,
                    traceparent,
                    signer,
                )
                .await
            }
        }
    }

    #[cfg(feature = "runtime")]
    pub async fn get_execution(
        &self,
        tenant_id: &str,
        task_id: Uuid,
        execution_id: Uuid,
    ) -> Result<Option<ExecutionDetails>, StoreError> {
        match self {
            Self::Memory(_) => Ok(None),
            Self::Postgres(pg) => pg.get_execution(tenant_id, task_id, execution_id).await,
        }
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
        match self {
            Self::Memory(_) => Err(StoreError::NotFound("Execution not found".into())),
            Self::Postgres(pg) => {
                pg.refresh_execution_context(
                    tenant_id,
                    agent_id,
                    subject,
                    permissions,
                    task_id,
                    execution_id,
                    trace_id,
                    is_admin,
                    signer,
                )
                .await
            }
        }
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
        match self {
            Self::Memory(_) => Err(StoreError::NotFound("Execution not found".into())),
            Self::Postgres(pg) => {
                pg.resolve_outcome_unknown(
                    tenant_id,
                    task_id,
                    execution_id,
                    outcome,
                    result,
                    reason,
                    actor,
                    trace_id,
                )
                .await
            }
        }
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
        match self {
            Self::Memory(_) => Err(StoreError::NotFound("Execution not found".into())),
            Self::Postgres(pg) => {
                pg.decide_approval(
                    tenant_id,
                    task_id,
                    execution_id,
                    approve,
                    reason,
                    actor,
                    trace_id,
                    traceparent,
                )
                .await
            }
        }
    }

    #[cfg(feature = "admin")]
    pub async fn list_admin_executions(
        &self,
        tenant_id: &str,
        status: &str,
        limit: i64,
    ) -> Result<AdminExecutionListResponse, StoreError> {
        match self {
            Self::Memory(_) => Ok(AdminExecutionListResponse { executions: vec![] }),
            Self::Postgres(pg) => pg.list_admin_executions(tenant_id, status, limit).await,
        }
    }

    #[cfg(feature = "runtime")]
    pub async fn audit_event(&self, event: AuditEvent) -> Result<(), StoreError> {
        match self {
            Self::Memory(m) => m.audit_event(event),
            Self::Postgres(pg) => pg.audit_event(event).await,
        }
    }

    #[cfg(feature = "runtime")]
    pub async fn list_audit(
        &self,
        tenant_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> Result<AuditListResponse, StoreError> {
        match self {
            Self::Memory(m) => m.list_audit_page(tenant_id, after_seq, limit),
            Self::Postgres(pg) => pg.list_audit_page(tenant_id, after_seq, limit).await,
        }
    }
}
