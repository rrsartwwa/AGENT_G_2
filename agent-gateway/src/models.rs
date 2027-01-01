use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    CancelRequested,
    Cancelled,
    TimedOut,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Task {
    pub task_id: Uuid,
    pub tenant_id: String,
    pub agent_id: String,
    pub name: String,
    pub status: TaskStatus,
    pub tool_calls: u32,
    pub budget_usd: Decimal,
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub subject: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub permissions: Vec<String>,
    pub roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateTaskRequest {
    pub agent_id: String,
    pub name: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ToolExecutionRequest {
    pub tool: String,
    pub action: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
    #[serde(default)]
    pub cost_usd: Decimal,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ResolveExecutionRequest {
    pub outcome: String,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ApprovalDecisionRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEvent {
    pub event_type: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub task_id: Uuid,
    pub decision: Option<String>,
    pub reason: Option<String>,
    pub trace_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditRecord {
    pub event_id: Option<Uuid>,
    pub seq_no: i64,
    pub tenant_id: String,
    pub task_id: Option<Uuid>,
    pub event_type: String,
    pub details: serde_json::Value,
    pub timestamp: Option<String>,
    pub prev_hash: Option<String>,
    pub entry_hash: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditListResponse {
    pub events: Vec<AuditRecord>,
    pub next_cursor: Option<i64>,
}

#[cfg(feature = "admin")]
#[derive(Clone, Debug, Serialize)]
pub struct AdminExecutionItem {
    pub execution_id: Uuid,
    pub task_id: Uuid,
    pub tool: String,
    pub status: String,
    pub estimated_cost: Decimal,
    pub created_at: String,
    pub last_error: Option<String>,
    pub request_payload_preview: Option<String>,
}

#[cfg(feature = "admin")]
#[derive(Clone, Debug, Serialize)]
pub struct AdminExecutionListResponse {
    pub executions: Vec<AdminExecutionItem>,
}
