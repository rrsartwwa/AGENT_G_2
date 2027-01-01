use std::{collections::HashMap, sync::Mutex};

use rust_decimal::Decimal;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    models::{AuditEvent, AuditListResponse, AuditRecord, Task, TaskStatus},
    store::{StoreError, ToolExecutionRecord},
};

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

#[derive(Default)]
struct MemoryData {
    tasks: HashMap<Uuid, Task>,
    task_idempotency: HashMap<(String, String, String), (Uuid, String)>,
    execution_idempotency: HashMap<(String, Uuid, String), Uuid>,
    audit: Vec<AuditEvent>,
    #[cfg(test)]
    fail_audit: bool,
}

#[derive(Default)]
pub struct MemoryGatewayStore {
    data: Mutex<MemoryData>,
}

impl MemoryGatewayStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_task(
        &self,
        tenant_id: &str,
        agent_id: &str,
        name: &str,
        idempotency_key: Option<&str>,
        _actor: &str,
        trace_id: &str,
    ) -> Result<Task, StoreError> {
        let mut data = self
            .data
            .lock()
            .map_err(|_| StoreError::Unavailable("state lock poisoned".into()))?;

        let request_hash = canonical_create_task_hash(agent_id, name);
        if let Some(key) = idempotency_key {
            let lookup = (tenant_id.to_string(), agent_id.to_string(), key.to_string());
            if let Some((existing_id, existing_hash)) = data.task_idempotency.get(&lookup) {
                if existing_hash != &request_hash {
                    return Err(StoreError::Conflict(
                        "Idempotency key reused with different request".into(),
                    ));
                }
                if let Some(existing) = data.tasks.get(existing_id) {
                    return Ok(existing.clone());
                }
            }
        }

        let task = Task {
            task_id: Uuid::new_v4(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            name: name.to_string(),
            status: TaskStatus::Queued,
            tool_calls: 0,
            budget_usd: Decimal::ZERO,
        };
        data.tasks.insert(task.task_id, task.clone());
        if let Some(key) = idempotency_key {
            data.task_idempotency.insert(
                (tenant_id.to_string(), agent_id.to_string(), key.to_string()),
                (task.task_id, request_hash),
            );
        }
        data.audit.push(AuditEvent {
            event_type: "task.created".to_string(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            task_id: task.task_id,
            decision: None,
            reason: None,
            trace_id: Some(trace_id.to_string()),
        });
        Ok(task)
    }

    pub fn get_task(&self, tenant_id: &str, task_id: Uuid) -> Result<Option<Task>, StoreError> {
        let data = self
            .data
            .lock()
            .map_err(|_| StoreError::Unavailable("state lock poisoned".into()))?;
        Ok(data
            .tasks
            .get(&task_id)
            .filter(|t| t.tenant_id == tenant_id)
            .cloned())
    }

    pub fn cancel_task(
        &self,
        tenant_id: &str,
        task_id: Uuid,
        _actor: &str,
        admin: bool,
        trace_id: &str,
    ) -> Result<Option<Task>, StoreError> {
        let mut data = self
            .data
            .lock()
            .map_err(|_| StoreError::Unavailable("state lock poisoned".into()))?;
        let Some(task) = data.tasks.get_mut(&task_id) else {
            return Ok(None);
        };
        if task.tenant_id != tenant_id {
            return Ok(None);
        }
        if task.status == TaskStatus::CancelRequested {
            return Ok(Some(task.clone()));
        }
        if !matches!(task.status, TaskStatus::Queued | TaskStatus::Running) {
            return Err(StoreError::Conflict(format!(
                "Task status {:?} cannot be cancelled",
                task.status
            )));
        }
        task.status = TaskStatus::CancelRequested;
        let updated = task.clone();
        data.audit.push(AuditEvent {
            event_type: if admin {
                "task.cancel_requested.admin"
            } else {
                "task.cancel_requested"
            }
            .to_string(),
            tenant_id: updated.tenant_id.clone(),
            agent_id: updated.agent_id.clone(),
            task_id: updated.task_id,
            decision: None,
            reason: None,
            trace_id: Some(trace_id.to_string()),
        });
        Ok(Some(updated))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_tool(
        &self,
        tenant_id: &str,
        agent_id: &str,
        task_id: Uuid,
        tool: &str,
        _action: &str,
        cost_usd: Decimal,
        max_tool_calls: u32,
        max_budget_usd: Decimal,
        idempotency_key: Option<&str>,
        _actor: &str,
        trace_id: &str,
    ) -> Result<ToolExecutionRecord, StoreError> {
        if cost_usd < Decimal::ZERO {
            return Err(StoreError::Conflict("negative-cost-not-allowed".into()));
        }

        let mut data = self
            .data
            .lock()
            .map_err(|_| StoreError::Unavailable("state lock poisoned".into()))?;

        if let Some(key) = idempotency_key {
            let lookup = (tenant_id.to_string(), task_id, key.to_string());
            if let Some(exec_id) = data.execution_idempotency.get(&lookup).copied()
                && let Some(task) = data.tasks.get(&task_id)
            {
                return Ok(ToolExecutionRecord {
                    task: task.clone(),
                    execution_id: exec_id,
                    status: "ACCEPTED".to_string(),
                    idempotent: true,
                });
            }
        }

        let task = data
            .tasks
            .get_mut(&task_id)
            .ok_or_else(|| StoreError::NotFound("Task not found".into()))?;
        if task.tenant_id != tenant_id {
            return Err(StoreError::NotFound("Task not found".into()));
        }
        if !matches!(task.status, TaskStatus::Queued | TaskStatus::Running) {
            return Err(StoreError::Conflict("task-not-admissible".into()));
        }
        if task.tool_calls >= max_tool_calls {
            return Err(StoreError::Conflict("max-tool-calls-exceeded".into()));
        }
        let next_budget = task
            .budget_usd
            .checked_add(cost_usd)
            .ok_or_else(|| StoreError::Conflict("budget-overflow".into()))?;
        if next_budget > max_budget_usd {
            return Err(StoreError::Conflict("budget-exceeded".into()));
        }

        task.tool_calls += 1;
        task.budget_usd = next_budget;
        task.status = TaskStatus::Running;
        let updated = task.clone();
        let execution_id = Uuid::new_v4();

        if let Some(key) = idempotency_key {
            data.execution_idempotency.insert(
                (tenant_id.to_string(), task_id, key.to_string()),
                execution_id,
            );
        }
        data.audit.push(AuditEvent {
            event_type: "tool.executed".to_string(),
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            task_id,
            decision: Some("ALLOW".to_string()),
            reason: Some(tool.to_string()),
            trace_id: Some(trace_id.to_string()),
        });

        Ok(ToolExecutionRecord {
            task: updated,
            execution_id,
            status: "ACCEPTED".to_string(),
            idempotent: false,
        })
    }

    pub fn audit_event(&self, event: AuditEvent) -> Result<(), StoreError> {
        let mut data = self
            .data
            .lock()
            .map_err(|_| StoreError::Unavailable("state lock poisoned".into()))?;
        #[cfg(test)]
        if data.fail_audit {
            return Err(StoreError::Unavailable("simulated-audit-failure".into()));
        }
        data.audit.push(event);
        Ok(())
    }

    #[cfg(test)]
    pub fn list_audit(&self, tenant_id: &str) -> Result<Vec<AuditEvent>, StoreError> {
        let data = self
            .data
            .lock()
            .map_err(|_| StoreError::Unavailable("state lock poisoned".into()))?;
        Ok(data
            .audit
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect())
    }

    pub fn list_audit_page(
        &self,
        tenant_id: &str,
        after_seq: i64,
        limit: i64,
    ) -> Result<AuditListResponse, StoreError> {
        let data = self
            .data
            .lock()
            .map_err(|_| StoreError::Unavailable("state lock poisoned".into()))?;
        let clamped_after = after_seq.max(0);
        let clamped_limit = limit.clamp(1, 500);
        let all: Vec<AuditRecord> = data
            .audit
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .enumerate()
            .map(|(idx, e)| AuditRecord {
                event_id: None,
                seq_no: (idx + 1) as i64,
                tenant_id: e.tenant_id.clone(),
                task_id: Some(e.task_id),
                event_type: e.event_type.clone(),
                details: serde_json::json!({
                    "agent_id": e.agent_id,
                    "decision": e.decision,
                    "reason": e.reason,
                    "trace_id": e.trace_id,
                }),
                timestamp: None,
                prev_hash: None,
                entry_hash: None,
            })
            .filter(|r| r.seq_no > clamped_after)
            .take(clamped_limit as usize)
            .collect();
        let next_cursor = if all.len() as i64 == clamped_limit {
            all.last().map(|e| e.seq_no)
        } else {
            None
        };
        Ok(AuditListResponse {
            events: all,
            next_cursor,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_task_status(&self, task_id: Uuid, status: TaskStatus) {
        let mut data = self.data.lock().expect("state lock poisoned");
        if let Some(task) = data.tasks.get_mut(&task_id) {
            task.status = status;
        }
    }

    #[cfg(all(test, feature = "runtime"))]
    pub(crate) fn set_fail_audit(&self, fail: bool) {
        let mut data = self.data.lock().expect("state lock poisoned");
        data.fail_audit = fail;
    }
}

#[cfg(test)]
mod tests {
    use super::MemoryGatewayStore;
    use crate::{models::TaskStatus, store::StoreError};

    #[test]
    fn cancel_task_rejects_terminal_states_and_is_idempotent_for_cancel_requested() {
        let store = MemoryGatewayStore::new();
        for terminal in [
            TaskStatus::Succeeded,
            TaskStatus::Failed,
            TaskStatus::Cancelled,
            TaskStatus::TimedOut,
        ] {
            let task = store
                .create_task("tenant-a", "agent-a", "term", None, "actor", "trace-1")
                .unwrap();
            store.set_task_status(task.task_id, terminal.clone());

            let err = store
                .cancel_task("tenant-a", task.task_id, "actor", false, "trace-2")
                .unwrap_err();
            assert!(
                matches!(err, StoreError::Conflict(_)),
                "expected Conflict for terminal state {terminal:?}, got {err:?}"
            );
            assert_eq!(
                store
                    .get_task("tenant-a", task.task_id)
                    .unwrap()
                    .unwrap()
                    .status,
                terminal
            );
        }

        // Non-terminal task transitions once and repeated cancel stays idempotent without extra audit.
        let task = store
            .create_task("tenant-a", "agent-a", "open", None, "actor", "trace-3")
            .unwrap();
        let first = store
            .cancel_task("tenant-a", task.task_id, "actor", false, "trace-4")
            .unwrap()
            .unwrap();
        assert_eq!(first.status, TaskStatus::CancelRequested);
        let second = store
            .cancel_task("tenant-a", task.task_id, "actor", false, "trace-5")
            .unwrap()
            .unwrap();
        assert_eq!(second.status, TaskStatus::CancelRequested);

        let cancel_events = store
            .list_audit("tenant-a")
            .unwrap()
            .into_iter()
            .filter(|e| e.task_id == task.task_id && e.event_type == "task.cancel_requested")
            .count();
        assert_eq!(cancel_events, 1);
    }

    #[test]
    fn create_task_idempotency_rejects_mismatched_request_hash_with_conflict() {
        let store = MemoryGatewayStore::new();
        let t1 = store
            .create_task(
                "tenant-a",
                "agent-a",
                "alpha",
                Some("idem-1"),
                "actor",
                "tr-1",
            )
            .unwrap();
        let t2 = store
            .create_task(
                "tenant-a",
                "agent-a",
                "alpha",
                Some("idem-1"),
                "actor",
                "tr-2",
            )
            .unwrap();
        assert_eq!(t1.task_id, t2.task_id);

        let conflict = store
            .create_task(
                "tenant-a",
                "agent-a",
                "beta",
                Some("idem-1"),
                "actor",
                "tr-3",
            )
            .unwrap_err();
        assert!(matches!(conflict, StoreError::Conflict(_)));
    }
}
