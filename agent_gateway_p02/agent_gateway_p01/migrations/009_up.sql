-- Migration 009:
-- 1. P1-04: canonical SHA-256 request hash for create_task idempotency conflict detection (409).
-- 2. Partial index for operator pending decisions queue (GET /admin/executions).
-- Backward-compatible: existing tasks rows keep NULL create_request_hash.

ALTER TABLE tasks
  ADD COLUMN IF NOT EXISTS create_request_hash text;

CREATE INDEX IF NOT EXISTS idx_tool_executions_admin_queue
  ON tool_executions (tenant_id, status, created_at ASC, id ASC)
  WHERE status IN ('AWAITING_APPROVAL', 'OUTCOME_UNKNOWN');
