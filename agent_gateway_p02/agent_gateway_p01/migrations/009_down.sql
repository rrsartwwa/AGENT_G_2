DROP INDEX IF EXISTS idx_tool_executions_admin_queue;

ALTER TABLE tasks
  DROP COLUMN IF EXISTS create_request_hash;
