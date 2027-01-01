BEGIN;

DROP INDEX IF EXISTS idx_executions_awaiting_approval;

ALTER TABLE tool_executions
    DROP COLUMN IF EXISTS approval_reason,
    DROP COLUMN IF EXISTS approved_at,
    DROP COLUMN IF EXISTS approved_by;

ALTER TABLE tenant_tool_policies
    DROP COLUMN IF EXISTS requires_approval;

COMMIT;
