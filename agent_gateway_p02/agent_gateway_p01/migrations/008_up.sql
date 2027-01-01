BEGIN;

ALTER TABLE tenant_tool_policies
    ADD COLUMN IF NOT EXISTS requires_approval boolean NOT NULL DEFAULT false;

ALTER TABLE tool_executions
    ADD COLUMN IF NOT EXISTS approved_by text,
    ADD COLUMN IF NOT EXISTS approved_at timestamptz,
    ADD COLUMN IF NOT EXISTS approval_reason text;

CREATE INDEX IF NOT EXISTS idx_executions_awaiting_approval
    ON tool_executions(tenant_id, created_at)
    WHERE status = 'AWAITING_APPROVAL';

COMMIT;
