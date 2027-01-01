-- Idempotent grant enabling dedicated agent-gateway-admin binary to approve or reject
-- Human-in-the-Loop (AWAITING_APPROVAL) executions under gateway_admin_runtime (RLS-enforced).
-- Rollback:
--   REVOKE INSERT ON outbox_events FROM gateway_admin_runtime;
--   REVOKE UPDATE (approved_by, approved_at, approval_reason) ON tool_executions FROM gateway_admin_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_admin_runtime') THEN
        GRANT UPDATE (status, approved_by, approved_at, approval_reason, completed_at, last_error, fencing_token)
            ON tool_executions TO gateway_admin_runtime;
        GRANT INSERT ON outbox_events TO gateway_admin_runtime;
    END IF;
END $$;
