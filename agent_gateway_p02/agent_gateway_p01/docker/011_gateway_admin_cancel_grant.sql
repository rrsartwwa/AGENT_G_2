-- Idempotent grant enabling dedicated agent-gateway-admin binary to cancel tasks
-- under gateway_admin_runtime (RLS-enforced, single-tenant scoped).
-- Rollback: REVOKE UPDATE (status, cancel_requested_at) ON tasks FROM gateway_admin_runtime;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_admin_runtime') THEN
        GRANT UPDATE (status, cancel_requested_at, updated_at) ON tasks TO gateway_admin_runtime;
    END IF;
END $$;
