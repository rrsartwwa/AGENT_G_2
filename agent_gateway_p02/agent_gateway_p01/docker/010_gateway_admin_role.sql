DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_admin_runtime') THEN
        CREATE ROLE gateway_admin_runtime LOGIN PASSWORD 'gateway_admin_dev_only_password';
    END IF;
END $$;
GRANT CONNECT ON DATABASE gateway TO gateway_admin_runtime;
GRANT USAGE ON SCHEMA public, app TO gateway_admin_runtime;
GRANT SELECT ON tenants, tasks, tool_executions, budget_reservations, security_audit TO gateway_admin_runtime;
GRANT UPDATE (status, completed_at, result, last_error, fencing_token) ON tool_executions TO gateway_admin_runtime;
GRANT UPDATE (status) ON budget_reservations TO gateway_admin_runtime;
GRANT UPDATE (budget_reserved, budget_spent, updated_at) ON tasks TO gateway_admin_runtime;
GRANT INSERT ON security_audit TO gateway_admin_runtime;

-- Tighten public gateway_runtime back to strict least privilege (remove admin-resolve grants).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_runtime') THEN
        REVOKE UPDATE (status, completed_at, result, last_error, fencing_token) ON tool_executions FROM gateway_runtime;
        REVOKE SELECT, UPDATE (status) ON budget_reservations FROM gateway_runtime;
        REVOKE UPDATE (budget_reserved, budget_spent, updated_at) ON tasks FROM gateway_runtime;
        -- Re-assert legitimate gateway_runtime task/context grants.
        GRANT UPDATE (status, cancel_requested_at, updated_at) ON tasks TO gateway_runtime;
        GRANT UPDATE (signed_task_context) ON tool_executions TO gateway_runtime;
    END IF;
END $$;
-- gateway_admin_runtime cannot delete rows, bypass RLS, modify policies, or publish Outbox.
