DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'reconciler_runtime') THEN
        CREATE ROLE reconciler_runtime LOGIN PASSWORD 'reconciler_dev_only_password';
    END IF;
END $$;
GRANT CONNECT ON DATABASE gateway TO reconciler_runtime;
GRANT USAGE ON SCHEMA public, app TO reconciler_runtime;
GRANT SELECT ON tenants, tasks, tool_executions, budget_reservations, outbox_events, security_audit TO reconciler_runtime;
GRANT UPDATE (budget_reserved, budget_spent, updated_at) ON tasks TO reconciler_runtime;
GRANT UPDATE (status, last_error, next_attempt_at, completed_at, lease_owner, lease_until, fencing_token)
    ON tool_executions TO reconciler_runtime;
GRANT UPDATE (status, fencing_token) ON budget_reservations TO reconciler_runtime;
GRANT INSERT ON outbox_events TO reconciler_runtime;
GRANT INSERT ON security_audit TO reconciler_runtime;
-- Reconciler cannot admit tasks, change policies, DELETE, own tables, or BYPASSRLS.
