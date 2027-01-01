DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_runtime') THEN
        GRANT UPDATE (status, completed_at, result, last_error, fencing_token) ON tool_executions TO gateway_runtime;
        GRANT SELECT, UPDATE (status) ON budget_reservations TO gateway_runtime;
        GRANT UPDATE (budget_reserved, budget_spent, updated_at) ON tasks TO gateway_runtime;
    END IF;
END $$;
