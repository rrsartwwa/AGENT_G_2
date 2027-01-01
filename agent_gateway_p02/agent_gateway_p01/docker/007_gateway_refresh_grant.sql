DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_runtime') THEN
        GRANT UPDATE (signed_task_context) ON tool_executions TO gateway_runtime;
    END IF;
END $$;
