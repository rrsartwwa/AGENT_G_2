DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_exporter_runtime') THEN
        CREATE ROLE audit_exporter_runtime LOGIN PASSWORD 'audit_exporter_dev_only_password';
    END IF;
END $$;
GRANT CONNECT ON DATABASE gateway TO audit_exporter_runtime;
GRANT USAGE ON SCHEMA public, app TO audit_exporter_runtime;
GRANT SELECT ON tenants, security_audit TO audit_exporter_runtime;
GRANT SELECT, INSERT, UPDATE (last_exported_seq, last_exported_hash, updated_at)
    ON audit_export_checkpoints TO audit_exporter_runtime;
-- Audit exporter cannot read/modify tasks, executions, budgets, or DELETE rows, and has no BYPASSRLS.
