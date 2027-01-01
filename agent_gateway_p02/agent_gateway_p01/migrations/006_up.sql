BEGIN;

ALTER TABLE security_audit
    ADD COLUMN seq_no bigint NOT NULL DEFAULT 0,
    ADD COLUMN prev_hash text NOT NULL DEFAULT '',
    ADD COLUMN entry_hash text NOT NULL DEFAULT '';

ALTER TABLE security_audit
    ADD CONSTRAINT security_audit_tenant_seq_unique UNIQUE (tenant_id, seq_no);

CREATE TABLE audit_export_checkpoints (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
    last_exported_seq bigint NOT NULL DEFAULT 0 CHECK (last_exported_seq >= 0),
    last_exported_hash text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE audit_export_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_export_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_export_checkpoints
    USING (tenant_id = app.current_tenant_id())
    WITH CHECK (tenant_id = app.current_tenant_id());

CREATE OR REPLACE FUNCTION app.security_audit_chain_insert()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, app, pg_temp
AS $$
DECLARE
    last_seq bigint;
    last_hash text;
    canonical text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('security_audit:' || NEW.tenant_id::text));

    SELECT seq_no, entry_hash
      INTO last_seq, last_hash
      FROM security_audit
     WHERE tenant_id = NEW.tenant_id
     ORDER BY seq_no DESC
     LIMIT 1;

    IF NEW.occurred_at IS NULL THEN
        NEW.occurred_at := now();
    END IF;
    NEW.seq_no := COALESCE(last_seq, 0) + 1;
    NEW.prev_hash := COALESCE(NULLIF(last_hash, ''), repeat('0', 64));

    canonical := NEW.tenant_id::text
        || '|' || NEW.seq_no::text
        || '|' || COALESCE(NEW.task_id::text, '')
        || '|' || NEW.action
        || '|' || NEW.metadata::text
        || '|' || to_char(NEW.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
        || '|' || NEW.prev_hash;

    NEW.entry_hash := encode(digest(canonical, 'sha256'), 'hex');
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_security_audit_chain_insert
    BEFORE INSERT ON security_audit
    FOR EACH ROW
    EXECUTE FUNCTION app.security_audit_chain_insert();

CREATE OR REPLACE FUNCTION app.security_audit_prevent_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'security_audit is immutable (append-only)';
END;
$$;

CREATE TRIGGER trg_security_audit_prevent_mutation
    BEFORE UPDATE OR DELETE ON security_audit
    FOR EACH ROW
    EXECUTE FUNCTION app.security_audit_prevent_mutation();

COMMIT;
