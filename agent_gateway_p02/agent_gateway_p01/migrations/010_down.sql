BEGIN;

DROP FUNCTION IF EXISTS app.list_tenant_ids();

-- Restore 006_up.sql definition of app.security_audit_chain_insert() and public EXECUTE grant.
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

GRANT EXECUTE ON FUNCTION app.security_audit_chain_insert() TO PUBLIC;

DROP POLICY IF EXISTS tenant_isolation ON tenants;
ALTER TABLE tenants NO FORCE ROW LEVEL SECURITY;
ALTER TABLE tenants DISABLE ROW LEVEL SECURITY;

ALTER TABLE tool_executions
    DROP CONSTRAINT IF EXISTS tool_executions_status_check;

COMMIT;
