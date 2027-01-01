BEGIN;

-- INFRA-05: enforce explicit state machine allowlist on tool_executions.status.
ALTER TABLE tool_executions
    ADD CONSTRAINT tool_executions_status_check
    CHECK (status IN (
        'AWAITING_APPROVAL',
        'PENDING',
        'RUNNING',
        'RETRY_WAIT',
        'OUTCOME_UNKNOWN',
        'SUCCEEDED',
        'FAILED',
        'DENIED',
        'CANCELLED'
    ));

-- INFRA-03: enable and force tenant-scoped RLS on tenants catalog table.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants
    USING (id = app.current_tenant_id())
    WITH CHECK (id = app.current_tenant_id());

-- INFRA-04: upgrade advisory lock hash from 32-bit hashtext() to 64-bit hashtextextended(..., 0)
-- and revoke public EXECUTE permission on the SECURITY DEFINER audit chain trigger function.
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
    PERFORM pg_advisory_xact_lock(hashtextextended('security_audit:' || NEW.tenant_id::text, 0));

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

REVOKE ALL ON FUNCTION app.security_audit_chain_insert() FROM PUBLIC;

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['gateway_runtime', 'gateway_admin_runtime', 'worker_runtime', 'reconciler_runtime']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION app.security_audit_chain_insert() TO %I', r);
        END IF;
    END LOOP;
END $$;

-- Controlled catalog helper for background loops (no BYPASSRLS, returns UUIDs only, never tenant names).
CREATE OR REPLACE FUNCTION app.list_tenant_ids()
RETURNS TABLE (id uuid)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT t.id FROM public.tenants AS t ORDER BY t.id;
$$;

REVOKE ALL ON FUNCTION app.list_tenant_ids() FROM PUBLIC;

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['publisher_runtime', 'reconciler_runtime', 'audit_exporter_runtime', 'worker_runtime']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION app.list_tenant_ids() TO %I', r);
        END IF;
    END LOOP;
END $$;

COMMIT;
