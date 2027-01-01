BEGIN;

DROP TRIGGER IF EXISTS trg_security_audit_prevent_mutation ON security_audit;
DROP FUNCTION IF EXISTS app.security_audit_prevent_mutation();
DROP TRIGGER IF EXISTS trg_security_audit_chain_insert ON security_audit;
DROP FUNCTION IF EXISTS app.security_audit_chain_insert();
DROP TABLE IF EXISTS audit_export_checkpoints;
ALTER TABLE security_audit DROP CONSTRAINT IF EXISTS security_audit_tenant_seq_unique;
ALTER TABLE security_audit
    DROP COLUMN IF EXISTS entry_hash,
    DROP COLUMN IF EXISTS prev_hash,
    DROP COLUMN IF EXISTS seq_no;

COMMIT;
