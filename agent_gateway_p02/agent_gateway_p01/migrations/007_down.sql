BEGIN;

DROP TRIGGER IF EXISTS trg_security_audit_prevent_truncate ON security_audit;

COMMIT;
