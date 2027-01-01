BEGIN;

CREATE TRIGGER trg_security_audit_prevent_truncate
    BEFORE TRUNCATE ON security_audit
    FOR EACH STATEMENT
    EXECUTE FUNCTION app.security_audit_prevent_mutation();

COMMIT;
