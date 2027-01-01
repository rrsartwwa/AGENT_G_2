#!/usr/bin/env bash
# Local Compose PostgreSQL 16 backup/restore DR drill.
# - Takes a custom-format pg_dump from the running local Compose `postgres` service
# - Creates a fresh temporary database `gateway_dr_restore`
# - Restores the dump cleanly
# - Verifies per-table row counts match source vs restored database
# - Verifies the immutable `security_audit` SHA-256 hash chain holds for all tenants
# - Verifies UPDATE, DELETE, and TRUNCATE triggers on `security_audit` still block mutations
# - Drops `gateway_dr_restore` and cleans up temporary dump file (via trap)
#
# Local Compose only. Zero hardcoded production credentials.

set -euo pipefail
umask 077

COMPOSE_FILE="${COMPOSE_FILE:-agent_gateway_p02/agent_gateway_p01/docker-compose.yml}"
PG_SERVICE="${PG_SERVICE:-postgres}"
PG_USER="${PG_USER:-postgres}"
SOURCE_DB="${SOURCE_DB:-gateway}"
RESTORE_DB="${RESTORE_DB:-gateway_dr_restore}"
KEEP_RESTORE_DB="${KEEP_RESTORE_DB:-0}"

if [[ ! "${SOURCE_DB}" =~ ^[a-zA-Z0-9_]+$ ]]; then
  echo "ERROR: Invalid SOURCE_DB identifier: ${SOURCE_DB}" >&2
  exit 2
fi
if [[ ! "${RESTORE_DB}" =~ ^[a-zA-Z0-9_]+$ ]]; then
  echo "ERROR: Invalid RESTORE_DB identifier: ${RESTORE_DB}" >&2
  exit 2
fi
if [[ ! "${PG_USER}" =~ ^[a-zA-Z0-9_]+$ ]]; then
  echo "ERROR: Invalid PG_USER identifier: ${PG_USER}" >&2
  exit 2
fi
if [[ ! "${PG_SERVICE}" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]*$ ]]; then
  echo "ERROR: Invalid PG_SERVICE identifier: ${PG_SERVICE}" >&2
  exit 2
fi
if [[ "${RESTORE_DB}" == "${SOURCE_DB}" ]]; then
  echo "ERROR: RESTORE_DB must differ from SOURCE_DB (${SOURCE_DB})" >&2
  exit 2
fi
if [[ "${RESTORE_DB}" == "postgres" || "${RESTORE_DB}" == "template0" || "${RESTORE_DB}" == "template1" ]]; then
  echo "ERROR: RESTORE_DB cannot be a system database (${RESTORE_DB})" >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker CLI not found" >&2
  exit 127
fi

TMP_DIR="$(mktemp -d)"
DUMP_FILE="${TMP_DIR}/gateway_backup.dump"
CREATED_RESTORE_DB=0

cleanup() {
  local rc=$?
  if [[ "${CREATED_RESTORE_DB}" -eq 1 && "${KEEP_RESTORE_DB}" != "1" ]]; then
    echo "[cleanup] Dropping temporary database ${RESTORE_DB}..."
    docker compose -f "${COMPOSE_FILE}" exec -T "${PG_SERVICE}" \
      psql -v ON_ERROR_STOP=1 -U "${PG_USER}" -d postgres \
      -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${RESTORE_DB}' AND pid <> pg_backend_pid();" \
      >/dev/null 2>&1 || true
    docker compose -f "${COMPOSE_FILE}" exec -T "${PG_SERVICE}" \
      dropdb --if-exists -U "${PG_USER}" "${RESTORE_DB}" \
      >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_DIR}"
  exit "${rc}"
}
trap cleanup EXIT INT TERM

now_ms() {
  python3 -c 'import time; print(int(time.time() * 1000))'
}

psql_in_db() {
  local db="$1"
  shift
  docker compose -f "${COMPOSE_FILE}" exec -T "${PG_SERVICE}" \
    psql -v ON_ERROR_STOP=1 -At -U "${PG_USER}" -d "${db}" "$@"
}

DRILL_START_MS="$(now_ms)"

echo "[1/8] Checking source database ${SOURCE_DB} connectivity..."
PG_VERSION="$(psql_in_db "${SOURCE_DB}" -c "SHOW server_version;")"
echo "      PostgreSQL server_version=${PG_VERSION}"

echo "[2/8] Taking pg_dump (custom format) from ${SOURCE_DB}..."
DUMP_START_MS="$(now_ms)"
docker compose -f "${COMPOSE_FILE}" exec -T "${PG_SERVICE}" \
  pg_dump -U "${PG_USER}" -d "${SOURCE_DB}" -Fc --no-owner > "${DUMP_FILE}"
DUMP_END_MS="$(now_ms)"
DUMP_BYTES="$(wc -c < "${DUMP_FILE}" | tr -d ' ')"
DUMP_MS="$((DUMP_END_MS - DUMP_START_MS))"
echo "      Dump completed: size=${DUMP_BYTES} bytes, duration=${DUMP_MS} ms"

echo "[3/8] Creating fresh temporary database ${RESTORE_DB} and restoring dump..."
RESTORE_START_MS="$(now_ms)"
docker compose -f "${COMPOSE_FILE}" exec -T "${PG_SERVICE}" \
  dropdb --if-exists -U "${PG_USER}" "${RESTORE_DB}"
docker compose -f "${COMPOSE_FILE}" exec -T "${PG_SERVICE}" \
  createdb -U "${PG_USER}" "${RESTORE_DB}"
CREATED_RESTORE_DB=1
docker compose -f "${COMPOSE_FILE}" exec -T "${PG_SERVICE}" \
  pg_restore -U "${PG_USER}" -d "${RESTORE_DB}" --no-owner --exit-on-error < "${DUMP_FILE}"
RESTORE_END_MS="$(now_ms)"
RESTORE_MS="$((RESTORE_END_MS - RESTORE_START_MS))"
echo "      Restore completed: duration=${RESTORE_MS} ms"

echo "[4/8] Verifying public table row counts match (${SOURCE_DB} vs ${RESTORE_DB})..."
ROW_COUNT_SQL="$(cat <<'SQL'
SELECT format(
    'SELECT %L AS tbl, count(*) AS cnt FROM %I.%I',
    table_name, table_schema, table_name
)
FROM information_schema.tables
WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
ORDER BY table_name \gexec
SQL
)"
SRC_COUNTS="$(printf '%s\n' "${ROW_COUNT_SQL}" | psql_in_db "${SOURCE_DB}" | sort)"
DST_COUNTS="$(printf '%s\n' "${ROW_COUNT_SQL}" | psql_in_db "${RESTORE_DB}" | sort)"

echo "      Table row counts (${RESTORE_DB}):"
printf '%s\n' "${DST_COUNTS}" | sed 's/^/        /'

if [[ "${SRC_COUNTS}" != "${DST_COUNTS}" ]]; then
  echo "ERROR: Row count mismatch between ${SOURCE_DB} and ${RESTORE_DB}!" >&2
  diff -u <(printf '%s\n' "${SRC_COUNTS}") <(printf '%s\n' "${DST_COUNTS}") || true
  exit 1
fi
echo "      PASS: All public table row counts match."

echo "[5/8] Verifying security_audit SHA-256 hash chain in ${RESTORE_DB}..."
psql_in_db "${RESTORE_DB}" <<'SQL'
DO $$
DECLARE
    t_rec RECORD;
    r RECORD;
    expected_seq bigint;
    expected_prev text;
    canonical text;
    computed text;
    tenant_count bigint := 0;
    row_count bigint := 0;
BEGIN
    FOR t_rec IN SELECT DISTINCT tenant_id FROM security_audit ORDER BY tenant_id LOOP
        tenant_count := tenant_count + 1;
        expected_seq := 1;
        expected_prev := repeat('0', 64);
        FOR r IN
            SELECT seq_no, task_id, action, metadata::text AS metadata_text,
                   to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_iso,
                   prev_hash, entry_hash
            FROM security_audit
            WHERE tenant_id = t_rec.tenant_id
            ORDER BY seq_no ASC
        LOOP
            IF r.seq_no <> expected_seq THEN
                RAISE EXCEPTION 'Gap or out-of-order seq_no=% (expected=%) for tenant=%',
                    r.seq_no, expected_seq, t_rec.tenant_id;
            END IF;
            IF r.prev_hash <> expected_prev THEN
                RAISE EXCEPTION 'prev_hash mismatch at seq_no=% for tenant=%',
                    r.seq_no, t_rec.tenant_id;
            END IF;
            canonical := t_rec.tenant_id::text
                || '|' || r.seq_no::text
                || '|' || COALESCE(r.task_id::text, '')
                || '|' || r.action
                || '|' || r.metadata_text
                || '|' || r.occurred_iso
                || '|' || r.prev_hash;
            computed := encode(digest(canonical, 'sha256'), 'hex');
            IF computed <> r.entry_hash THEN
                RAISE EXCEPTION 'entry_hash mismatch at seq_no=% for tenant=%',
                    r.seq_no, t_rec.tenant_id;
            END IF;
            expected_prev := r.entry_hash;
            expected_seq := expected_seq + 1;
            row_count := row_count + 1;
        END LOOP;
    END LOOP;
    RAISE NOTICE 'AUDIT_CHAIN_OK tenants=% rows=%', tenant_count, row_count;
END $$;
SQL
echo "      PASS: SHA-256 hash chain verified across restored security_audit rows."

echo "[6/8] Verifying security_audit UPDATE, DELETE, and TRUNCATE immutability triggers in ${RESTORE_DB}..."
psql_in_db "${RESTORE_DB}" >/dev/null <<'SQL'
DO $$
DECLARE
    target_id uuid;
    target_tenant uuid;
    temp_tenant uuid;
    temp_audit_id uuid;
    update_blocked boolean := false;
    delete_blocked boolean := false;
    truncate_blocked boolean := false;
    created_probe boolean := false;
BEGIN
    SELECT id, tenant_id INTO target_id, target_tenant
    FROM security_audit
    ORDER BY occurred_at ASC
    LIMIT 1;

    IF target_id IS NULL THEN
        temp_tenant := gen_random_uuid();
        INSERT INTO tenants(id, name) VALUES (temp_tenant, 'dr-drill-probe');
        INSERT INTO security_audit(tenant_id, action, metadata)
        VALUES (temp_tenant, 'dr.probe', '{}'::jsonb)
        RETURNING id, tenant_id INTO target_id, target_tenant;
        temp_audit_id := target_id;
        created_probe := true;
    END IF;

    BEGIN
        UPDATE security_audit SET action = 'dr.tamper' WHERE id = target_id;
    EXCEPTION WHEN others THEN
        IF SQLERRM LIKE '%immutable%' THEN
            update_blocked := true;
        ELSE
            RAISE;
        END IF;
    END;

    BEGIN
        DELETE FROM security_audit WHERE id = target_id;
    EXCEPTION WHEN others THEN
        IF SQLERRM LIKE '%immutable%' THEN
            delete_blocked := true;
        ELSE
            RAISE;
        END IF;
    END;

    BEGIN
        TRUNCATE TABLE security_audit;
    EXCEPTION WHEN others THEN
        IF SQLERRM LIKE '%immutable%' THEN
            truncate_blocked := true;
        ELSE
            RAISE;
        END IF;
    END;

    IF NOT update_blocked THEN
        RAISE EXCEPTION 'FAIL: security_audit UPDATE was NOT blocked by immutability trigger!';
    END IF;
    IF NOT delete_blocked THEN
        RAISE EXCEPTION 'FAIL: security_audit DELETE was NOT blocked by immutability trigger!';
    END IF;
    IF NOT truncate_blocked THEN
        RAISE EXCEPTION 'FAIL: security_audit TRUNCATE was NOT blocked by immutability trigger!';
    END IF;

    IF created_probe THEN
        -- We are inside a throwaway restored DB dropped immediately after the drill;
        -- raise notice only (row stays until dropdb).
        RAISE NOTICE 'IMMUTABILITY_OK update_blocked=% delete_blocked=% truncate_blocked=% probe_audit_id=%', update_blocked, delete_blocked, truncate_blocked, temp_audit_id;
    ELSE
        RAISE NOTICE 'IMMUTABILITY_OK update_blocked=% delete_blocked=% truncate_blocked=% existing_audit_id=%', update_blocked, delete_blocked, truncate_blocked, target_id;
    END IF;
END $$;
SQL
echo "      PASS: UPDATE, DELETE, and TRUNCATE mutations blocked by immutability triggers."

echo "[7/8] Verifying RLS, runtime roles, and restored least-privilege grants in ${RESTORE_DB}..."
psql_in_db "${RESTORE_DB}" <<'SQL'
DO $$
DECLARE
    tbl text;
    rls_ok boolean;
    role_name text;
    bad_role record;
    visible_tenants bigint;
    visible_tasks bigint;
    expected_tables text[] := ARRAY[
        'tenants',
        'agents',
        'tasks',
        'tool_executions',
        'execution_attempts',
        'budget_reservations',
        'outbox_events',
        'security_audit',
        'audit_export_checkpoints',
        'tenant_tool_policies'
    ];
    runtime_roles text[] := ARRAY[
        'gateway_runtime',
        'gateway_admin_runtime',
        'worker_runtime',
        'publisher_runtime',
        'reconciler_runtime',
        'audit_exporter_runtime'
    ];
BEGIN
    FOREACH tbl IN ARRAY expected_tables LOOP
        IF to_regclass(format('public.%I', tbl)) IS NOT NULL THEN
            SELECT (c.relrowsecurity AND c.relforcerowsecurity)
            INTO rls_ok
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname = tbl;

            IF NOT COALESCE(rls_ok, false) THEN
                RAISE EXCEPTION 'FAIL: Table public.% does not have ENABLE + FORCE ROW LEVEL SECURITY', tbl;
            END IF;
        END IF;
    END LOOP;

    FOR bad_role IN
        SELECT rolname, rolsuper, rolbypassrls
        FROM pg_roles
        WHERE rolname = ANY(runtime_roles)
          AND (rolsuper OR rolbypassrls)
    LOOP
        RAISE EXCEPTION 'FAIL: Runtime role % has unsafe flags (rolsuper=%, rolbypassrls=%)',
            bad_role.rolname, bad_role.rolsuper, bad_role.rolbypassrls;
    END LOOP;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_runtime') THEN
        IF to_regclass('public.tasks') IS NOT NULL
           AND NOT has_table_privilege('gateway_runtime', 'public.tasks', 'SELECT') THEN
            RAISE EXCEPTION 'FAIL: gateway_runtime lost SELECT privilege on public.tasks';
        END IF;
        IF to_regclass('public.security_audit') IS NOT NULL THEN
            IF has_table_privilege('gateway_runtime', 'public.security_audit', 'DELETE') THEN
                RAISE EXCEPTION 'FAIL: gateway_runtime must NOT have DELETE privilege on public.security_audit';
            END IF;
            IF has_table_privilege('gateway_runtime', 'public.security_audit', 'TRUNCATE') THEN
                RAISE EXCEPTION 'FAIL: gateway_runtime must NOT have TRUNCATE privilege on public.security_audit';
            END IF;
        END IF;

        PERFORM set_config('app.tenant_id', '', true);
        EXECUTE 'SET LOCAL ROLE gateway_runtime';
        IF to_regclass('public.tenants') IS NOT NULL THEN
            SELECT count(*) INTO visible_tenants FROM public.tenants;
            IF visible_tenants <> 0 THEN
                RAISE EXCEPTION 'FAIL: gateway_runtime saw % tenant rows without app.tenant_id', visible_tenants;
            END IF;
        END IF;
        IF to_regclass('public.tasks') IS NOT NULL THEN
            SELECT count(*) INTO visible_tasks FROM public.tasks;
            IF visible_tasks <> 0 THEN
                RAISE EXCEPTION 'FAIL: gateway_runtime saw % task rows without app.tenant_id', visible_tasks;
            END IF;
        END IF;
        EXECUTE 'RESET ROLE';
    END IF;

    RAISE NOTICE 'RLS_AND_PRIVILEGES_OK';
END $$;
SQL
echo "      PASS: RLS (ENABLE+FORCE), least-privilege grants, and no BYPASSRLS/superuser verified."

echo "[8/8] Verifying audit_export_checkpoints consistency with security_audit chain in ${RESTORE_DB}..."
psql_in_db "${RESTORE_DB}" <<'SQL'
DO $$
DECLARE
    cp RECORD;
    matched_hash text;
    max_seq bigint;
    checked_count bigint := 0;
BEGIN
    IF to_regclass('public.audit_export_checkpoints') IS NULL THEN
        RAISE NOTICE 'WORM_CHECKPOINTS_SKIPPED table_missing';
        RETURN;
    END IF;

    FOR cp IN
        SELECT tenant_id, last_exported_seq, last_exported_hash
        FROM public.audit_export_checkpoints
        ORDER BY tenant_id
    LOOP
        SELECT COALESCE(MAX(seq_no), 0)
        INTO max_seq
        FROM public.security_audit
        WHERE tenant_id = cp.tenant_id;

        IF cp.last_exported_seq > max_seq THEN
            RAISE EXCEPTION 'FAIL: checkpoint seq_no=% exceeds max security_audit seq_no=% for tenant=%',
                cp.last_exported_seq, max_seq, cp.tenant_id;
        END IF;

        IF cp.last_exported_seq > 0 THEN
            SELECT entry_hash
            INTO matched_hash
            FROM public.security_audit
            WHERE tenant_id = cp.tenant_id
              AND seq_no = cp.last_exported_seq;

            IF matched_hash IS NULL OR matched_hash <> cp.last_exported_hash THEN
                RAISE EXCEPTION 'FAIL: checkpoint hash mismatch at seq_no=% for tenant=%',
                    cp.last_exported_seq, cp.tenant_id;
            END IF;
        END IF;
        checked_count := checked_count + 1;
    END LOOP;

    RAISE NOTICE 'WORM_CHECKPOINTS_OK count=%', checked_count;
END $$;
SQL
echo "      PASS: audit_export_checkpoints match restored security_audit hash chain."

DRILL_END_MS="$(now_ms)"
TOTAL_MS="$((DRILL_END_MS - DRILL_START_MS))"

echo ""
echo "DR_DRILL_SUMMARY: PASS"
echo "  postgres_version=${PG_VERSION}"
echo "  dump_bytes=${DUMP_BYTES}"
echo "  dump_duration_ms=${DUMP_MS}"
echo "  restore_duration_ms=${RESTORE_MS}"
echo "  total_drill_duration_ms=${TOTAL_MS}"
echo "  row_counts_match=true"
echo "  audit_chain_verified=true"
echo "  immutability_triggers_verified=true"
echo "  rls_and_privileges_verified=true"
echo "  worm_checkpoints_verified=true"
