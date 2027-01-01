"""Gate 3 tests: immutable security_audit trigger, SHA-256 hash chain, and JSONL exporter."""
import json
import os
import uuid

import psycopg
import pytest

from audit_exporter.main import export_tenant_once, verify_audit_chain

ADMIN_DSN = os.getenv('RLS_ADMIN_DSN')
EXPORTER_DSN = os.getenv('AUDIT_EXPORTER_DATABASE_URL')
pytestmark = pytest.mark.skipif(not ADMIN_DSN or not EXPORTER_DSN, reason='Requires Compose integration profile')


def _seed_tenant():
    tenant, agent, task = [uuid.uuid4() for _ in range(3)]
    with psycopg.connect(ADMIN_DSN) as admin:
        admin.execute('INSERT INTO tenants(id,name) VALUES (%s,%s)', (tenant, 'audit-test'))
        admin.execute('INSERT INTO agents(id,tenant_id,name) VALUES (%s,%s,%s)', (agent, tenant, 'audit-agent'))
        admin.execute(
            'INSERT INTO tasks(id,tenant_id,agent_id,max_tool_calls,budget_limit) VALUES (%s,%s,%s,1,1)',
            (task, tenant, agent),
        )
        admin.execute(
            "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,'gateway.admission',%s::jsonb)",
            (tenant, task, json.dumps({'step': 1})),
        )
        admin.execute(
            "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,'worker.succeeded',%s::jsonb)",
            (tenant, task, json.dumps({'step': 2})),
        )
        admin.commit()
    return str(tenant), str(task)


def test_security_audit_blocks_update_and_delete_even_as_admin():
    tenant, _ = _seed_tenant()
    with psycopg.connect(ADMIN_DSN) as admin:
        with pytest.raises(psycopg.errors.RaiseException, match='immutable'):
            admin.execute("UPDATE security_audit SET action='tampered' WHERE tenant_id=%s", (tenant,))
        admin.rollback()
        with pytest.raises(psycopg.errors.RaiseException, match='immutable'):
            admin.execute('DELETE FROM security_audit WHERE tenant_id=%s', (tenant,))
        admin.rollback()


def test_security_audit_blocks_truncate_even_as_admin():
    _seed_tenant()
    with psycopg.connect(ADMIN_DSN) as admin:
        with pytest.raises(psycopg.errors.RaiseException, match='immutable'):
            admin.execute('TRUNCATE TABLE security_audit')
        admin.rollback()


def test_security_audit_hash_chain_and_checkpointed_jsonl_export(tmp_path):
    tenant, task = _seed_tenant()
    ok, count = verify_audit_chain(tenant)
    assert ok is True
    assert count == 2

    exported = export_tenant_once(tenant, tmp_path)
    assert exported == 2
    assert export_tenant_once(tenant, tmp_path) == 0

    out_file = tmp_path / f'{tenant}.jsonl'
    lines = [json.loads(line) for line in out_file.read_text(encoding='utf-8').splitlines()]
    assert [entry['seq_no'] for entry in lines] == [1, 2]
    assert lines[0]['prev_hash'] == '0' * 64
    assert lines[1]['prev_hash'] == lines[0]['entry_hash']

    # Append a third audit entry -> exporter writes exactly 1 new line.
    with psycopg.connect(ADMIN_DSN) as admin:
        admin.execute(
            "INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,'reconciler.check',%s::jsonb)",
            (tenant, task, json.dumps({'step': 3})),
        )
        admin.commit()
    assert verify_audit_chain(tenant) == (True, 3)
    assert export_tenant_once(tenant, tmp_path) == 1
    lines = [json.loads(line) for line in out_file.read_text(encoding='utf-8').splitlines()]
    assert [entry['seq_no'] for entry in lines] == [1, 2, 3]
    assert lines[2]['prev_hash'] == lines[1]['entry_hash']


def test_audit_exporter_role_is_least_privilege_and_rls_isolated():
    tenant_a, _ = _seed_tenant()
    tenant_b, _ = _seed_tenant()
    with psycopg.connect(EXPORTER_DSN) as db:
        superuser, bypass, can_delete, can_read_tasks = db.execute('''
            SELECT rolsuper, rolbypassrls,
                   has_table_privilege(current_user, 'security_audit', 'DELETE'),
                   has_table_privilege(current_user, 'tasks', 'SELECT')
            FROM pg_roles WHERE rolname = current_user
        ''').fetchone()
        assert (superuser, bypass, can_delete, can_read_tasks) == (False, False, False, False)
        assert db.execute('SELECT count(*) FROM security_audit').fetchone()[0] == 0
        db.execute('SELECT set_config(%s,%s,true)', ('app.tenant_id', tenant_a))
        rows = db.execute('SELECT DISTINCT tenant_id::text FROM security_audit').fetchall()
        assert rows == [(tenant_a,)]
        assert tenant_b not in {r[0] for r in rows}
