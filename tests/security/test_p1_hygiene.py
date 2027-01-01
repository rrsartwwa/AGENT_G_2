"""Etap 6 (P1 Hygiene) regression tests: P1-01 role separation, P1-02 dedup, P1-03 pool, P1-05 audit pagination."""
import os
import uuid

import pytest


def test_p1_01_gateway_runtime_revoked_admin_resolve_grants():
    gw_dsn = os.getenv('GATEWAY_DATABASE_URL') or os.getenv('RLS_TEST_DSN')
    admin_gw_dsn = os.getenv('GATEWAY_ADMIN_DATABASE_URL')
    admin_dsn = os.getenv('RLS_ADMIN_DSN')
    if not (gw_dsn and admin_gw_dsn and admin_dsn):
        pytest.skip('Compose PostgreSQL DSNs not set')

    import psycopg

    tenant = str(uuid.uuid4())
    agent = str(uuid.uuid4())
    task_id = str(uuid.uuid4())
    execution_id = str(uuid.uuid4())
    with psycopg.connect(admin_dsn) as admin:
        admin.execute('INSERT INTO tenants(id, name) VALUES (%s, %s)', (tenant, 'p1-01'))
        admin.execute('INSERT INTO agents(id, tenant_id, name) VALUES (%s, %s, %s)', (agent, tenant, 'agent-p1-01'))
        admin.execute(
            """INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit, budget_reserved)
               VALUES (%s, %s, %s, 'p1-01 task', 'PENDING', 5, 1.0, 0.1)""",
            (task_id, tenant, agent),
        )
        admin.execute(
            """INSERT INTO tool_executions(id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version)
               VALUES (%s, %s, %s, 'external.webhook', 'k-p1-01', 'h', 'OUTCOME_UNKNOWN', 'v1')""",
            (execution_id, tenant, task_id),
        )
        admin.execute(
            """INSERT INTO budget_reservations(tenant_id, execution_id, amount, status, fencing_token)
               VALUES (%s, %s, 0.1, 'RESERVED', 1)""",
            (tenant, execution_id),
        )
        admin.commit()

    # Public gateway_runtime must NOT be able to mutate budget_reservations or tasks.budget_spent.
    with psycopg.connect(gw_dsn) as gw:
        gw.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            gw.execute(
                "UPDATE budget_reservations SET status='RELEASED' WHERE tenant_id=%s AND execution_id=%s",
                (tenant, execution_id),
            )
    with psycopg.connect(gw_dsn) as gw:
        gw.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            gw.execute(
                "UPDATE tasks SET budget_spent=0.1 WHERE tenant_id=%s AND id=%s",
                (tenant, task_id),
            )

    # Dedicated gateway_admin_runtime CAN resolve OUTCOME_UNKNOWN cleanly under RLS.
    from agent_gateway.postgres_store import PostgresGatewayStore

    store = PostgresGatewayStore(gw_dsn, 5, 1.0, admin_database_url=admin_gw_dsn)
    try:
        res = store.resolve_outcome_unknown(
            tenant_id=tenant,
            task_id=task_id,
            execution_id=execution_id,
            outcome='SUCCEEDED',
            result={'verified': True},
            reason='p1-01 admin role test',
            actor='admin-user',
            trace_id='trace-p1-01',
        )
        assert res['status'] == 'SUCCEEDED'
        assert res['reservation_status'] == 'SETTLED'
    finally:
        if hasattr(store, 'close'):
            store.close()


def test_p1_02_reconciler_deduplicates_outcome_unknown_alerts():
    admin_dsn = os.getenv('RLS_ADMIN_DSN')
    rec_dsn = os.getenv('RECONCILER_DATABASE_URL')
    if not (admin_dsn and rec_dsn):
        pytest.skip('Compose PostgreSQL DSNs not set')

    import psycopg
    from reconciler import main as reconciler

    tenant = str(uuid.uuid4())
    agent = str(uuid.uuid4())
    task_id = str(uuid.uuid4())
    execution_id = str(uuid.uuid4())
    with psycopg.connect(admin_dsn) as admin:
        admin.execute('INSERT INTO tenants(id, name) VALUES (%s, %s)', (tenant, 'p1-02'))
        admin.execute('INSERT INTO agents(id, tenant_id, name) VALUES (%s, %s, %s)', (agent, tenant, 'agent-p1-02'))
        admin.execute(
            """INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit)
               VALUES (%s, %s, %s, 'p1-02 task', 'PENDING', 5, 1.0)""",
            (task_id, tenant, agent),
        )
        admin.execute(
            """INSERT INTO tool_executions(id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version, fencing_token)
               VALUES (%s, %s, %s, 'external.webhook', 'k-p1-02', 'h', 'OUTCOME_UNKNOWN', 'v1', 2)""",
            (execution_id, tenant, task_id),
        )
        admin.commit()

    assert reconciler.audit_outcome_unknown(tenant) == 1
    assert reconciler.audit_outcome_unknown(tenant) == 0
    with psycopg.connect(admin_dsn) as admin:
        count = admin.execute(
            """SELECT COUNT(*) FROM security_audit
               WHERE tenant_id=%s AND action='reconciler.outcome_unknown_requires_operator'""",
            (tenant,),
        ).fetchone()[0]
    assert count == 1


def test_p1_03_postgres_store_uses_connection_pool(monkeypatch):
    gw_dsn = os.getenv('GATEWAY_DATABASE_URL') or os.getenv('RLS_TEST_DSN')
    if not gw_dsn:
        pytest.skip('Compose PostgreSQL DSN not set')

    from psycopg_pool import ConnectionPool
    from agent_gateway.postgres_store import PostgresGatewayStore

    monkeypatch.setenv('GATEWAY_DB_POOL_MIN_SIZE', '1')
    monkeypatch.setenv('GATEWAY_DB_POOL_MAX_SIZE', '1')
    store = PostgresGatewayStore(gw_dsn, 5, 1.0)
    try:
        assert isinstance(store._pool, ConnectionPool)
        with store.transaction(str(uuid.uuid4())) as db:
            first_pid = db.execute('SELECT pg_backend_pid()').fetchone()[0]
        with store.transaction(str(uuid.uuid4())) as db:
            second_pid = db.execute('SELECT pg_backend_pid()').fetchone()[0]
        assert first_pid == second_pid
        # Verify SET LOCAL app.tenant_id does not leak back into the pool.
        with store._pool.connection() as db:
            leaked = db.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '')").fetchone()[0]
        assert leaked is None
    finally:
        store.close()


def test_p1_05_audit_pagination_and_full_schema():
    gw_dsn = os.getenv('GATEWAY_DATABASE_URL') or os.getenv('RLS_TEST_DSN')
    admin_dsn = os.getenv('RLS_ADMIN_DSN')
    if not (gw_dsn and admin_dsn):
        pytest.skip('Compose PostgreSQL DSN not set')

    import json
    import psycopg
    from agent_gateway.postgres_store import PostgresGatewayStore

    tenant = str(uuid.uuid4())
    with psycopg.connect(admin_dsn) as admin:
        admin.execute('INSERT INTO tenants(id, name) VALUES (%s, %s)', (tenant, 'p1-05'))
        for idx in range(1, 6):
            admin.execute(
                'INSERT INTO security_audit(tenant_id, action, metadata) VALUES (%s, %s, %s::jsonb)',
                (tenant, f'p1.05.ev.{idx}', json.dumps({'idx': idx})),
            )
        admin.commit()

    store = PostgresGatewayStore(gw_dsn, 5, 1.0)
    try:
        page1, cursor1 = store.list_audit(tenant, after_seq=0, limit=2)
        assert [e['seq_no'] for e in page1] == [1, 2]
        assert cursor1 == 2
        for ev in page1:
            assert {'event_id', 'seq_no', 'tenant_id', 'task_id', 'event_type', 'details', 'timestamp', 'prev_hash', 'entry_hash'}.issubset(ev.keys())
            assert len(ev['prev_hash']) == 64
            assert len(ev['entry_hash']) == 64

        page2, cursor2 = store.list_audit(tenant, after_seq=cursor1, limit=2)
        assert [e['seq_no'] for e in page2] == [3, 4]
        assert cursor2 == 4

        page3, cursor3 = store.list_audit(tenant, after_seq=cursor2, limit=2)
        assert [e['seq_no'] for e in page3] == [5]
        assert cursor3 is None
    finally:
        store.close()
