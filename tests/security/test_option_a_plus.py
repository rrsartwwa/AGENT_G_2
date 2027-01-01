"""Option A+ regression tests: allowlist state machine, fail-closed admin DB, token scope, reschedule fencing."""
import json
import os
import sys
import uuid
from pathlib import Path

import jwt
import pytest

from agent_gateway.context_signer import generate_ed25519_keypair
from agent_gateway.models import TaskStatus
from agent_gateway.policy import PolicyDecision, PolicyEngine, PolicyRequest
from agent_gateway.postgres_store import (
    AdminStoreUnavailable,
    PostgresGatewayStore,
    RuntimeRoleMismatch,
    StoreConflict,
)
from agent_gateway.store import GatewayStore

PG_STATUSES = (
    'PENDING',
    'QUEUED',
    'RUNNING',
    'RETRY_WAIT',
    'CANCEL_REQUESTED',
    'CANCELLED',
    'SUCCEEDED',
    'FAILED',
    'OUTCOME_UNKNOWN',
)
CANCELLABLE = {'PENDING', 'QUEUED', 'RUNNING', 'RETRY_WAIT'}
ADMISSIBLE = {'PENDING', 'QUEUED', 'RUNNING', 'RETRY_WAIT'}

PKG_ROOT = next(
    (
        p
        for p in (
            Path('/app/agent_gateway_p02/agent_gateway_p01'),
            Path('/app'),
            Path(__file__).resolve().parents[2] / 'agent_gateway_p02' / 'agent_gateway_p01',
        )
        if (p / 'worker' / 'main.py').is_file()
    ),
    Path('.'),
)


def test_policy_rejects_injected_tool_and_action_names():
    engine = PolicyEngine(default_allow=True)
    for bad_tool in ('math.add:admin', 'math.add,secrets.read', 'math add', 'Math.Add', '', '../x'):
        decision, reason = engine.decide(
            PolicyRequest('t1', 'a1', bad_tool, 'execute'),
            [f'tool:{bad_tool}'],
        )
        assert decision == PolicyDecision.DENY
        assert reason == 'invalid-tool-name'

    for bad_action in ('add:extra', 'add,del', 'add now', '', 'a;drop'):
        decision, reason = engine.decide(
            PolicyRequest('t1', 'a1', 'math.add', bad_action),
            ['tool:math.add'],
        )
        assert decision == PolicyDecision.DENY
        assert reason == 'invalid-action-name'


def test_memory_store_cancel_and_execute_allowlist_matrix():
    for status in TaskStatus:
        store = GatewayStore()
        task = store.create_task('tenant-a', 'agent-a', 'm', None)
        task_id = task['task_id']
        store.tasks[task_id]['status'] = status
        before_audit = len(store.audit)

        if status == TaskStatus.CANCEL_REQUESTED:
            out = store.cancel_task('tenant-a', task_id, 'actor')
            assert out is not None and out['status'] == TaskStatus.CANCEL_REQUESTED
            assert len(store.audit) == before_audit
        elif status.value in CANCELLABLE:
            out = store.cancel_task('tenant-a', task_id, 'actor')
            assert out is not None and out['status'] == TaskStatus.CANCEL_REQUESTED
            assert len(store.audit) == before_audit + 1
        else:
            with pytest.raises(StoreConflict):
                store.cancel_task('tenant-a', task_id, 'actor')
            assert len(store.audit) == before_audit

        # Re-test execute_tool allowlist on a fresh store
        store2 = GatewayStore()
        task2 = store2.create_task('tenant-a', 'agent-a', 'e', None)
        task2_id = task2['task_id']
        store2.tasks[task2_id]['status'] = status
        _, reason = store2.execute_tool(
            'tenant-a', 'agent-a', task2_id, 'math.add', 'add',
            cost_usd=0.0, max_tool_calls=5, max_budget_usd=1.0,
        )
        if status in {TaskStatus.QUEUED, TaskStatus.RUNNING}:
            assert reason == 'executed'
        else:
            assert reason == 'cancelled'


def _require_pg_env():
    gw_dsn = os.getenv('GATEWAY_DATABASE_URL')
    admin_dsn = os.getenv('RLS_ADMIN_DSN')
    if not gw_dsn or not admin_dsn:
        pytest.skip('GATEWAY_DATABASE_URL / RLS_ADMIN_DSN not set')
    return gw_dsn, admin_dsn


def test_pg_admin_pool_is_fail_closed_and_rejects_runtime_role(monkeypatch):
    gw_dsn, _ = _require_pg_env()
    priv_pem, _ = generate_ed25519_keypair()
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', 'agent-gateway')
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', 'agent-worker')
    monkeypatch.setenv('TASK_CONTEXT_KEY_ID', 'k1')
    monkeypatch.setenv('TASK_CONTEXT_PRIVATE_KEY_PEM', priv_pem)

    # Missing admin URL: ready() must be False, resolve_outcome_unknown must raise AdminStoreUnavailable.
    store_missing = PostgresGatewayStore(gw_dsn, 5, 1.0, admin_database_url=None)
    try:
        assert store_missing.ready() is False
        with pytest.raises(AdminStoreUnavailable):
            store_missing.resolve_outcome_unknown(
                tenant_id=str(uuid.uuid4()),
                task_id=uuid.uuid4(),
                execution_id=uuid.uuid4(),
                outcome='FAILED',
                result=None,
                reason='test',
                actor='op',
                trace_id='t',
            )
    finally:
        store_missing.close()

    # Admin URL pointing to gateway_runtime must also fail closed.
    store_same = PostgresGatewayStore(gw_dsn, 5, 1.0, admin_database_url=gw_dsn)
    try:
        assert store_same.ready() is False
        with pytest.raises(AdminStoreUnavailable):
            store_same.resolve_outcome_unknown(
                tenant_id=str(uuid.uuid4()),
                task_id=uuid.uuid4(),
                execution_id=uuid.uuid4(),
                outcome='FAILED',
                result=None,
                reason='test',
                actor='op',
                trace_id='t',
            )
    finally:
        store_same.close()

    # Swapped URLs (runtime=gateway_admin_runtime, admin=gateway_runtime) must reject BOTH paths.
    _, superuser_dsn = _require_pg_env()
    admin_gw_dsn = os.getenv('GATEWAY_ADMIN_DATABASE_URL') or gw_dsn.replace(
        'gateway_runtime:dev_only_password',
        'gateway_admin_runtime:gateway_admin_dev_only_password',
    )
    store_swapped = PostgresGatewayStore(admin_gw_dsn, 5, 1.0, admin_database_url=gw_dsn)
    try:
        assert store_swapped.ready() is False
        with pytest.raises(RuntimeRoleMismatch):
            store_swapped.get_task(str(uuid.uuid4()), str(uuid.uuid4()))
        with pytest.raises(AdminStoreUnavailable):
            store_swapped.resolve_outcome_unknown(
                tenant_id=str(uuid.uuid4()),
                task_id=uuid.uuid4(),
                execution_id=uuid.uuid4(),
                outcome='FAILED',
                result=None,
                reason='test',
                actor='op',
                trace_id='t',
            )
    finally:
        store_swapped.close()

    # Privileged superuser role (postgres) must be rejected on both runtime and admin pools.
    store_super = PostgresGatewayStore(superuser_dsn, 5, 1.0, admin_database_url=superuser_dsn)
    try:
        assert store_super.ready() is False
        with pytest.raises(RuntimeRoleMismatch):
            store_super.get_task(str(uuid.uuid4()), str(uuid.uuid4()))
        with pytest.raises(AdminStoreUnavailable):
            store_super.resolve_outcome_unknown(
                tenant_id=str(uuid.uuid4()),
                task_id=uuid.uuid4(),
                execution_id=uuid.uuid4(),
                outcome='FAILED',
                result=None,
                reason='test',
                actor='op',
                trace_id='t',
            )
    finally:
        store_super.close()


def test_no_join_for_update_e_t_lock_ordering_ambiguity():
    repo_files = [
        PKG_ROOT / 'worker' / 'main.py',
        Path('/app/agent_gateway/postgres_store.py'),
    ]
    for path in repo_files:
        if path.is_file():
            text = path.read_text(encoding='utf-8')
            assert 'FOR UPDATE OF e, t' not in text
            assert 'FOR UPDATE OF e,t' not in text


def test_pg_status_matrix_scoped_token_and_reschedule_fencing(monkeypatch):
    gw_dsn, admin_dsn = _require_pg_env()
    import psycopg

    priv_pem, _ = generate_ed25519_keypair()
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', 'agent-gateway')
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', 'agent-worker')
    monkeypatch.setenv('TASK_CONTEXT_KEY_ID', 'k1')
    monkeypatch.setenv('TASK_CONTEXT_PRIVATE_KEY_PEM', priv_pem)

    tenant = str(uuid.uuid4())
    agent = str(uuid.uuid4())
    with psycopg.connect(admin_dsn) as admin:
        admin.execute('INSERT INTO tenants(id, name) VALUES (%s, %s)', (tenant, 'aplus-tenant'))
        admin.execute('INSERT INTO agents(id, tenant_id, name) VALUES (%s, %s, %s)', (agent, tenant, 'aplus-agent'))
        admin.execute(
            'INSERT INTO tenant_tool_policies(tenant_id, tool_name, enabled, policy_version) VALUES (%s, %s, true, %s)',
            (tenant, 'math.add', 'v1'),
        )
        admin.commit()

    admin_gw_dsn = os.getenv('GATEWAY_ADMIN_DATABASE_URL') or gw_dsn.replace(
        'gateway_runtime:gateway_dev_only_password',
        'gateway_admin_runtime:gateway_admin_dev_only_password',
    )
    store = PostgresGatewayStore(gw_dsn, 5, 1.0, admin_database_url=admin_gw_dsn)
    try:
        assert store.ready() is True

        for status in PG_STATUSES:
            task = store.create_task(tenant, agent, f'status-{status}', None, 'sub')
            tid = task['task_id']
            with psycopg.connect(admin_dsn) as admin:
                admin.execute('UPDATE tasks SET status=%s WHERE tenant_id=%s AND id=%s', (status, tenant, tid))
                before = admin.execute(
                    'SELECT COUNT(*) FROM security_audit WHERE tenant_id=%s AND task_id=%s',
                    (tenant, tid),
                ).fetchone()[0]
                admin.commit()

            if status == 'CANCEL_REQUESTED':
                res = store.cancel_task(tenant, tid, 'actor')
                assert res is not None and res['status'] == 'CANCEL_REQUESTED'
                expected_delta = 0
            elif status in CANCELLABLE:
                res = store.cancel_task(tenant, tid, 'actor')
                assert res is not None and res['status'] == 'CANCEL_REQUESTED'
                expected_delta = 1
            else:
                with pytest.raises(StoreConflict):
                    store.cancel_task(tenant, tid, 'actor')
                expected_delta = 0

            with psycopg.connect(admin_dsn) as admin:
                after = admin.execute(
                    'SELECT COUNT(*) FROM security_audit WHERE tenant_id=%s AND task_id=%s',
                    (tenant, tid),
                ).fetchone()[0]
            assert after - before == expected_delta, f'cancel audit delta mismatch for {status}'

            # Reset status for queue_tool_execution check
            with psycopg.connect(admin_dsn) as admin:
                admin.execute(
                    'UPDATE tasks SET status=%s, cancel_requested_at=NULL WHERE tenant_id=%s AND id=%s',
                    (status, tenant, tid),
                )
                admin.commit()

            if status in ADMISSIBLE:
                queued = store.queue_tool_execution(
                    tenant_id=tenant,
                    agent_id=agent,
                    subject='sub',
                    permissions=['tools:execute', 'tool:math.add', 'tool:external.webhook', 'gateway.audit.read'],
                    task_id=tid,
                    tool='math.add',
                    action='add',
                    arguments={'left': 1, 'right': 2},
                    cost_usd=0.0,
                    idempotency_key=f'k-{status}',
                    trace_id='tr',
                )
                with psycopg.connect(admin_dsn) as admin:
                    tok = admin.execute(
                        'SELECT signed_task_context FROM tool_executions WHERE id=%s',
                        (queued['execution_id'],),
                    ).fetchone()[0]
                claims = jwt.decode(tok, options={'verify_signature': False})
                assert claims['permissions'] == ['tools:execute', 'tool:math.add']
            else:
                with pytest.raises(StoreConflict):
                    store.queue_tool_execution(
                        tenant_id=tenant,
                        agent_id=agent,
                        subject='sub',
                        permissions=['tools:execute', 'tool:math.add'],
                        task_id=tid,
                        tool='math.add',
                        action='add',
                        arguments={'left': 1, 'right': 2},
                        cost_usd=0.0,
                        idempotency_key=f'k-{status}',
                        trace_id='tr',
                    )

        # Verify reschedule_due bumps fencing_token on active task and skips cancelled task.
        if str(PKG_ROOT) not in sys.path:
            sys.path.insert(0, str(PKG_ROOT))
        from worker import main as worker_main

        t_active = store.create_task(tenant, agent, 'retry-active', None, 'sub')['task_id']
        t_cancel = store.create_task(tenant, agent, 'retry-cancel', None, 'sub')['task_id']
        e_active = store.queue_tool_execution(
            tenant_id=tenant, agent_id=agent, subject='sub',
            permissions=['tools:execute', 'tool:math.add'],
            task_id=t_active, tool='math.add', action='add',
            arguments={'left': 1, 'right': 1}, cost_usd=0.0,
            idempotency_key='ra', trace_id='tr',
        )['execution_id']
        e_cancel = store.queue_tool_execution(
            tenant_id=tenant, agent_id=agent, subject='sub',
            permissions=['tools:execute', 'tool:math.add'],
            task_id=t_cancel, tool='math.add', action='add',
            arguments={'left': 1, 'right': 1}, cost_usd=0.0,
            idempotency_key='rc', trace_id='tr',
        )['execution_id']
        with psycopg.connect(admin_dsn) as admin:
            admin.execute(
                "UPDATE tool_executions SET status='RETRY_WAIT', next_attempt_at=now()-interval '1 second', "
                "fencing_token=3, lease_owner='old', lease_until=now()-interval '1 second' WHERE id IN (%s,%s)",
                (e_active, e_cancel),
            )
            admin.execute("UPDATE tasks SET status='CANCEL_REQUESTED' WHERE id=%s", (t_cancel,))
            admin.commit()

        worker_main.reschedule_due([tenant])

        with psycopg.connect(admin_dsn) as admin:
            a_row = admin.execute(
                'SELECT status, fencing_token, lease_owner, lease_until FROM tool_executions WHERE id=%s',
                (e_active,),
            ).fetchone()
            c_row = admin.execute(
                'SELECT status, fencing_token FROM tool_executions WHERE id=%s',
                (e_cancel,),
            ).fetchone()
        assert a_row == ('PENDING', 4, None, None)
        assert c_row == ('RETRY_WAIT', 3)
    finally:
        store.close()
