from datetime import datetime, timedelta, timezone
from decimal import Decimal
import os
import uuid

import jwt
import psycopg
import pytest
from fastapi.testclient import TestClient

from agent_gateway.main import create_app
from context_helper import TEST_KEY_ID
from publisher import main as publisher
from worker import main as worker


ADMIN_DSN = os.getenv('RLS_ADMIN_DSN')
GATEWAY_DSN = os.getenv('GATEWAY_DATABASE_URL')
pytestmark = pytest.mark.skipif(not ADMIN_DSN or not GATEWAY_DSN, reason='Requires the Compose integration profile')


def test_fastapi_admission_outbox_worker_and_result(monkeypatch):
    tenant, agent = str(uuid.uuid4()), str(uuid.uuid4())
    # HS256 is dev/test-only; opt in explicitly now that JWT_ALLOW_HS256 defaults to false.
    monkeypatch.setenv('JWT_ALLOW_HS256', 'true')
    monkeypatch.setenv('JWT_SECRET', 'gateway-e2e-secret-must-be-at-least-32-bytes')
    monkeypatch.setenv('JWT_ISSUER', 'gateway-e2e')
    monkeypatch.setenv('JWT_AUDIENCE', 'gateway-api-e2e')
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', 'agent-gateway-test')
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', 'agent-worker-test')
    monkeypatch.setenv('TASK_CONTEXT_KEY_ID', TEST_KEY_ID)
    monkeypatch.setenv('AGENT_MAX_TOOL_CALLS', '1')
    monkeypatch.setenv('AGENT_MAX_BUDGET_USD', '0.001')

    with psycopg.connect(ADMIN_DSN) as admin:
        admin.execute('INSERT INTO tenants(id,name) VALUES (%s,%s)', (tenant, 'gateway-e2e'))
        admin.execute('INSERT INTO agents(id,tenant_id,name) VALUES (%s,%s,%s)', (agent, tenant, 'e2e-agent'))
        admin.execute(
            'INSERT INTO tenant_tool_policies(tenant_id,tool_name,policy_version,enabled) VALUES (%s,%s,%s,true)',
            (tenant, 'math.add', 'e2e-v1'),
        )
        admin.commit()

    def user_token(token_tenant, token_agent, permissions):
        return jwt.encode(
            {
                'sub': 'e2e-user',
                'tenant_id': token_tenant,
                'agent_id': token_agent,
                'permissions': permissions,
                'roles': [],
                'iss': 'gateway-e2e',
                'aud': 'gateway-api-e2e',
                'iat': datetime.now(timezone.utc),
                'exp': datetime.now(timezone.utc) + timedelta(minutes=5),
            },
            os.environ['JWT_SECRET'],
            algorithm='HS256',
        )

    token = user_token(tenant, agent, ['tools:execute', 'tool:math.add'])
    client = TestClient(create_app())
    stream = f'gateway.e2e.{tenant}'
    group = f'gateway.e2e-workers.{tenant}'
    monkeypatch.setattr(worker, 'STREAM', stream)
    monkeypatch.setattr(worker, 'DLQ', stream + '.dlq')
    monkeypatch.setattr(worker, 'GROUP', group)
    monkeypatch.setattr(publisher, 'STREAM', stream)
    monkeypatch.setattr(publisher, 'DLQ', stream + '.dlq')
    worker.REDIS.xgroup_create(stream, group, id='0', mkstream=True)
    headers = {'Authorization': f'Bearer {token}'}
    created_task_id = None
    try:
        assert client.get('/health/ready').status_code == 200
        task_response = client.post(
            '/tasks',
            headers=headers,
            json={'agent_id': agent, 'name': 'Sum request', 'idempotency_key': 'task-e2e-1'},
        )
        assert task_response.status_code == 201
        task_id = task_response.json()['task_id']
        created_task_id = task_id

        duplicate_task = client.post(
            '/tasks',
            headers=headers,
            json={'agent_id': agent, 'name': 'Sum request', 'idempotency_key': 'task-e2e-1'},
        )
        assert duplicate_task.status_code == 201
        assert duplicate_task.json()['task_id'] == task_id

        foreign_headers = {
            'Authorization': f"Bearer {user_token(str(uuid.uuid4()), str(uuid.uuid4()), ['tools:execute', 'tool:math.add'])}"
        }
        assert client.get(f'/tasks/{task_id}', headers=foreign_headers).status_code == 404

        request_body = {
            'tool': 'math.add',
            'action': 'add',
            'arguments': {'left': 19, 'right': 23},
            'cost_usd': 0.001,
            'idempotency_key': 'sum-e2e-1',
        }
        no_tool_permission = user_token(tenant, agent, ['tools:execute'])
        denied = client.post(
            f'/tasks/{task_id}/tools/execute',
            headers={'Authorization': f'Bearer {no_tool_permission}'},
            json=request_body,
        )
        assert denied.status_code == 403
        admitted = client.post(f'/tasks/{task_id}/tools/execute', headers=headers, json=request_body)
        assert admitted.status_code == 200
        execution_id = admitted.json()['execution_id']

        conflicting_payload = {**request_body, 'arguments': {'left': 20, 'right': 23}}
        assert client.post(
            f'/tasks/{task_id}/tools/execute', headers=headers, json=conflicting_payload,
        ).status_code == 409

        duplicate = client.post(f'/tasks/{task_id}/tools/execute', headers=headers, json=request_body)
        assert duplicate.status_code == 200
        assert duplicate.json()['execution_id'] == execution_id

        assert publisher.publish_once([tenant]) == 1
        published = worker.REDIS.xrevrange(stream, count=1)
        assert published[0][1]['execution_id'] == execution_id
        assert 'task_context' not in published[0][1]
        assert worker.consume_once() == 1
        assert worker.REDIS.xpending(stream, group)['pending'] == 0

        result = client.get(f'/tasks/{task_id}/executions/{execution_id}', headers=headers)
        assert result.status_code == 200
        assert result.json()['status'] == 'SUCCEEDED'
        assert result.json()['result'] == {'sum': '42'}
        replay_after_settlement = client.post(f'/tasks/{task_id}/tools/execute', headers=headers, json=request_body)
        assert replay_after_settlement.status_code == 200
        assert replay_after_settlement.json()['execution_id'] == execution_id

        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute('UPDATE tenant_tool_policies SET enabled=false WHERE tenant_id=%s AND tool_name=%s', (tenant, 'math.add'))
        revoked = client.post(
            f'/tasks/{task_id}/tools/execute',
            headers=headers,
            json={**request_body, 'idempotency_key': 'sum-after-revoke'},
        )
        assert revoked.status_code == 403

        with psycopg.connect(GATEWAY_DSN) as db:
            db.execute("SELECT set_config('app.tenant_id',%s,true)", (tenant,))
            used, spent = db.execute(
                'SELECT used_tool_calls,budget_spent FROM tasks WHERE tenant_id=%s AND id=%s',
                (tenant, task_id),
            ).fetchone()
            assert (used, spent) == (1, Decimal('0.001'))
            assert db.execute(
                'SELECT count(*) FROM tool_executions WHERE tenant_id=%s AND task_id=%s',
                (tenant, task_id),
            ).fetchone()[0] == 1
    finally:
        worker.REDIS.delete(stream, stream + '.dlq')
        # security_audit is strictly immutable (append-only); leave isolated UUID tenant rows intact.


def test_expired_context_refresh_endpoint_recovers_worker_execution(monkeypatch):
    from context_helper import create_context

    tenant, agent = str(uuid.uuid4()), str(uuid.uuid4())
    # HS256 is dev/test-only; opt in explicitly now that JWT_ALLOW_HS256 defaults to false.
    monkeypatch.setenv('JWT_ALLOW_HS256', 'true')
    monkeypatch.setenv('JWT_SECRET', 'gateway-refresh-secret-at-least-32-bytes-long')
    monkeypatch.setenv('JWT_ISSUER', 'gateway-refresh')
    monkeypatch.setenv('JWT_AUDIENCE', 'gateway-api-refresh')
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', 'agent-gateway-test')
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', 'agent-worker-test')
    monkeypatch.setenv('TASK_CONTEXT_KEY_ID', TEST_KEY_ID)
    monkeypatch.setenv('AGENT_MAX_TOOL_CALLS', '1')
    monkeypatch.setenv('AGENT_MAX_BUDGET_USD', '0.001')

    with psycopg.connect(ADMIN_DSN) as admin:
        admin.execute('INSERT INTO tenants(id,name) VALUES (%s,%s)', (tenant, 'refresh-e2e'))
        admin.execute('INSERT INTO agents(id,tenant_id,name) VALUES (%s,%s,%s)', (agent, tenant, 'refresh-agent'))
        admin.execute(
            'INSERT INTO tenant_tool_policies(tenant_id,tool_name,policy_version,enabled) VALUES (%s,%s,%s,true)',
            (tenant, 'math.add', 'p0'),
        )
        admin.commit()

    token = jwt.encode(
        {
            'sub': 'refresh-user',
            'tenant_id': tenant,
            'agent_id': agent,
            'permissions': ['tools:execute', 'tool:math.add'],
            'roles': [],
            'iss': 'gateway-refresh',
            'aud': 'gateway-api-refresh',
            'iat': datetime.now(timezone.utc),
            'exp': datetime.now(timezone.utc) + timedelta(minutes=5),
        },
        os.environ['JWT_SECRET'],
        algorithm='HS256',
    )
    headers = {'Authorization': f'Bearer {token}'}
    client = TestClient(create_app())
    stream = f'gateway.refresh.{tenant}'
    group = f'gateway.refresh-workers.{tenant}'
    monkeypatch.setattr(worker, 'STREAM', stream)
    monkeypatch.setattr(worker, 'DLQ', stream + '.dlq')
    monkeypatch.setattr(worker, 'GROUP', group)
    monkeypatch.setattr(worker, 'CLAIM_IDLE_MS', 0)
    monkeypatch.setattr(publisher, 'STREAM', stream)
    monkeypatch.setattr(publisher, 'DLQ', stream + '.dlq')
    worker.REDIS.xgroup_create(stream, group, id='0', mkstream=True)
    try:
        task_id = client.post(
            '/tasks', headers=headers, json={'agent_id': agent, 'name': 'Refresh test'},
        ).json()['task_id']
        admit_resp = client.post(
            f'/tasks/{task_id}/tools/execute',
            headers=headers,
            json={
                'tool': 'math.add',
                'action': 'add',
                'arguments': {'left': 1, 'right': 2},
                'cost_usd': 0.001,
                'idempotency_key': 'refresh-1',
            },
        )
        assert admit_resp.status_code == 200, admit_resp.text
        execution_id = admit_resp.json()['execution_id']

        expired_ctx = create_context(tenant, task_id, execution_id, agent_id=agent, tool='math.add', now=1)
        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute(
                'UPDATE tool_executions SET signed_task_context=%s WHERE tenant_id=%s AND id=%s',
                (expired_ctx, tenant, execution_id),
            )
            admin.commit()

        assert publisher.publish_once([tenant]) == 1
        assert worker.consume_once() == 0
        assert worker.REDIS.xpending(stream, group)['pending'] == 1

        refreshed = client.post(
            f'/tasks/{task_id}/executions/{execution_id}/refresh-context', headers=headers,
        )
        assert refreshed.status_code == 200
        assert refreshed.json()['refreshed'] is True

        assert worker.recover_pending_once() == 1
        assert worker.REDIS.xpending(stream, group)['pending'] == 0
        assert client.get(
            f'/tasks/{task_id}/executions/{execution_id}', headers=headers,
        ).json()['status'] == 'SUCCEEDED'
    finally:
        worker.REDIS.delete(stream, stream + '.dlq')
        # security_audit is strictly immutable (append-only); leave isolated UUID tenant rows intact.


def test_external_webhook_ssrf_headers_409_outcome_unknown_and_admin_resolve(monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from context_helper import create_context
    from reconciler import main as reconciler

    received = []
    mode = {'status': 200}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length).decode('utf-8')
            received.append({
                'path': self.path,
                'idempotency_key': self.headers.get('Idempotency-Key'),
                'fencing_token': self.headers.get('X-Fencing-Token'),
                'body': body,
            })
            self.send_response(mode['status'])
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    tenant, agent = str(uuid.uuid4()), str(uuid.uuid4())
    # HS256 is dev/test-only; opt in explicitly now that JWT_ALLOW_HS256 defaults to false.
    monkeypatch.setenv('JWT_ALLOW_HS256', 'true')
    monkeypatch.setenv('JWT_SECRET', 'gateway-webhook-secret-at-least-32-bytes-long')
    monkeypatch.setenv('JWT_ISSUER', 'gateway-wh')
    monkeypatch.setenv('JWT_AUDIENCE', 'gateway-api-wh')
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', 'agent-gateway-test')
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', 'agent-worker-test')
    monkeypatch.setenv('TASK_CONTEXT_KEY_ID', TEST_KEY_ID)
    monkeypatch.setenv('AGENT_MAX_TOOL_CALLS', '5')
    monkeypatch.setenv('AGENT_MAX_BUDGET_USD', '1.0')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_HTTP', '1')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOWED_HOSTS', '127.0.0.1')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS', '0')

    with psycopg.connect(ADMIN_DSN) as admin:
        admin.execute('INSERT INTO tenants(id,name) VALUES (%s,%s)', (tenant, 'webhook-e2e'))
        admin.execute('INSERT INTO agents(id,tenant_id,name) VALUES (%s,%s,%s)', (agent, tenant, 'wh-agent'))
        admin.execute(
            'INSERT INTO tenant_tool_policies(tenant_id,tool_name,policy_version,enabled) VALUES (%s,%s,%s,true)',
            (tenant, 'external.webhook', 'wh-v1'),
        )
        admin.commit()

    def make_hdrs(roles=None):
        tok = jwt.encode(
            {
                'sub': 'wh-user',
                'tenant_id': tenant,
                'agent_id': agent,
                'permissions': ['tools:execute', 'tool:external.webhook'],
                'roles': roles or [],
                'iss': 'gateway-wh',
                'aud': 'gateway-api-wh',
                'iat': datetime.now(timezone.utc),
                'exp': datetime.now(timezone.utc) + timedelta(minutes=5),
            },
            os.environ['JWT_SECRET'],
            algorithm='HS256',
        )
        return {'Authorization': f'Bearer {tok}'}

    client = TestClient(create_app())
    url = f'http://127.0.0.1:{port}/hook'
    hdrs = make_hdrs()
    admin_hdrs = make_hdrs(['gateway.admin'])

    try:
        task_id = client.post('/tasks', headers=hdrs, json={'agent_id': agent, 'name': 'Webhook task'}).json()['task_id']

        def admit(key, target_url=url):
            r = client.post(
                f'/tasks/{task_id}/tools/execute',
                headers=hdrs,
                json={
                    'tool': 'external.webhook',
                    'action': 'post',
                    'arguments': {'url': target_url, 'payload': {'event': key}},
                    'cost_usd': 0.01,
                    'idempotency_key': key,
                },
            )
            assert r.status_code == 200, r.text
            return r.json()['execution_id']

        # 1. SSRF guard denies loopback when private IPs are disallowed.
        ex_ssrf = admit('wh-ssrf')
        assert worker.process({'tenant_id': tenant, 'task_id': task_id, 'execution_id': ex_ssrf}) == 'DENIED'
        assert len(received) == 0

        # Allow loopback for local mock server tests.
        monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS', '1')

        # 2. 200 OK sends Idempotency-Key + X-Fencing-Token and settles budget.
        mode['status'] = 200
        ex_ok = admit('wh-ok')
        assert worker.process({'tenant_id': tenant, 'task_id': task_id, 'execution_id': ex_ok}) == 'SUCCEEDED'
        assert len(received) == 1
        assert received[0]['idempotency_key'] == f'{tenant}:{ex_ok}'
        assert received[0]['fencing_token'] == '1'

        # 3. 409 Conflict -> StaleExecutionLease (does not mark SUCCEEDED).
        mode['status'] = 409
        ex_409 = admit('wh-409')
        with pytest.raises(worker.StaleExecutionLease):
            worker.process({'tenant_id': tenant, 'task_id': task_id, 'execution_id': ex_409})

        # 4. 503 -> OUTCOME_UNKNOWN with frozen RESERVED budget, no retry, reconciler audit-only, admin resolve.
        mode['status'] = 503
        ex_unk = admit('wh-unk')
        before_calls = len(received)
        assert worker.process({'tenant_id': tenant, 'task_id': task_id, 'execution_id': ex_unk}) == 'OUTCOME_UNKNOWN'
        assert len(received) == before_calls + 1
        # Redelivery must NOT re-call the external webhook.
        assert worker.process({'tenant_id': tenant, 'task_id': task_id, 'execution_id': ex_unk}) == 'terminal'
        assert len(received) == before_calls + 1
        # Reconciler flags OUTCOME_UNKNOWN without releasing frozen reservation.
        assert reconciler.audit_outcome_unknown(tenant) >= 1
        assert reconciler.reconcile_orphaned_reservations(tenant) == 0
        with worker.tx(tenant) as db:
            assert db.execute(
                'SELECT status FROM budget_reservations WHERE execution_id=%s', (ex_unk,),
            ).fetchone()[0] == 'RESERVED'

        # Non-admin cannot resolve.
        assert client.post(
            f'/admin/tasks/{task_id}/executions/{ex_unk}/resolve',
            headers=hdrs,
            json={'outcome': 'SUCCEEDED', 'result': {'confirmed': True}, 'reason': 'operator check'},
        ).status_code == 403

        # Admin resolves -> SUCCEEDED and settles reservation.
        resolved = client.post(
            f'/admin/tasks/{task_id}/executions/{ex_unk}/resolve',
            headers=admin_hdrs,
            json={'outcome': 'SUCCEEDED', 'result': {'confirmed': True}, 'reason': 'verified downstream'},
        )
        assert resolved.status_code == 200, resolved.text
        assert resolved.json()['status'] == 'SUCCEEDED'
        assert resolved.json()['reservation_status'] == 'SETTLED'
        with worker.tx(tenant) as db:
            assert db.execute(
                'SELECT status FROM budget_reservations WHERE execution_id=%s', (ex_unk,),
            ).fetchone()[0] == 'SETTLED'
    finally:
        server.shutdown()
        server.server_close()
        # security_audit is strictly immutable (append-only); leave isolated UUID tenant rows intact.


def test_external_webhook_blocks_302_redirect(monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    primary_hits = []
    secondary_hits = []

    class SecondaryHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            secondary_hits.append(('POST', self.path))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"reached":true}')

        def do_GET(self):
            secondary_hits.append(('GET', self.path))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"reached":true}')

        def log_message(self, format, *args):
            pass

    secondary = ThreadingHTTPServer(('127.0.0.1', 0), SecondaryHandler)
    secondary_port = secondary.server_address[1]
    secondary_thread = threading.Thread(target=secondary.serve_forever, daemon=True)
    secondary_thread.start()

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            primary_hits.append(self.path)
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{secondary_port}/secret')
            self.end_headers()

        def log_message(self, format, *args):
            pass

    primary = ThreadingHTTPServer(('127.0.0.1', 0), RedirectHandler)
    primary_port = primary.server_address[1]
    primary_thread = threading.Thread(target=primary.serve_forever, daemon=True)
    primary_thread.start()

    tenant, agent = str(uuid.uuid4()), str(uuid.uuid4())
    # HS256 is dev/test-only; opt in explicitly now that JWT_ALLOW_HS256 defaults to false.
    monkeypatch.setenv('JWT_ALLOW_HS256', 'true')
    monkeypatch.setenv('JWT_SECRET', 'gateway-redirect-secret-at-least-32-bytes-long')
    monkeypatch.setenv('JWT_ISSUER', 'gateway-redir')
    monkeypatch.setenv('JWT_AUDIENCE', 'gateway-api-redir')
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', 'agent-gateway-test')
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', 'agent-worker-test')
    monkeypatch.setenv('TASK_CONTEXT_KEY_ID', TEST_KEY_ID)
    monkeypatch.setenv('AGENT_MAX_TOOL_CALLS', '2')
    monkeypatch.setenv('AGENT_MAX_BUDGET_USD', '1.0')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_HTTP', '1')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOWED_HOSTS', '127.0.0.1')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS', '1')

    with psycopg.connect(ADMIN_DSN) as admin:
        admin.execute('INSERT INTO tenants(id,name) VALUES (%s,%s)', (tenant, 'webhook-redirect-e2e'))
        admin.execute('INSERT INTO agents(id,tenant_id,name) VALUES (%s,%s,%s)', (agent, tenant, 'wh-redir-agent'))
        admin.execute(
            'INSERT INTO tenant_tool_policies(tenant_id,tool_name,policy_version,enabled) VALUES (%s,%s,%s,true)',
            (tenant, 'external.webhook', 'wh-redir-v1'),
        )
        admin.commit()

    tok = jwt.encode(
        {
            'sub': 'wh-redir-user',
            'tenant_id': tenant,
            'agent_id': agent,
            'permissions': ['tools:execute', 'tool:external.webhook'],
            'roles': [],
            'iss': 'gateway-redir',
            'aud': 'gateway-api-redir',
            'iat': datetime.now(timezone.utc),
            'exp': datetime.now(timezone.utc) + timedelta(minutes=5),
        },
        os.environ['JWT_SECRET'],
        algorithm='HS256',
    )
    headers = {'Authorization': f'Bearer {tok}'}
    client = TestClient(create_app())

    try:
        task_id = client.post(
            '/tasks', headers=headers, json={'agent_id': agent, 'name': 'Webhook redirect task'},
        ).json()['task_id']
        admit = client.post(
            f'/tasks/{task_id}/tools/execute',
            headers=headers,
            json={
                'tool': 'external.webhook',
                'action': 'post',
                'arguments': {
                    'url': f'http://127.0.0.1:{primary_port}/hook',
                    'payload': {'event': 'wh-302'},
                },
                'cost_usd': 0.01,
                'idempotency_key': 'wh-302',
            },
        )
        assert admit.status_code == 200, admit.text
        execution_id = admit.json()['execution_id']

        outcome = worker.process({'tenant_id': tenant, 'task_id': task_id, 'execution_id': execution_id})
        assert outcome == 'FAILED'
        assert len(primary_hits) == 1
        assert len(secondary_hits) == 0

        with worker.tx(tenant) as db:
            status, last_error = db.execute(
                'SELECT status, last_error FROM tool_executions WHERE id=%s', (execution_id,),
            ).fetchone()
            assert status == 'FAILED'
            assert last_error is not None and '302' in last_error
            assert db.execute(
                'SELECT status FROM budget_reservations WHERE execution_id=%s', (execution_id,),
            ).fetchone()[0] == 'RELEASED'
    finally:
        primary.shutdown()
        primary.server_close()
        secondary.shutdown()
        secondary.server_close()
        # security_audit is strictly immutable (append-only); leave isolated UUID tenant rows intact.
