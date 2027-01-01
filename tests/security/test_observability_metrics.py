"""Gate 4 tests: Prometheus metrics cardinality, /metrics endpoint, and traceparent propagation."""
from datetime import datetime, timedelta, timezone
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


def test_metrics_endpoint_exposes_alert_metrics_without_pii_or_high_cardinality(monkeypatch):
    monkeypatch.delenv('GATEWAY_DATABASE_URL', raising=False)
    # HS256 is dev/test-only; opt in explicitly now that JWT_ALLOW_HS256 defaults to false.
    monkeypatch.setenv('JWT_ALLOW_HS256', 'true')
    monkeypatch.setenv('JWT_SECRET', 'metrics-test-secret-must-be-at-least-32-bytes')
    monkeypatch.setenv('JWT_ISSUER', 'metrics-iss')
    monkeypatch.setenv('JWT_AUDIENCE', 'metrics-aud')
    client = TestClient(create_app())

    trace_id = '11111111222222223333333344444444'
    tp = f'00-{trace_id}-5555555566666666-01'
    ok_resp = client.get('/health/live', headers={'traceparent': tp})
    assert ok_resp.status_code == 200
    assert ok_resp.headers['x-trace-id'] == trace_id
    assert ok_resp.headers['traceparent'] == tp

    unauth_resp = client.get('/tasks/missing')
    assert unauth_resp.status_code == 401

    metrics_resp = client.get('/metrics')
    assert metrics_resp.status_code == 200
    body = metrics_resp.text
    assert 'agent_gateway_requests_total' in body
    assert 'status_class="2xx"' in body
    assert 'status_class="4xx"' in body
    assert 'agent_gateway_request_duration_seconds_bucket' in body
    for forbidden in ('tenant_id="', 'user_id="', 'trace_id="', 'Authorization', 'Bearer', trace_id):
        assert forbidden not in body


@pytest.mark.skipif(not ADMIN_DSN or not GATEWAY_DSN, reason='Requires Compose integration profile')
def test_traceparent_propagates_through_outbox_redis_and_worker(monkeypatch):
    tenant, agent = str(uuid.uuid4()), str(uuid.uuid4())
    # HS256 is dev/test-only; opt in explicitly now that JWT_ALLOW_HS256 defaults to false.
    monkeypatch.setenv('JWT_ALLOW_HS256', 'true')
    monkeypatch.setenv('JWT_SECRET', 'tp-e2e-secret-must-be-at-least-32-bytes-long')
    monkeypatch.setenv('JWT_ISSUER', 'tp-iss')
    monkeypatch.setenv('JWT_AUDIENCE', 'tp-aud')
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', 'agent-gateway-test')
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', 'agent-worker-test')
    monkeypatch.setenv('TASK_CONTEXT_KEY_ID', TEST_KEY_ID)

    with psycopg.connect(ADMIN_DSN) as admin:
        admin.execute('INSERT INTO tenants(id,name) VALUES (%s,%s)', (tenant, 'tp-e2e'))
        admin.execute('INSERT INTO agents(id,tenant_id,name) VALUES (%s,%s,%s)', (agent, tenant, 'tp-agent'))
        admin.execute(
            'INSERT INTO tenant_tool_policies(tenant_id,tool_name,policy_version,enabled) VALUES (%s,%s,%s,true)',
            (tenant, 'math.add', 'tp-v1'),
        )
        admin.commit()

    tok = jwt.encode(
        {
            'sub': 'tp-user',
            'tenant_id': tenant,
            'agent_id': agent,
            'permissions': ['tools:execute', 'tool:math.add'],
            'roles': [],
            'iss': 'tp-iss',
            'aud': 'tp-aud',
            'iat': datetime.now(timezone.utc),
            'exp': datetime.now(timezone.utc) + timedelta(minutes=5),
        },
        os.environ['JWT_SECRET'],
        algorithm='HS256',
    )
    tp = '00-aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb-ccccccccdddddddd-01'
    headers = {'Authorization': f'Bearer {tok}', 'traceparent': tp}
    client = TestClient(create_app())
    stream = f'gateway.tp.{tenant}'
    group = f'gateway.tp-workers.{tenant}'
    monkeypatch.setattr(worker, 'STREAM', stream)
    monkeypatch.setattr(worker, 'DLQ', stream + '.dlq')
    monkeypatch.setattr(worker, 'GROUP', group)
    monkeypatch.setattr(publisher, 'STREAM', stream)
    monkeypatch.setattr(publisher, 'DLQ', stream + '.dlq')
    worker.REDIS.xgroup_create(stream, group, id='0', mkstream=True)
    try:
        task_id = client.post('/tasks', headers=headers, json={'agent_id': agent, 'name': 'tp-task'}).json()['task_id']
        admit = client.post(
            f'/tasks/{task_id}/tools/execute',
            headers=headers,
            json={
                'tool': 'math.add',
                'action': 'add',
                'arguments': {'left': 3, 'right': 4},
                'cost_usd': 0.001,
                'idempotency_key': 'tp-1',
            },
        )
        assert admit.status_code == 200
        assert publisher.publish_once([tenant]) == 1
        published = worker.REDIS.xrevrange(stream, count=1)
        assert published[0][1]['traceparent'] == tp

        assert worker.consume_once() == 1
        assert worker.REDIS.xpending(stream, group)['pending'] == 0
        metrics_body = client.get('/metrics').text
        assert 'agent_gateway_worker_jobs_total' in metrics_body
        assert 'agent_gateway_outbox_events_total' in metrics_body
    finally:
        worker.REDIS.delete(stream, stream + '.dlq')
