"""Leased, at-least-once PostgreSQL Outbox Publisher for Redis Streams."""
import json
import logging
import os
import random
import signal
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import psycopg
from opentelemetry import trace as otel_trace
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from prometheus_client import Counter, start_http_server
from redis import Redis

_PROPAGATOR = TraceContextTextMapPropagator()
PUBLISHER_TRACER = otel_trace.get_tracer('agent_gateway.publisher')

OUTBOX_EVENTS_TOTAL = Counter(
    'agent_gateway_outbox_events_total',
    'Outbox publication outcomes',
    ['status'],
)


def start_metrics_server(port=None, addr=None):
    bind_port = int(os.getenv('METRICS_PORT', '0')) if port is None else int(port)
    if bind_port <= 0:
        return None
    bind_addr = addr if addr is not None else os.getenv('METRICS_BIND_ADDR', '0.0.0.0')
    return start_http_server(bind_port, addr=bind_addr)

logging.basicConfig(level=logging.INFO)
log = logging.getLogger('gateway.publisher')
def build_redis_client(url=None, *, ca_cert_path=None, require_tls=None):
    redis_url = url if url is not None else os.environ['REDIS_URL']
    ca_path = ca_cert_path if ca_cert_path is not None else os.getenv('REDIS_TLS_CA_CERT')
    tls_required = (
        require_tls
        if require_tls is not None
        else os.getenv('REDIS_REQUIRE_TLS') == '1'
    )
    if tls_required and not redis_url.startswith('rediss://'):
        raise RuntimeError('REDIS_URL must use rediss:// when REDIS_REQUIRE_TLS=1')
    kwargs = {'decode_responses': True, 'socket_timeout': 10}
    if redis_url.startswith('rediss://'):
        kwargs['ssl_cert_reqs'] = 'required'
        kwargs['ssl_check_hostname'] = True
        if ca_path:
            if not Path(ca_path).is_file():
                raise FileNotFoundError(f'REDIS_TLS_CA_CERT not found: {ca_path}')
            kwargs['ssl_ca_certs'] = ca_path
    return Redis.from_url(redis_url, **kwargs)


DB = os.environ['PUBLISHER_DATABASE_URL']
REDIS = build_redis_client()
STREAM = os.getenv('STREAM_NAME', 'gateway.tasks')
DLQ = STREAM + '.dlq'
PUBLISHER_ID = f"{os.getenv('PUBLISHER_ID', 'publisher')}:{uuid.uuid4()}"
BATCH_SIZE = max(1, int(os.getenv('PUBLISHER_BATCH_SIZE', '100')))
LEASE_SECONDS = max(1, int(os.getenv('PUBLISHER_LEASE_SECONDS', '30')))
MAX_ATTEMPTS = max(1, int(os.getenv('PUBLISHER_MAX_ATTEMPTS', '8')))
RETRY_BASE_SECONDS = max(1, int(os.getenv('PUBLISHER_RETRY_BASE_SECONDS', '1')))
RETRY_MAX_SECONDS = max(RETRY_BASE_SECONDS, int(os.getenv('PUBLISHER_RETRY_MAX_SECONDS', '300')))
STOP = False


def stop(*_):
    global STOP
    STOP = True


@contextmanager
def tx(tenant_id):
    tenant = str(uuid.UUID(str(tenant_id)))
    with psycopg.connect(DB) as db:
        db.execute('SELECT set_config(%s,%s,true)', ('app.tenant_id', tenant))
        yield db


def list_tenants():
    with psycopg.connect(DB) as db:
        return [str(row[0]) for row in db.execute('SELECT id FROM app.list_tenant_ids()').fetchall()]


def claim_batch(tenant_id, publisher_id=None):
    """Claim and commit rows before network I/O; SKIP LOCKED supports parallel publishers."""
    owner = publisher_id or PUBLISHER_ID
    with tx(tenant_id) as db:
        return db.execute('''WITH candidates AS (
                SELECT id FROM outbox_events
                WHERE tenant_id=%s AND next_attempt_at<=now()
                  AND (status='pending' OR (status='publishing' AND lease_until<now()))
                ORDER BY created_at,id
                LIMIT %s FOR UPDATE SKIP LOCKED
            )
            UPDATE outbox_events AS o
            SET status='publishing', lease_owner=%s,
                lease_until=now()+(interval '1 second' * %s),
                fencing_token=o.fencing_token+1, attempts=o.attempts+1
            FROM candidates AS c
            WHERE o.tenant_id=%s AND o.id=c.id
            RETURNING o.id,o.tenant_id,o.task_id,o.event_type,o.payload,o.attempts,o.fencing_token,o.lease_owner''',
            (tenant_id, BATCH_SIZE, owner, LEASE_SECONDS, tenant_id)).fetchall()


def finalize_published(tenant_id, event_id, fencing_token, message_id, publisher_id=None):
    owner = publisher_id or PUBLISHER_ID
    with tx(tenant_id) as db:
        row = db.execute('''UPDATE outbox_events
            SET status='published',published_at=now(),redis_message_id=%s,
                lease_owner=NULL,lease_until=NULL,last_error=NULL
            WHERE tenant_id=%s AND id=%s AND status='publishing'
              AND lease_owner=%s AND fencing_token=%s AND lease_until>now()
            RETURNING id''',
            (message_id, tenant_id, event_id, owner, fencing_token)).fetchone()
        return row is not None


def _retry_delay(attempt):
    ceiling = min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * (2 ** min(max(attempt - 1, 0), 16)))
    return max(1, random.uniform(0.5, 1.5) * ceiling)


def record_publish_failure(event, error):
    event_id, tenant_id, task_id, event_type, payload, attempts, token, owner = event
    dead = attempts >= MAX_ATTEMPTS
    delay = _retry_delay(attempts)
    with tx(tenant_id) as db:
        row = db.execute('''UPDATE outbox_events
            SET status=%s,next_attempt_at=CASE WHEN %s THEN now() ELSE now()+(interval '1 second' * %s) END,
                lease_owner=NULL,lease_until=NULL,
                last_error=%s
            WHERE tenant_id=%s AND id=%s AND status='publishing'
              AND lease_owner=%s AND fencing_token=%s AND lease_until>now()
            RETURNING status''',
            ('dead' if dead else 'pending', dead, delay, type(error).__name__,
             tenant_id, event_id, owner, token)).fetchone()
        return row is not None and dead


def _publish(event):
    event_id, tenant_id, task_id, event_type, payload, attempts, token, owner = event
    if isinstance(payload, str):
        payload = json.loads(payload)
    execution_id = payload.get('execution_id')
    if not execution_id:
        raise ValueError('Outbox event missing execution_id')
    destination = DLQ if event_type == 'execution.dead' else STREAM
    stream_fields = {
        'event_id': str(event_id),
        'tenant_id': str(tenant_id),
        'task_id': str(task_id),
        'execution_id': str(execution_id),
    }
    traceparent = payload.get('traceparent')
    parent_ctx = (
        _PROPAGATOR.extract({'traceparent': traceparent.strip().lower()})
        if isinstance(traceparent, str) and traceparent.strip().lower().startswith('00-')
        else None
    )
    with PUBLISHER_TRACER.start_as_current_span(
        'agent_gateway.publisher.publish',
        context=parent_ctx,
    ) as span:
        carrier = {}
        _PROPAGATOR.inject(carrier)
        active_tp = carrier.get('traceparent') or (
            traceparent if isinstance(traceparent, str) and traceparent.startswith('00-') else None
        )
        if active_tp:
            stream_fields['traceparent'] = active_tp
            span.set_attribute('messaging.traceparent_present', True)
        message_id = REDIS.xadd(destination, stream_fields)
    if not finalize_published(tenant_id, event_id, token, message_id, owner):
        log.warning('Outbox lease lost after XADD event_id=%s; duplicate delivery is possible', event_id)
        return False
    OUTBOX_EVENTS_TOTAL.labels(status='published').inc()
    return True


def publish_once(tenants=None, publisher_id=None):
    published = 0
    owner = publisher_id or PUBLISHER_ID
    for tenant in tenants if tenants is not None else list_tenants():
        for event in claim_batch(tenant, owner):
            try:
                if _publish(event):
                    published += 1
            except Exception as exc:
                log.exception('Outbox publication failed event_id=%s', event[0])
                try:
                    dead = record_publish_failure(event, exc)
                    OUTBOX_EVENTS_TOTAL.labels(status='dead' if dead else 'retry').inc()
                    if dead:
                        try:
                            dead_payload = json.loads(event[4]) if isinstance(event[4], str) else (event[4] or {})
                            REDIS.xadd(DLQ, {
                                'event_id': str(event[0]),
                                'tenant_id': str(event[1]),
                                'task_id': str(event[2]),
                                'execution_id': str(dead_payload.get('execution_id')),
                                'reason': 'outbox-publish-exhausted',
                            })
                        except Exception:
                            log.exception('Could not publish dead event reference; DB status is durable')
                except Exception:
                    log.exception('Could not persist Outbox retry state; lease expiry enables recovery')
    return published


def main():
    global STOP
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    start_metrics_server()
    while not STOP:
        try:
            if publish_once() == 0:
                time.sleep(1)
        except Exception:
            log.exception('Publisher loop failure')
            time.sleep(2)


if __name__ == '__main__':
    main()
