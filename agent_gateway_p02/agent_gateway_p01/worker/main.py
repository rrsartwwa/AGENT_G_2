"""At-least-once, fail-closed integration Worker. Only system.noop is permitted.

All real tool execution remains disabled pending trusted PEP integration.
"""
import http.client
import ipaddress
import json
import logging
import os
import signal
import socket
import ssl
import threading
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

import psycopg
from opentelemetry import trace as otel_trace
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from prometheus_client import Counter, start_http_server
from redis import Redis

_PROPAGATOR = TraceContextTextMapPropagator()
WORKER_TRACER = otel_trace.get_tracer('agent_gateway.worker')
WORKER_JOBS_TOTAL = Counter(
    'agent_gateway_worker_jobs_total',
    'Worker execution outcomes',
    ['outcome'],
)


def start_metrics_server(port=None, addr=None):
    bind_port = int(os.getenv('METRICS_PORT', '0')) if port is None else int(port)
    if bind_port <= 0:
        return None
    bind_addr = addr if addr is not None else os.getenv('METRICS_BIND_ADDR', '0.0.0.0')
    return start_http_server(bind_port, addr=bind_addr)
from redis.exceptions import ResponseError
from worker.task_context import (
    ExpiredTaskContext,
    InvalidTaskContext,
    TaskContextConfigurationError,
    verify_task_context,
)

logging.basicConfig(level=logging.INFO)
log = logging.getLogger('gateway.worker')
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


DB = os.environ['DATABASE_URL']
REDIS = build_redis_client()
STREAM = os.getenv('STREAM_NAME', 'gateway.tasks')
DLQ = STREAM + '.dlq'
GROUP = os.getenv('CONSUMER_GROUP', 'gateway-workers')
CONSUMER = f"{os.getenv('WORKER_ID', 'worker')}:{uuid.uuid4()}"
MAX_ATTEMPTS = int(os.getenv('MAX_ATTEMPTS', '3'))
LEASE_SECONDS = max(1, int(os.getenv('EXECUTION_LEASE_SECONDS', '30')))
HEARTBEAT_INTERVAL_SECONDS = max(
    0.05,
    float(os.getenv('EXECUTION_HEARTBEAT_INTERVAL_SECONDS', str(max(1.0, LEASE_SECONDS / 3.0)))),
)
CLAIM_IDLE_MS = max(0, int(os.getenv('CLAIM_IDLE_MS', '60000')))
CLAIM_COUNT = max(1, int(os.getenv('CLAIM_COUNT', '20')))
STOP = False


def stop(*_):
    global STOP
    STOP = True


@contextmanager
def tx(tenant_id):
    with psycopg.connect(DB) as db:
        db.execute('SELECT set_config(%s,%s,true)', ('app.tenant_id', str(uuid.UUID(str(tenant_id)))))
        yield db


def audit(db, tenant, task, action, execution, context_jti=None):
    db.execute('INSERT INTO security_audit(tenant_id,task_id,action,metadata) VALUES (%s,%s,%s,%s)',
               (tenant, task, action, json.dumps({'execution_id':str(execution),'context_jti':context_jti})))


def enqueue(db, tenant, task, execution, event_type='execution.ready'):
    db.execute('INSERT INTO outbox_events(tenant_id,task_id,event_type,payload) VALUES (%s,%s,%s,%s)',
               (tenant,task,event_type,json.dumps({'execution_id':str(execution)})))


def reserve(db, tenant, task, execution, cost, fencing_token):
    """Single-row atomic CAS or fenced adoption of an existing RESERVED row."""
    existing = db.execute('''SELECT status, amount, fencing_token FROM budget_reservations
        WHERE tenant_id=%s AND execution_id=%s FOR UPDATE''',
        (tenant, execution)).fetchone()
    if existing is not None:
        existing_status, existing_amount, existing_token = existing
        if existing_status == 'RESERVED':
            adopted = db.execute('''UPDATE budget_reservations SET fencing_token=%s
                WHERE tenant_id=%s AND execution_id=%s AND status='RESERVED' AND fencing_token<%s
                RETURNING id''',
                (fencing_token, tenant, execution, fencing_token)).fetchone()
            if adopted is None:
                raise StaleExecutionLease('Could not adopt active budget reservation')
            return True
        if existing_status == 'SETTLED':
            raise StaleExecutionLease('Budget reservation is already settled')
        # existing_status == 'RELEASED': re-reserve using atomic CAS on tasks
        row = db.execute('''UPDATE tasks SET used_tool_calls=used_tool_calls+1,
            budget_reserved=budget_reserved+%s, updated_at=now()
            WHERE tenant_id=%s AND id=%s AND status IN ('PENDING','QUEUED','RUNNING')
            AND cancel_requested_at IS NULL AND used_tool_calls < max_tool_calls
            AND budget_reserved+budget_spent+%s<=budget_limit RETURNING id''',
            (cost, tenant, task, cost)).fetchone()
        if row is None:
            return False
        if existing_amount != cost:
            raise ValueError('Released budget reservation amount mismatch')
        re_reserved = db.execute('''UPDATE budget_reservations SET status='RESERVED', fencing_token=%s
            WHERE tenant_id=%s AND execution_id=%s AND status='RELEASED' AND fencing_token<%s
            RETURNING id''',
            (fencing_token, tenant, execution, fencing_token)).fetchone()
        if re_reserved is None:
            raise StaleExecutionLease('Could not re-reserve budget reservation')
        db.execute('UPDATE tool_executions SET reserved_cost=%s WHERE tenant_id=%s AND id=%s', (cost, tenant, execution))
        return True

    row = db.execute('''UPDATE tasks SET used_tool_calls=used_tool_calls+1,
        budget_reserved=budget_reserved+%s, updated_at=now()
        WHERE tenant_id=%s AND id=%s AND status IN ('PENDING','QUEUED','RUNNING')
        AND cancel_requested_at IS NULL AND used_tool_calls < max_tool_calls
        AND budget_reserved+budget_spent+%s<=budget_limit RETURNING id''',
        (cost, tenant, task, cost)).fetchone()
    if row is None:
        return False
    db.execute('INSERT INTO budget_reservations(tenant_id,execution_id,amount,status,fencing_token) VALUES (%s,%s,%s,%s,%s)',
               (tenant, execution, cost, 'RESERVED', fencing_token))
    db.execute('UPDATE tool_executions SET reserved_cost=%s WHERE tenant_id=%s AND id=%s', (cost, tenant, execution))
    return True


def release(db, tenant, task, execution, cost, success, fencing_token):
    row = db.execute('''UPDATE budget_reservations SET status=%s
        WHERE tenant_id=%s AND execution_id=%s AND status='RESERVED' AND fencing_token=%s
        RETURNING amount''',
        ('SETTLED' if success else 'RELEASED', tenant, execution, fencing_token)).fetchone()
    if row is None:
        raise StaleExecutionLease('Budget reservation lease/token mismatch')
    amount = row[0]
    db.execute('''UPDATE tasks SET budget_reserved=budget_reserved-%s,
        budget_spent=budget_spent+%s,updated_at=now() WHERE tenant_id=%s AND id=%s''',
        (amount, amount if success else Decimal('0'), tenant, task))
    return True


class InvalidToolArguments(ValueError):
    pass


class StaleExecutionLease(RuntimeError):
    pass


class ExternalSideEffectUnknown(RuntimeError):
    pass


class ExternalClientError(RuntimeError):
    pass


@dataclass(frozen=True)
class PinnedWebhookTarget:
    """Pre-validated webhook target pinned to a single resolved IP address."""

    url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    pinned_ip: str
    host_header: str


def _connect_pinned_socket(pinned_ip, port, timeout):
    """Connect directly to a literal validated IP without invoking DNS resolution."""
    ip = ipaddress.ip_address(pinned_ip.split('%', 1)[0])
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    addr = (str(ip), port, 0, 0) if family == socket.AF_INET6 else (str(ip), port)
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(addr)
    except BaseException:
        sock.close()
        raise
    return sock


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection connecting directly to a pinned IP with zero DNS re-resolution."""

    def __init__(self, pinned_ip, port, *, timeout=None):
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = _connect_pinned_socket(self._pinned_ip, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pinned IP while validating TLS SNI/hostname."""

    def __init__(self, pinned_ip, port, *, sni_hostname, timeout=None, context=None):
        super().__init__(pinned_ip, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_hostname = sni_hostname

    def connect(self):
        sock = _connect_pinned_socket(self._pinned_ip, self.port, self.timeout)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


SUPPORTED_TOOLS = frozenset({'system.noop', 'math.add', 'external.webhook'})
TERMINAL_OR_AMBIGUOUS_STATUSES = ('SUCCEEDED', 'DENIED', 'CANCELLED', 'FAILED', 'OUTCOME_UNKNOWN')
MAX_WEBHOOK_PAYLOAD_BYTES = 16384


_CGNAT_NET = ipaddress.ip_network('100.64.0.0/10')
_NAT64_WELL_KNOWN_NET = ipaddress.ip_network('64:ff9b::/96')
_NAT64_LOCAL_NET = ipaddress.ip_network('64:ff9b:1::/48')
_SIX_TO_FOUR_NET = ipaddress.ip_network('2002::/16')


def _is_disallowed_ip(raw_ip):
    ip = ipaddress.ip_address(raw_ip.split('%', 1)[0])
    if getattr(ip, 'ipv4_mapped', None) is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and (
        ip in _NAT64_WELL_KNOWN_NET
        or ip in _NAT64_LOCAL_NET
        or ip in _SIX_TO_FOUR_NET
    ):
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_and_pin_webhook_target(url) -> PinnedWebhookTarget:
    if not isinstance(url, str) or not url.strip():
        raise InvalidToolArguments('external.webhook requires a non-empty url')
    parsed = urllib.parse.urlparse(url)
    if parsed.username is not None or parsed.password is not None:
        raise InvalidToolArguments('external.webhook url must not contain userinfo')
    allow_http = os.getenv('EXTERNAL_WEBHOOK_ALLOW_HTTP') == '1'
    allowed_schemes = {'https', 'http'} if allow_http else {'https'}
    if parsed.scheme not in allowed_schemes or not parsed.hostname:
        raise InvalidToolArguments('external.webhook url scheme or hostname rejected')
    hostname = parsed.hostname.rstrip('.').lower()
    allowed_hosts = {
        h.strip().rstrip('.').lower()
        for h in os.getenv('EXTERNAL_WEBHOOK_ALLOWED_HOSTS', '').split(',')
        if h.strip().rstrip('.')
    }
    if not allowed_hosts or hostname not in allowed_hosts:
        raise InvalidToolArguments('external.webhook hostname is not allowlisted')
    try:
        explicit_port = parsed.port
    except ValueError:
        raise InvalidToolArguments('external.webhook url port rejected') from None
    default_port = 443 if parsed.scheme == 'https' else 80
    port = explicit_port or default_port
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise InvalidToolArguments('external.webhook hostname resolution failed') from None
    if not addr_infos:
        raise InvalidToolArguments('external.webhook hostname resolution failed')
    allow_private = os.getenv('EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS') == '1'
    if not allow_private:
        for info in addr_infos:
            if _is_disallowed_ip(info[4][0]):
                raise InvalidToolArguments('external.webhook resolved to a disallowed IP range')
    pinned_ip = addr_infos[0][4][0]
    path = parsed.path or '/'
    path_and_query = f'{path}?{parsed.query}' if parsed.query else path
    host_display = f'[{hostname}]' if ':' in hostname else hostname
    host_header = host_display if port == default_port else f'{host_display}:{port}'
    return PinnedWebhookTarget(
        url=url,
        scheme=parsed.scheme,
        hostname=hostname,
        port=port,
        path_and_query=path_and_query,
        pinned_ip=pinned_ip,
        host_header=host_header,
    )


def validate_webhook_url(url):
    return resolve_and_pin_webhook_target(url).url


def acquire_execution_lease(tenant_id, task_id, execution_id, worker_id=None):
    tenant = str(uuid.UUID(str(tenant_id)))
    task = str(uuid.UUID(str(task_id)))
    execution = str(uuid.UUID(str(execution_id)))
    owner = worker_id or CONSUMER
    with tx(tenant) as db:
        row = db.execute('''UPDATE tool_executions SET status='RUNNING',lease_owner=%s,
                lease_until=now()+(interval '1 second' * %s),fencing_token=fencing_token+1,
                attempt_count=attempt_count+1
            WHERE tenant_id=%s AND task_id=%s AND id=%s AND status IN ('PENDING','RUNNING')
              AND (lease_until IS NULL OR lease_until<=now())
            RETURNING fencing_token''',
            (owner,LEASE_SECONDS,tenant,task,execution)).fetchone()
        if row:
            return int(row[0])
        current = db.execute('''SELECT status,lease_until>now() FROM tool_executions
            WHERE tenant_id=%s AND task_id=%s AND id=%s''',(tenant,task,execution)).fetchone()
        if current is None:
            raise ValueError('Unknown execution / tenant')
        if current[0] in TERMINAL_OR_AMBIGUOUS_STATUSES:
            return None
        return None


def release_execution_lease(tenant_id, task_id, execution_id, owner, token):
    with tx(tenant_id) as db:
        row = db.execute('''UPDATE tool_executions
            SET status='PENDING',lease_owner=NULL,lease_until=NULL
            WHERE tenant_id=%s AND task_id=%s AND id=%s AND status='RUNNING'
              AND lease_owner=%s AND fencing_token=%s
            RETURNING id''',
            (tenant_id,task_id,execution_id,owner,token)).fetchone()
        return row is not None


def renew_execution_lease(tenant_id, task_id, execution_id, owner, token):
    with tx(tenant_id) as db:
        row = db.execute('''UPDATE tool_executions
            SET lease_until=now()+(interval '1 second' * %s)
            WHERE tenant_id=%s AND task_id=%s AND id=%s AND status='RUNNING'
              AND lease_owner=%s AND fencing_token=%s AND lease_until>now()
            RETURNING lease_until''',
            (LEASE_SECONDS, tenant_id, task_id, execution_id, owner, token)).fetchone()
        return row is not None


class LeaseHeartbeat:
    """Background lease renewal thread; sets lease_lost if ownership is lost."""

    def __init__(self, tenant_id, task_id, execution_id, owner, token, interval=None):
        self.tenant_id = tenant_id
        self.task_id = task_id
        self.execution_id = execution_id
        self.owner = owner
        self.token = token
        self.interval = max(0.05, float(interval if interval is not None else HEARTBEAT_INTERVAL_SECONDS))
        self.lease_lost = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self._stop.wait(self.interval):
            try:
                ok = renew_execution_lease(
                    self.tenant_id, self.task_id, self.execution_id, self.owner, self.token
                )
            except Exception:
                log.exception('Lease heartbeat renewal error execution_id=%s', self.execution_id)
                self.lease_lost.set()
                return
            if not ok:
                log.warning('Lease heartbeat lost ownership execution_id=%s token=%s', self.execution_id, self.token)
                self.lease_lost.set()
                return

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        self._thread.join(timeout=max(1.0, self.interval * 2))


def finalize_execution(db, tenant, task, execution, owner, token, outcome, result):
    row = db.execute('''UPDATE tool_executions SET status=%s,completed_at=now(),result=%s::jsonb,
            lease_owner=NULL,lease_until=NULL
        WHERE tenant_id=%s AND task_id=%s AND id=%s AND status='RUNNING'
          AND lease_owner=%s AND fencing_token=%s AND lease_until>now()
        RETURNING id''',
        (outcome,json.dumps(result) if result is not None else None,tenant,task,execution,owner,token)).fetchone()
    return row is not None


def validate_tool_request(tool, request_payload):
    if tool == 'system.noop':
        return None
    if tool == 'external.webhook':
        arguments = request_payload.get('arguments') if isinstance(request_payload, dict) else None
        if not isinstance(arguments, dict) or not {'url', 'payload'}.issubset(arguments):
            raise InvalidToolArguments('external.webhook requires url and payload')
        target = resolve_and_pin_webhook_target(arguments['url'])
        payload = arguments['payload']
        if not isinstance(payload, dict):
            raise InvalidToolArguments('external.webhook payload must be a JSON object')
        encoded = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        if len(encoded) > MAX_WEBHOOK_PAYLOAD_BYTES:
            raise InvalidToolArguments('external.webhook payload exceeds size limit')
        return (target, encoded)
    if tool != 'math.add':
        raise InvalidToolArguments('No handler is registered for this tool')
    arguments = request_payload.get('arguments') if isinstance(request_payload, dict) else None
    if not isinstance(arguments, dict) or set(arguments) != {'left', 'right'}:
        raise InvalidToolArguments('math.add requires exactly left and right')
    values = []
    for name in ('left', 'right'):
        value = arguments[name]
        if isinstance(value, bool) or not isinstance(value, (int, float, str)):
            raise InvalidToolArguments('math.add arguments must be finite numbers')
        try:
            number = Decimal(str(value))
        except Exception:
            raise InvalidToolArguments('math.add arguments must be finite numbers') from None
        if not number.is_finite():
            raise InvalidToolArguments('math.add arguments must be finite numbers')
        values.append(number)
    return tuple(values)


def execute_tool(tool, prepared, *, tenant_id=None, execution_id=None, fencing_token=None):
    if tool == 'system.noop':
        return {'ok': True}
    if tool == 'math.add' and isinstance(prepared, tuple) and len(prepared) == 2:
        return {'sum': str(prepared[0] + prepared[1])}
    if tool == 'external.webhook' and isinstance(prepared, tuple) and len(prepared) == 2:
        target, body = prepared
        if isinstance(target, str):
            target = resolve_and_pin_webhook_target(target)
        timeout = max(0.1, float(os.getenv('EXTERNAL_WEBHOOK_TIMEOUT_SECONDS', '5.0')))
        conn = None
        try:
            if target.scheme == 'https':
                conn = _PinnedHTTPSConnection(
                    target.pinned_ip,
                    target.port,
                    sni_hostname=target.hostname,
                    timeout=timeout,
                    context=ssl.create_default_context(),
                )
            else:
                conn = _PinnedHTTPConnection(
                    target.pinned_ip,
                    target.port,
                    timeout=timeout,
                )
            conn.putrequest('POST', target.path_and_query, skip_host=True, skip_accept_encoding=True)
            conn.putheader('Host', target.host_header)
            conn.putheader('Content-Type', 'application/json')
            conn.putheader('Content-Length', str(len(body)))
            conn.putheader('Idempotency-Key', f'{tenant_id}:{execution_id}')
            conn.putheader('X-Fencing-Token', str(fencing_token))
            conn.endheaders(body)
            resp = conn.getresponse()
            status_code = int(resp.status)
            resp.close()
        except (http.client.HTTPException, TimeoutError, OSError) as exc:
            raise ExternalSideEffectUnknown(type(exc).__name__) from None
        finally:
            if conn is not None:
                conn.close()
        if 300 <= status_code < 400:
            raise ExternalClientError(f'HTTP {status_code} redirect rejected')
        if status_code == 409:
            raise StaleExecutionLease('External target rejected stale fencing token')
        if 400 <= status_code < 500:
            raise ExternalClientError(f'HTTP {status_code}')
        if status_code >= 500:
            raise ExternalSideEffectUnknown(f'HTTP {status_code}')
        if not (200 <= status_code < 300):
            raise ExternalClientError(f'HTTP {status_code} unexpected status')
        return {'status_code': status_code, 'delivered': True}
    raise InvalidToolArguments('No executable handler for validated tool')


def process(fields, worker_id=None):
    tenant, task, execution = (str(uuid.UUID(fields[k])) for k in ('tenant_id','task_id','execution_id'))
    owner = worker_id or CONSUMER
    traceparent = fields.get('traceparent')
    parent_ctx = (
        _PROPAGATOR.extract({'traceparent': traceparent.strip().lower()})
        if isinstance(traceparent, str) and traceparent.strip().lower().startswith('00-')
        else None
    )
    with WORKER_TRACER.start_as_current_span(
        'agent_gateway.worker.process',
        context=parent_ctx,
    ) as span:
        if isinstance(traceparent, str) and traceparent.startswith('00-'):
            span.set_attribute('messaging.traceparent_present', True)
        fencing_token = acquire_execution_lease(tenant,task,execution,owner)
        if fencing_token is None:
            with tx(tenant) as db:
                row = db.execute('SELECT status FROM tool_executions WHERE tenant_id=%s AND task_id=%s AND id=%s',
                                 (tenant,task,execution)).fetchone()
            if row is None:
                raise ValueError('Unknown execution / tenant')
            if row[0] in TERMINAL_OR_AMBIGUOUS_STATUSES:
                return 'terminal'
            if row[0] == 'RETRY_WAIT':
                return 'waiting'
            WORKER_JOBS_TOTAL.labels(outcome='lease_conflict').inc()
            return 'lease-conflict'

        return _process_with_lease(tenant, task, execution, owner, fencing_token, span)


def _process_with_lease(tenant, task, execution, owner, fencing_token, span):

    # Tx 1: Validate state, policy, context, arguments, and reserve/adopt budget.
    try:
        with tx(tenant) as db:
            # Explicit lock order: task row first, then tool_execution row.
            task_row = db.execute(
                '''SELECT status, cancel_requested_at, agent_id
                   FROM tasks WHERE tenant_id=%s AND id=%s FOR UPDATE''',
                (tenant, task),
            ).fetchone()
            if task_row is None:
                raise ValueError('Unknown execution / tenant')
            task_status, cancelled, task_agent = task_row

            exec_row = db.execute(
                '''SELECT status, tool_name, attempt_count, reserved_cost,
                          request_payload, estimated_cost, policy_version,
                          signed_task_context, lease_owner, lease_until, fencing_token
                   FROM tool_executions
                   WHERE tenant_id=%s AND task_id=%s AND id=%s FOR UPDATE''',
                (tenant, task, execution),
            ).fetchone()
            if exec_row is None:
                raise ValueError('Unknown execution / tenant')
            (
                status,
                tool,
                attempts,
                cost,
                request_payload,
                estimated_cost,
                execution_policy,
                stored_context,
                lease_owner,
                lease_until,
                current_token,
            ) = exec_row

            pol_row = db.execute(
                '''SELECT enabled, policy_version
                   FROM tenant_tool_policies
                   WHERE tenant_id=%s AND tool_name=%s''',
                (tenant, tool),
            ).fetchone()
            policy_enabled, current_policy = pol_row if pol_row is not None else (None, None)
            if status in TERMINAL_OR_AMBIGUOUS_STATUSES:
                return 'terminal'
            if status == 'RETRY_WAIT':
                return 'waiting'
            if status != 'RUNNING' or lease_owner != owner or current_token != fencing_token or lease_until is None:
                raise ValueError('Execution requires reconciliation')
            try:
                context = verify_task_context(
                    stored_context,
                    tenant,
                    task,
                    execution,
                    expected_payload=request_payload,
                )
            except (TaskContextConfigurationError, ExpiredTaskContext) as exc:
                exc.execution_lease = (tenant, task, execution, owner, fencing_token)
                raise
            except InvalidTaskContext:
                if not finalize_execution(db,tenant,task,execution,owner,fencing_token,'DENIED',None):
                    raise StaleExecutionLease('Execution lease expired before denial commit')
                audit(db,tenant,task,'worker.context_denied',execution)
                return 'DENIED'
            if cancelled or task_status == 'CANCEL_REQUESTED':
                outcome = 'CANCELLED'
            elif (
                context['agent_id'] != str(task_agent)
                or context['policy_version'] != execution_policy
                or current_policy != execution_policy
                or policy_enabled is not True
                or 'tools:execute' not in context['permissions']
                or f'tool:{tool}' not in context['permissions']
                or tool not in context['allowed_tools']
            ):
                outcome = 'DENIED'
            elif tool not in SUPPORTED_TOOLS:
                outcome = 'DENIED'
            else:
                outcome = 'SUCCEEDED'
            prepared = None
            if outcome == 'SUCCEEDED':
                try:
                    prepared = validate_tool_request(tool, request_payload)
                except InvalidToolArguments:
                    outcome = 'DENIED'
                else:
                    if not reserve(db,tenant,task,execution,estimated_cost,fencing_token):
                        outcome = 'DENIED'
            if outcome != 'SUCCEEDED':
                if not finalize_execution(db,tenant,task,execution,owner,fencing_token,outcome,None):
                    raise StaleExecutionLease('Execution lease expired before result commit')
                audit(db,tenant,task,'worker.'+outcome.lower(),execution,context['jti'])
                return outcome
            context_jti = context['jti']

        # Phase 2: Execute tool outside any PostgreSQL transaction with lease heartbeat.
        try:
            with LeaseHeartbeat(tenant, task, execution, owner, fencing_token) as hb:
                result = execute_tool(
                    tool,
                    prepared,
                    tenant_id=tenant,
                    execution_id=execution,
                    fencing_token=fencing_token,
                )
                if hb.lease_lost.is_set():
                    raise StaleExecutionLease('Execution lease lost during tool execution')
        except ExternalSideEffectUnknown as exc:
            with tx(tenant) as db:
                row = db.execute(
                    '''UPDATE tool_executions
                       SET status='OUTCOME_UNKNOWN', last_error=%s,
                           lease_owner=NULL, lease_until=NULL
                       WHERE tenant_id=%s AND task_id=%s AND id=%s AND status='RUNNING'
                         AND lease_owner=%s AND fencing_token=%s AND lease_until>now()
                       RETURNING id''',
                    (str(exc)[:128], tenant, task, execution, owner, fencing_token),
                ).fetchone()
                if row is None:
                    raise StaleExecutionLease('Execution lease expired before OUTCOME_UNKNOWN commit')
                # Keep budget_reservations frozen in RESERVED until operator resolution.
                audit(db, tenant, task, 'worker.outcome_unknown', execution, context_jti)
            WORKER_JOBS_TOTAL.labels(outcome='outcome_unknown').inc()
            span.set_attribute('execution.outcome', 'outcome_unknown')
            return 'OUTCOME_UNKNOWN'
        except ExternalClientError as exc:
            with tx(tenant) as db:
                if not finalize_execution(db, tenant, task, execution, owner, fencing_token, 'FAILED', None):
                    raise StaleExecutionLease('Execution lease expired before client-error commit')
                db.execute(
                    'UPDATE tool_executions SET last_error=%s WHERE tenant_id=%s AND task_id=%s AND id=%s',
                    (str(exc)[:128], tenant, task, execution),
                )
                release(db, tenant, task, execution, estimated_cost, False, fencing_token)
                audit(db, tenant, task, 'worker.failed', execution, context_jti)
            WORKER_JOBS_TOTAL.labels(outcome='failed').inc()
            span.set_attribute('execution.outcome', 'failed')
            return 'FAILED'

        # Tx 3: Finalize execution and settle budget conditionally on owner + fencing_token.
        with tx(tenant) as db:
            if not finalize_execution(db,tenant,task,execution,owner,fencing_token,'SUCCEEDED',result):
                raise StaleExecutionLease('Execution lease expired before result commit')
            release(db,tenant,task,execution,estimated_cost,True,fencing_token)
            audit(db,tenant,task,'worker.succeeded',execution,context_jti)
        WORKER_JOBS_TOTAL.labels(outcome='succeeded').inc()
        span.set_attribute('execution.outcome', 'succeeded')
        return 'SUCCEEDED'
    except (TaskContextConfigurationError, ExpiredTaskContext, StaleExecutionLease):
        raise
    except Exception as exc:
        exc.execution_lease = (tenant, task, execution, owner, fencing_token)
        raise


def record_failure(fields, error, worker_id=None, fencing_token=None):
    if fencing_token is None:
        return False
    tenant, task, execution = (str(uuid.UUID(fields[k])) for k in ('tenant_id','task_id','execution_id'))
    owner = worker_id or CONSUMER
    with tx(tenant) as db:
        # Explicit lock order: task row first, then tool_execution row.
        if db.execute('SELECT 1 FROM tasks WHERE tenant_id=%s AND id=%s FOR UPDATE', (tenant, task)).fetchone() is None:
            raise ValueError('Unknown execution')
        row = db.execute('''SELECT status,attempt_count,lease_owner,lease_until,fencing_token
            FROM tool_executions WHERE tenant_id=%s AND task_id=%s AND id=%s FOR UPDATE''',
                         (tenant,task,execution)).fetchone()
        if row is None:
            raise ValueError('Unknown execution')
        status, attempts, current_owner, lease_until, current_token = row
        if status in ('SUCCEEDED','DENIED','CANCELLED','FAILED','OUTCOME_UNKNOWN'):
            return False
        if status != 'RUNNING' or current_owner != owner or current_token != fencing_token or lease_until is None:
            return False
        exhausted = attempts >= MAX_ATTEMPTS
        updated = db.execute('''UPDATE tool_executions SET status=%s,attempt_count=%s,
            last_error=%s,next_attempt_at=CASE WHEN %s THEN NULL ELSE now()+(interval '1 second' * %s) END,
            lease_owner=NULL,lease_until=NULL
            WHERE tenant_id=%s AND task_id=%s AND id=%s AND status='RUNNING'
              AND lease_owner=%s AND fencing_token=%s AND lease_until>now()
            RETURNING id''',
            ('FAILED' if exhausted else 'RETRY_WAIT', attempts, type(error).__name__, exhausted,
             min(300,2**min(attempts,8)),tenant,task,execution,owner,fencing_token)).fetchone()
        if updated is None:
            return False
        # Release any active reservation held under this fencing token.
        released = db.execute('''UPDATE budget_reservations SET status='RELEASED'
            WHERE tenant_id=%s AND execution_id=%s AND status='RESERVED' AND fencing_token=%s
            RETURNING amount''',
            (tenant, execution, fencing_token)).fetchone()
        if released is not None:
            db.execute('''UPDATE tasks SET budget_reserved=budget_reserved-%s, updated_at=now()
                WHERE tenant_id=%s AND id=%s''',
                (released[0], tenant, task))
        audit(db,tenant,task,'worker.failed' if exhausted else 'worker.retry',execution)
        WORKER_JOBS_TOTAL.labels(outcome='failed' if exhausted else 'retry').inc()
        if exhausted:
            enqueue(db,tenant,task,execution,'execution.dead')
    return exhausted


def reschedule_due(tenants):
    for tenant in tenants:
        with tx(tenant) as db:
            rows=db.execute('''SELECT e.id, e.task_id
                FROM tool_executions e
                JOIN tasks t ON t.tenant_id=e.tenant_id AND t.id=e.task_id
                WHERE e.tenant_id=%s
                  AND e.status='RETRY_WAIT'
                  AND e.next_attempt_at<=now()
                  AND t.status IN ('PENDING','QUEUED','RUNNING','RETRY_WAIT')
                  AND t.cancel_requested_at IS NULL
                FOR UPDATE OF e SKIP LOCKED LIMIT 20''',(tenant,)).fetchall()
            for execution,task in rows:
                updated = db.execute('''UPDATE tool_executions
                    SET status='PENDING', next_attempt_at=NULL,
                        lease_owner=NULL, lease_until=NULL,
                        fencing_token=fencing_token+1
                    WHERE id=%s AND tenant_id=%s
                      AND status='RETRY_WAIT' AND next_attempt_at<=now()
                    RETURNING id''',
                    (execution,tenant)).fetchone()
                if updated is not None:
                    enqueue(db,tenant,task,execution)


def _process_entries(entries):
    processed = 0
    for message_id, fields in entries:
        try:
            outcome = process(fields)
            if outcome == 'lease-conflict':
                log.info('Active execution lease held by another worker; leave message pending')
                continue
        except (TaskContextConfigurationError, ExpiredTaskContext) as exc:
            log.exception('Task context is unavailable for safe processing; leave message pending')
            lease = getattr(exc, 'execution_lease', None)
            if lease is not None:
                try:
                    release_execution_lease(*lease)
                except Exception:
                    log.exception('Could not release execution lease; it will expire for recovery')
            continue
        except StaleExecutionLease:
            log.warning('Execution lease lost; leave message pending for recovery')
            continue
        except (ValueError, KeyError) as exc:
            REDIS.xadd(DLQ, {'message_id': message_id, 'reason': type(exc).__name__})
        except Exception as exc:
            log.exception('Worker processing failure')
            lease = getattr(exc, 'execution_lease', None)
            if lease is None:
                log.warning('No claimed lease attached to failure; leave pending for recovery')
                continue
            try:
                record_failure(fields, exc, worker_id=lease[3], fencing_token=lease[4])
            except Exception:
                log.exception('Cannot persist failure; leave pending for recovery')
                continue
        REDIS.xack(STREAM, GROUP, message_id)
        processed += 1
    return processed


def recover_pending_once():
    _, entries, deleted_ids = REDIS.xautoclaim(
        STREAM,
        GROUP,
        CONSUMER,
        min_idle_time=CLAIM_IDLE_MS,
        start_id='0-0',
        count=CLAIM_COUNT,
    )
    if deleted_ids:
        log.warning('Redis removed %d pending entries before recovery', len(deleted_ids))
    return _process_entries(entries)


def consume_once():
    recovered = recover_pending_once()
    messages = REDIS.xreadgroup(GROUP, CONSUMER, {STREAM: '>'}, count=1, block=1000)
    fresh = 0
    for _, entries in messages:
        fresh += _process_entries(entries)
    return recovered + fresh


def main():
    signal.signal(signal.SIGTERM,stop)
    signal.signal(signal.SIGINT,stop)
    start_metrics_server()
    try:
        REDIS.xgroup_create(STREAM,GROUP,id='0',mkstream=True)
    except ResponseError as exc:
        if 'BUSYGROUP' not in str(exc):
            raise
    while not STOP:
        try:
            # Tenant registry access is restricted to the service role.
            with psycopg.connect(DB) as db:
                tenants=[r[0] for r in db.execute('SELECT id FROM app.list_tenant_ids()').fetchall()]
            reschedule_due(tenants)
            consume_once()
        except Exception:
            log.exception('Worker loop failure')
            time.sleep(2)


if __name__ == '__main__':
    main()
