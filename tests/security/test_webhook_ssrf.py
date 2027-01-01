"""P0-03 unit regression tests: external.webhook DNS rebinding IP pinning and SSRF guards."""
import os
import socket
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

WORKER_PKG_ROOT = next(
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


def _import_worker_module():
    """Import worker.main cleanly even on a bare host without PG/Redis clients."""
    os.environ.setdefault('DATABASE_URL', 'postgresql://unused:unused@127.0.0.1:5432/gateway')
    os.environ.setdefault('REDIS_URL', 'redis://127.0.0.1:6379/0')
    root_str = str(WORKER_PKG_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    # Stub optional runtime deps only when missing on bare host runners.
    if 'psycopg' not in sys.modules:
        try:
            import psycopg  # noqa: F401
        except ImportError:
            sys.modules['psycopg'] = types.ModuleType('psycopg')
    if 'redis' not in sys.modules:
        try:
            import redis  # noqa: F401
        except ImportError:
            redis_mod = types.ModuleType('redis')
            redis_cls = type('Redis', (), {'from_url': staticmethod(lambda *a, **kw: None)})
            redis_mod.Redis = redis_cls
            redis_exc = types.ModuleType('redis.exceptions')
            redis_exc.ResponseError = type('ResponseError', (Exception,), {})
            sys.modules['redis'] = redis_mod
            sys.modules['redis.exceptions'] = redis_exc
    if 'prometheus_client' not in sys.modules:
        try:
            import prometheus_client  # noqa: F401
        except ImportError:
            prom_mod = types.ModuleType('prometheus_client')

            class _DummyCounter:
                def __init__(self, *a, **kw):
                    pass

                def labels(self, *a, **kw):
                    return self

                def inc(self, *a, **kw):
                    pass

            prom_mod.Counter = _DummyCounter
            sys.modules['prometheus_client'] = prom_mod
    if 'opentelemetry' not in sys.modules:
        try:
            import opentelemetry  # noqa: F401
        except ImportError:
            otel_mod = types.ModuleType('opentelemetry')
            trace_mod = types.ModuleType('opentelemetry.trace')
            trace_mod.get_tracer = lambda *a, **kw: object()
            otel_mod.trace = trace_mod
            sys.modules['opentelemetry'] = otel_mod
            sys.modules['opentelemetry.trace'] = trace_mod
    if 'jwt' not in sys.modules:
        try:
            import jwt  # noqa: F401
        except ImportError:
            sys.modules['jwt'] = types.ModuleType('jwt')
    if 'cryptography.hazmat.primitives.asymmetric.ed25519' not in sys.modules:
        try:
            import cryptography.hazmat.primitives.asymmetric.ed25519  # noqa: F401
        except ImportError:
            for mod_name in (
                'cryptography',
                'cryptography.hazmat',
                'cryptography.hazmat.primitives',
                'cryptography.hazmat.primitives.asymmetric',
                'cryptography.hazmat.primitives.asymmetric.ed25519',
            ):
                sys.modules.setdefault(mod_name, types.ModuleType(mod_name))
            sys.modules['cryptography.hazmat.primitives'].serialization = object()
            sys.modules['cryptography.hazmat.primitives.asymmetric.ed25519'].Ed25519PublicKey = object

    from worker import main as worker_main

    return worker_main


worker = _import_worker_module()


def test_webhook_dns_rebinding_uses_pinned_ip_without_second_lookup(monkeypatch):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length).decode('utf-8')
            received.append({
                'path': self.path,
                'host_headers': self.headers.get_all('Host'),
                'idempotency_key': self.headers.get('Idempotency-Key'),
                'fencing_token': self.headers.get('X-Fencing-Token'),
                'body': body,
            })
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    calls = []
    real_getaddrinfo = socket.getaddrinfo

    def rebinding_getaddrinfo(host, p, *args, **kwargs):
        calls.append((host, p))
        if len(calls) == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', p))]
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('169.254.169.254', p))]

    monkeypatch.setattr(socket, 'getaddrinfo', rebinding_getaddrinfo)
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_HTTP', '1')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOWED_HOSTS', 'webhook.example.test')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS', '1')

    try:
        prepared = worker.validate_tool_request(
            'external.webhook',
            {
                'arguments': {
                    'url': f'http://webhook.example.test:{port}/hook?src=test',
                    'payload': {'event': 'pin-test'},
                },
            },
        )
        assert isinstance(prepared[0], worker.PinnedWebhookTarget)
        assert prepared[0].pinned_ip == '127.0.0.1'
        assert prepared[0].host_header == f'webhook.example.test:{port}'

        result = worker.execute_tool(
            'external.webhook',
            prepared,
            tenant_id='tenant-1',
            execution_id='exec-1',
            fencing_token=7,
        )
        assert result == {'status_code': 200, 'delivered': True}
        assert len(calls) == 1, f'Expected single DNS resolution, got {calls!r}'
        assert len(received) == 1
        assert received[0]['path'] == '/hook?src=test'
        assert received[0]['host_headers'] == [f'webhook.example.test:{port}']
        assert received[0]['idempotency_key'] == 'tenant-1:exec-1'
        assert received[0]['fencing_token'] == '7'
        assert received[0]['body'] == '{"event":"pin-test"}'
    finally:
        monkeypatch.setattr(socket, 'getaddrinfo', real_getaddrinfo)
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize('bad_ip', ['169.254.169.254', '10.0.0.1', '127.0.0.1', '::ffff:169.254.169.254'])
def test_webhook_rejects_metadata_and_private_ips(monkeypatch, bad_ip):
    family = socket.AF_INET6 if ':' in bad_ip else socket.AF_INET
    addr = (bad_ip, 443, 0, 0) if family == socket.AF_INET6 else (bad_ip, 443)

    monkeypatch.setattr(
        socket,
        'getaddrinfo',
        lambda host, port, *args, **kwargs: [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', addr)],
    )
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_HTTP', '0')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOWED_HOSTS', 'hooks.example.com')
    monkeypatch.setenv('EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS', '0')

    with pytest.raises(worker.InvalidToolArguments, match='disallowed IP range'):
        worker.resolve_and_pin_webhook_target('https://hooks.example.com/callback')


def test_pinned_https_connection_uses_sni_hostname_on_pinned_ip(monkeypatch):
    connect_calls = []
    wrap_calls = []

    class _FakeSock:
        pass

    class _FakeContext:
        def wrap_socket(self, sock, *, server_hostname=None):
            wrap_calls.append((sock, server_hostname))
            return sock

    def fail_getaddrinfo(*args, **kwargs):
        raise AssertionError('socket.getaddrinfo must not be called during pinned HTTPS connect')

    def fake_connect_pinned_socket(pinned_ip, port, timeout):
        connect_calls.append(((pinned_ip, port), timeout))
        return _FakeSock()

    monkeypatch.setattr(socket, 'getaddrinfo', fail_getaddrinfo)
    monkeypatch.setattr(worker, '_connect_pinned_socket', fake_connect_pinned_socket)

    conn = worker._PinnedHTTPSConnection(
        '93.184.216.34',
        443,
        sni_hostname='hooks.example.com',
        timeout=3.0,
        context=_FakeContext(),
    )
    conn.connect()

    assert connect_calls == [(('93.184.216.34', 443), 3.0)]
    assert len(wrap_calls) == 1
    assert wrap_calls[0][1] == 'hooks.example.com'
