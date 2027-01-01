"""P0-05 tests: Redis 7 TLS verification and least-privilege ACL enforcement."""
import os
import sys
import types
import uuid
from pathlib import Path

import pytest

PKG_ROOT = next(
    (
        p
        for p in (
            Path('/app/agent_gateway_p02/agent_gateway_p01'),
            Path('/app'),
            Path(__file__).resolve().parents[2] / 'agent_gateway_p02' / 'agent_gateway_p01',
        )
        if (p / 'worker' / 'main.py').is_file() and (p / 'publisher' / 'main.py').is_file()
    ),
    Path('.'),
)


def _import_clients():
    os.environ.setdefault('DATABASE_URL', 'postgresql://unused:unused@127.0.0.1:5432/gateway')
    os.environ.setdefault('PUBLISHER_DATABASE_URL', 'postgresql://unused:unused@127.0.0.1:5432/gateway')
    os.environ.setdefault('REDIS_URL', 'redis://127.0.0.1:6379/0')
    root_str = str(PKG_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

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

            class _FakeRedis:
                last_call = None

                @classmethod
                def from_url(cls, url, **kwargs):
                    cls.last_call = (url, kwargs)
                    return cls()

            redis_mod.Redis = _FakeRedis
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

    from publisher import main as publisher_main
    from worker import main as worker_main

    return publisher_main, worker_main


publisher_mod, worker_mod = _import_clients()


@pytest.mark.parametrize('module', [publisher_mod, worker_mod], ids=['publisher', 'worker'])
def test_build_redis_client_rejects_plaintext_when_tls_required(module):
    with pytest.raises(RuntimeError, match='rediss://'):
        module.build_redis_client('redis://redis:6379/0', require_tls=True)


@pytest.mark.parametrize('module', [publisher_mod, worker_mod], ids=['publisher', 'worker'])
def test_build_redis_client_fails_closed_on_missing_ca_file(module, tmp_path):
    missing = tmp_path / 'does-not-exist-ca.crt'
    with pytest.raises(FileNotFoundError, match='REDIS_TLS_CA_CERT'):
        module.build_redis_client(
            'rediss://worker:pw@redis-tls:6379/0',
            ca_cert_path=str(missing),
            require_tls=True,
        )


@pytest.mark.parametrize('module', [publisher_mod, worker_mod], ids=['publisher', 'worker'])
def test_build_redis_client_enables_strict_tls_verification(module, monkeypatch, tmp_path):
    ca_file = tmp_path / 'ca.crt'
    ca_file.write_text('dummy-ca', encoding='utf-8')
    captured = {}

    class _SpyRedis:
        @staticmethod
        def from_url(url, **kwargs):
            captured['url'] = url
            captured['kwargs'] = kwargs
            return object()

    monkeypatch.setattr(module, 'Redis', _SpyRedis)
    module.build_redis_client(
        'rediss://publisher:pw@redis-tls:6379/0',
        ca_cert_path=str(ca_file),
        require_tls=True,
    )
    assert captured['url'] == 'rediss://publisher:pw@redis-tls:6379/0'
    assert captured['kwargs']['ssl_cert_reqs'] == 'required'
    assert captured['kwargs']['ssl_check_hostname'] is True
    assert captured['kwargs']['ssl_ca_certs'] == str(ca_file)


def _live_tls_env():
    host = os.getenv('REDIS_TLS_TEST_HOST')
    if not host:
        pytest.skip('REDIS_TLS_TEST_HOST is not set (run via docker-compose.redis-tls.yml)')
    return {
        'host': host,
        'port': os.getenv('REDIS_TLS_TEST_PORT', '6379'),
        'ca': os.environ['REDIS_TLS_CA_CERT'],
        'pub_pw': os.environ['REDIS_PUBLISHER_PASSWORD'],
        'wrk_pw': os.environ['REDIS_WORKER_PASSWORD'],
    }


def _assert_noperm(fn):
    from redis.exceptions import ResponseError

    with pytest.raises(ResponseError) as exc_info:
        fn()
    msg = str(exc_info.value).lower()
    assert 'noperm' in msg or 'no permissions' in msg, f'Expected NOPERM, got: {exc_info.value!r}'


def test_live_redis_tls_rejects_plaintext_and_default_user():
    cfg = _live_tls_env()
    from redis.exceptions import AuthenticationError, RedisError

    plaintext = publisher_mod.build_redis_client(
        f"redis://publisher:{cfg['pub_pw']}@{cfg['host']}:{cfg['port']}/0",
        require_tls=False,
    )
    with pytest.raises(RedisError):
        plaintext.ping()

    unauth = publisher_mod.build_redis_client(
        f"rediss://{cfg['host']}:{cfg['port']}/0",
        ca_cert_path=cfg['ca'],
        require_tls=True,
    )
    with pytest.raises(AuthenticationError):
        unauth.ping()


def test_live_redis_tls_acl_least_privilege_publisher_and_worker():
    cfg = _live_tls_env()
    from redis.exceptions import ResponseError
    stream = 'gateway.tasks'
    dlq = 'gateway.tasks.dlq'
    group = f'test-grp-{uuid.uuid4().hex[:8]}'
    consumer = 'worker-tls-1'

    pub = publisher_mod.build_redis_client(
        f"rediss://publisher:{cfg['pub_pw']}@{cfg['host']}:{cfg['port']}/0",
        ca_cert_path=cfg['ca'],
        require_tls=True,
    )
    wrk = worker_mod.build_redis_client(
        f"rediss://worker:{cfg['wrk_pw']}@{cfg['host']}:{cfg['port']}/0",
        ca_cert_path=cfg['ca'],
        require_tls=True,
    )

    assert pub.ping() is True
    assert wrk.ping() is True

    # Publisher can append to primary stream and DLQ.
    msg_id = pub.xadd(stream, {'event_id': str(uuid.uuid4()), 'tenant_id': 't1', 'task_id': 'k1', 'execution_id': 'e1'})
    assert msg_id
    dlq_id = pub.xadd(dlq, {'reason': 'acl-test-pub'})
    assert dlq_id

    # Publisher is denied consume/admin commands.
    _assert_noperm(lambda: pub.xreadgroup(group, 'pub', {stream: '>'}, count=1))
    _assert_noperm(lambda: pub.delete(stream))
    _assert_noperm(lambda: pub.flushall())
    _assert_noperm(lambda: pub.config_get('aclfile'))

    # Worker can create group, consume, inspect pending, autoclaim, ack, and write DLQ.
    try:
        wrk.xgroup_create(stream, group, id='0', mkstream=True)
    except ResponseError as exc:
        if 'BUSYGROUP' not in str(exc):
            raise
    entries = wrk.xreadgroup(group, consumer, {stream: '>'}, count=10)
    assert entries
    pending_info = wrk.xpending(stream, group)
    assert pending_info['pending'] >= 1
    wrk.xautoclaim(stream, group, consumer, min_idle_time=0, start_id='0-0', count=10)
    assert wrk.xack(stream, group, msg_id) == 1
    assert wrk.xadd(dlq, {'reason': 'acl-test-wrk'})

    # Worker is denied XADD on primary stream and admin commands.
    _assert_noperm(lambda: wrk.xadd(stream, {'forged': '1'}))
    _assert_noperm(lambda: wrk.delete(stream))
    _assert_noperm(lambda: wrk.flushall())
    _assert_noperm(lambda: wrk.config_get('aclfile'))
