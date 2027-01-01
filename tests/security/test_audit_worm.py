"""P0-04 tests: S3 Object Lock (WORM) audit exporter and tail-truncation detection."""
import hashlib
import json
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
        if (p / 'audit_exporter' / 'main.py').is_file()
    ),
    Path('.'),
)


def _import_exporter():
    root_str = str(PKG_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    if 'psycopg' not in sys.modules:
        try:
            import psycopg  # noqa: F401
        except ImportError:
            sys.modules['psycopg'] = types.ModuleType('psycopg')
    from audit_exporter import main as exporter_main

    return exporter_main


exporter = _import_exporter()


def test_worm_client_rejects_plaintext_http_by_default():
    with pytest.raises(ValueError, match='https://'):
        exporter.S3WormClient(
            endpoint='http://minio-worm:9000',
            bucket='audit-worm',
            access_key='test-access',
            secret_key='test-secret',
            allow_http=False,
        )


def test_live_worm_export_enforces_object_lock_and_detects_tail_truncation():
    endpoint = os.getenv('AUDIT_WORM_ENDPOINT')
    if not endpoint:
        pytest.skip('AUDIT_WORM_ENDPOINT is not set (run via docker-compose.worm.yml)')

    import psycopg

    admin_dsn = os.environ['RLS_ADMIN_DSN']
    tenant = str(uuid.uuid4())
    with psycopg.connect(admin_dsn) as admin:
        admin.execute('INSERT INTO tenants(id, name) VALUES (%s, %s)', (tenant, 'worm-e2e'))
        for idx in range(1, 4):
            admin.execute(
                'INSERT INTO security_audit(tenant_id, action, metadata) VALUES (%s, %s, %s::jsonb)',
                (tenant, f'worm.test.{idx}', json.dumps({'seq_hint': idx})),
            )
        admin.commit()

    client = exporter.S3WormClient(
        endpoint=endpoint,
        bucket=os.environ['AUDIT_WORM_BUCKET'],
        access_key=os.environ['AUDIT_WORM_ACCESS_KEY'],
        secret_key=os.environ['AUDIT_WORM_SECRET_KEY'],
        allow_http=os.getenv('AUDIT_WORM_ALLOW_HTTP') == '1',
    )
    client.ensure_worm_bucket()

    manifest = exporter.export_tenant_to_worm(
        tenant,
        client,
        retention_mode='COMPLIANCE',
        retention_days=1,
    )
    assert manifest is not None
    assert manifest['first_seq'] == 1
    assert manifest['last_seq'] == 3
    assert manifest['row_count'] == 3
    assert manifest['batch_version_id']

    # Verify downloaded WORM payload integrity matches anchor manifest SHA-256.
    downloaded = client.get_object(str(manifest['batch_key']))
    assert hashlib.sha256(downloaded).hexdigest() == manifest['batch_sha256']
    rows = [json.loads(line) for line in downloaded.decode('utf-8').splitlines() if line.strip()]
    assert [r['seq_no'] for r in rows] == [1, 2, 3]

    # Object Lock COMPLIANCE must reject deletion of the locked version
    # (AWS S3 returns 403 AccessDenied; MinIO returns 400 InvalidRequest: Object is WORM protected).
    with pytest.raises(exporter.WormStorageError) as exc_info:
        client.delete_object(str(manifest['batch_key']), version_id=str(manifest['batch_version_id']))
    assert exc_info.value.status_code in (400, 403)
    msg = str(exc_info.value).lower()
    assert 'worm' in msg or 'accessdenied' in msg or 'protected' in msg

    # Matching anchor verifies cleanly.
    ok, head_seq = exporter.verify_against_worm_anchor(tenant, manifest)
    assert ok is True
    assert head_seq == 3

    # Simulated tail truncation (anchor ahead of DB head) must raise AuditChainCorrupted.
    truncated_anchor = dict(manifest, last_seq=4)
    with pytest.raises(exporter.AuditChainCorrupted, match='Tail truncation'):
        exporter.verify_against_worm_anchor(tenant, truncated_anchor)

    # Simulated history rewrite (hash mismatch at anchor seq_no) must raise AuditChainCorrupted.
    rewritten_anchor = dict(manifest, head_hash='f' * 64)
    with pytest.raises(exporter.AuditChainCorrupted, match='History rewrite'):
        exporter.verify_against_worm_anchor(tenant, rewritten_anchor)


def test_resolve_ensure_bucket_tri_state_precedence():
    assert exporter.resolve_ensure_bucket(None, None) is False
    assert exporter.resolve_ensure_bucket(None, '0') is False
    assert exporter.resolve_ensure_bucket(None, 'false') is False
    assert exporter.resolve_ensure_bucket(None, '1') is True
    assert exporter.resolve_ensure_bucket(None, 'true') is True
    assert exporter.resolve_ensure_bucket(False, '1') is False
    assert exporter.resolve_ensure_bucket(True, '0') is True
    with pytest.raises(ValueError, match='AUDIT_WORM_ENSURE_BUCKET'):
        exporter.resolve_ensure_bucket(None, 'maybe')


def _make_stub_client(responses):
    client = exporter.S3WormClient(
        endpoint='https://s3.example.test',
        bucket='audit-worm',
        access_key='ak',
        secret_key='sk',
    )
    calls = []

    def fake_request(method, path, *, query_params=None, body=b'', extra_headers=None):
        calls.append((method, path, query_params))
        key = next(iter(query_params.keys())) if query_params else ''
        return responses[key]

    client._sign_and_request = fake_request
    return client, calls


def test_verify_worm_bucket_validates_object_lock_retention_and_versioning():
    ok_lock = (
        200,
        {},
        b'<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>'
        b'<Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>365</Days>'
        b'</DefaultRetention></Rule></ObjectLockConfiguration>',
    )
    ok_ver = (200, {}, b'<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>')
    client, calls = _make_stub_client({'object-lock': ok_lock, 'versioning': ok_ver})
    info = client.verify_worm_bucket(require_compliance_retention=True, min_retention_days=30)
    assert info == {
        'object_lock_enabled': True,
        'versioning_enabled': True,
        'default_retention_mode': 'COMPLIANCE',
        'default_retention_days': 365,
    }
    assert len(calls) == 2

    # Missing bucket
    c, _ = _make_stub_client({'object-lock': (404, {}, b'<Error><Code>NoSuchBucket</Code></Error>')})
    with pytest.raises(exporter.WormStorageError, match='does not exist'):
        c.verify_worm_bucket()

    # No object lock config
    c, _ = _make_stub_client({'object-lock': (404, {}, b'<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>')})
    with pytest.raises(exporter.WormStorageError, match='no object-lock configuration'):
        c.verify_worm_bucket()

    # IAM denied
    c, _ = _make_stub_client({'object-lock': (403, {}, b'<Error><Code>AccessDenied</Code></Error>')})
    with pytest.raises(exporter.WormStorageError, match='IAM denied'):
        c.verify_worm_bucket()

    # Short retention
    short_lock = (
        200,
        {},
        b'<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>'
        b'<Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>7</Days>'
        b'</DefaultRetention></Rule></ObjectLockConfiguration>',
    )
    c, _ = _make_stub_client({'object-lock': short_lock, 'versioning': ok_ver})
    with pytest.raises(exporter.WormStorageError, match='below required'):
        c.verify_worm_bucket(require_compliance_retention=True, min_retention_days=30)

    # Suspended versioning
    susp_ver = (200, {}, b'<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>')
    c, _ = _make_stub_client({'object-lock': ok_lock, 'versioning': susp_ver})
    with pytest.raises(exporter.WormStorageError, match='versioning is not Enabled'):
        c.verify_worm_bucket()
