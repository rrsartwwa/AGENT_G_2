"""P0-01 tests: JWKS HTTPS/no-redirect guards, mandatory HS256 iss/aud, Dex OIDC, Vault rotation."""
import json
import os
import sys
import time
import urllib.request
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
        if (p / 'worker' / 'task_context.py').is_file()
    ),
    Path('.'),
)


def test_jwks_url_rejects_plaintext_http_by_default(monkeypatch):
    from agent_gateway.auth import _JWKS_PROVIDER, is_auth_configured

    monkeypatch.delenv('JWT_JWKS_FILE', raising=False)
    monkeypatch.delenv('JWT_JWKS_ALLOW_HTTP', raising=False)
    monkeypatch.setenv('JWT_JWKS_URL', 'http://dex:5556/dex/keys')
    monkeypatch.setenv('JWT_ISSUER', 'http://dex:5556/dex')
    monkeypatch.setenv('JWT_AUDIENCE', 'agent-gateway-api')

    assert is_auth_configured() is False
    with pytest.raises(ValueError, match='https://'):
        _JWKS_PROVIDER._load_from_source(('url', 'http://dex:5556/dex/keys'))


def test_hs256_requires_issuer_and_audience(monkeypatch):
    from fastapi.testclient import TestClient

    from agent_gateway.auth import is_auth_configured
    from agent_gateway.main import create_app

    monkeypatch.delenv('JWT_JWKS_FILE', raising=False)
    monkeypatch.delenv('JWT_JWKS_URL', raising=False)
    monkeypatch.delenv('JWT_ISSUER', raising=False)
    monkeypatch.delenv('JWT_AUDIENCE', raising=False)
    monkeypatch.setenv('JWT_ALLOW_HS256', 'true')
    monkeypatch.setenv('JWT_SECRET', 'test-hs256-secret-at-least-32-bytes-long')

    assert is_auth_configured() is False
    client = TestClient(create_app())
    assert client.get('/health/ready').status_code == 503


def test_live_dex_oidc_discovery_and_jwks_loading(monkeypatch):
    issuer = os.getenv('DEX_ISSUER_URL')
    if not issuer:
        pytest.skip('DEX_ISSUER_URL is not set (run via docker-compose.idp-vault.yml)')

    from agent_gateway.auth import JWKSKeyProvider

    discovery_url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    discovery = None
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(discovery_url, timeout=3) as resp:
                if resp.status == 200:
                    discovery = json.loads(resp.read().decode('utf-8'))
                    break
        except Exception:
            time.sleep(0.5)
    assert discovery is not None, f'Dex discovery endpoint did not respond: {discovery_url}'
    assert discovery['issuer'] == issuer.rstrip('/')
    jwks_uri = discovery['jwks_uri']

    monkeypatch.setenv('JWT_JWKS_ALLOW_HTTP', '1')
    provider = JWKSKeyProvider()
    jwk_set, _ = provider._load_from_source(('url', jwks_uri))
    assert len(jwk_set.keys) >= 1


def _vault_write_kv2(vault_addr: str, token: str, secret_path: str, data: dict) -> None:
    req = urllib.request.Request(
        f"{vault_addr.rstrip('/')}/v1/secret/data/{secret_path.lstrip('/')}",
        data=json.dumps({'data': data}).encode('utf-8'),
        method='POST',
        headers={'X-Vault-Token': token, 'Content-Type': 'application/json'},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.status in (200, 204)


def _vault_read_kv2(vault_addr: str, token: str, secret_path: str) -> dict:
    req = urllib.request.Request(
        f"{vault_addr.rstrip('/')}/v1/secret/data/{secret_path.lstrip('/')}",
        method='GET',
        headers={'X-Vault-Token': token},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        body = json.loads(resp.read().decode('utf-8'))
    return body['data']['data']


def _generate_ed25519_pair() -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode('utf-8')
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode('utf-8')
    return priv_pem, pub_pem


def test_live_vault_kv2_ed25519_keyring_rotation_zero_downtime(monkeypatch, tmp_path):
    vault_addr = os.getenv('VAULT_ADDR')
    vault_token = os.getenv('VAULT_TOKEN')
    if not vault_addr or not vault_token:
        pytest.skip('VAULT_ADDR/VAULT_TOKEN not set (run via docker-compose.idp-vault.yml)')

    root_str = str(PKG_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    from agent_gateway.context_signer import sign_task_context
    from worker.task_context import verify_task_context

    tenant_id = str(uuid.uuid4())
    agent_id = str(uuid.uuid4())
    task_id = str(uuid.uuid4())
    exec_1 = str(uuid.uuid4())
    exec_2 = str(uuid.uuid4())

    issuer = 'agent-gateway-vault'
    audience = 'agent-worker-vault'
    monkeypatch.setenv('TASK_CONTEXT_ISSUER', issuer)
    monkeypatch.setenv('TASK_CONTEXT_AUDIENCE', audience)

    priv_1, pub_1 = _generate_ed25519_pair()
    priv_2, pub_2 = _generate_ed25519_pair()

    # Step 1: Write initial kid-1 to Vault KV v2 and sync to worker public keyring file.
    _vault_write_kv2(
        vault_addr,
        vault_token,
        'agent-gateway/task-context-signing-keyring',
        {'active_kid': 'kid-1', 'keys': {'kid-1': priv_1}},
    )
    _vault_write_kv2(
        vault_addr,
        vault_token,
        'agent-gateway/task-context-public-keys',
        {'keys': {'kid-1': pub_1}},
    )
    pub_file = tmp_path / 'public_keyring.json'
    pub_file.write_text(
        json.dumps(_vault_read_kv2(vault_addr, vault_token, 'agent-gateway/task-context-public-keys')),
        encoding='utf-8',
    )
    monkeypatch.setenv('TASK_CONTEXT_PUBLIC_KEYS_FILE', str(pub_file))

    signer_1 = _vault_read_kv2(vault_addr, vault_token, 'agent-gateway/task-context-signing-keyring')
    ctx_1 = sign_task_context(
        signer_1['keys'][signer_1['active_kid']],
        signer_1['active_kid'],
        issuer,
        audience,
        subject='vault-user',
        agent_id=agent_id,
        tenant_id=tenant_id,
        task_id=task_id,
        execution_id=exec_1,
        permissions=['tools:execute', 'tool:math.add'],
        allowed_tools=['math.add'],
        policy_version='v1',
    )
    assert verify_task_context(ctx_1, tenant_id, task_id, exec_1)['execution_id'] == exec_1

    # Step 2: Rotate active_kid to kid-2 in Vault while retaining kid-1 in public keyring (zero downtime).
    _vault_write_kv2(
        vault_addr,
        vault_token,
        'agent-gateway/task-context-signing-keyring',
        {'active_kid': 'kid-2', 'keys': {'kid-2': priv_2}},
    )
    _vault_write_kv2(
        vault_addr,
        vault_token,
        'agent-gateway/task-context-public-keys',
        {'keys': {'kid-1': pub_1, 'kid-2': pub_2}},
    )
    # Ensure mtime advances so file cache detects rotation immediately.
    time.sleep(0.05)
    pub_file.write_text(
        json.dumps(_vault_read_kv2(vault_addr, vault_token, 'agent-gateway/task-context-public-keys')),
        encoding='utf-8',
    )

    signer_2 = _vault_read_kv2(vault_addr, vault_token, 'agent-gateway/task-context-signing-keyring')
    assert signer_2['active_kid'] == 'kid-2'
    ctx_2 = sign_task_context(
        signer_2['keys'][signer_2['active_kid']],
        signer_2['active_kid'],
        issuer,
        audience,
        subject='vault-user',
        agent_id=agent_id,
        tenant_id=tenant_id,
        task_id=task_id,
        execution_id=exec_2,
        permissions=['tools:execute', 'tool:math.add'],
        allowed_tools=['math.add'],
        policy_version='v1',
    )
    # Both old (kid-1) and new (kid-2) contexts must verify cleanly.
    assert verify_task_context(ctx_1, tenant_id, task_id, exec_1)['execution_id'] == exec_1
    assert verify_task_context(ctx_2, tenant_id, task_id, exec_2)['execution_id'] == exec_2
