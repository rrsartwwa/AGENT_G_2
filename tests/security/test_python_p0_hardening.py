"""Unit tests verifying Python reference P0 hardening parity (PY-01..PY-04)."""
from __future__ import annotations

import http.client
import os
import time
import uuid
from unittest.mock import MagicMock, patch

import jwt
import pytest
from fastapi.testclient import TestClient

from agent_gateway import auth
from agent_gateway.context_signer import (
    canonical_args_hash,
    generate_ed25519_keypair,
    sign_task_context,
)
from agent_gateway.main import (
    ADMIN_JWT_AUDIENCE,
    RUNTIME_JWT_AUDIENCE,
    create_app,
)
from worker.task_context import (
    InvalidTaskContext,
    canonical_args_hash as worker_canonical_args_hash,
    verify_task_context,
)


def _import_worker_module():
    """Import worker.main without leaking DATABASE_URL/REDIS_URL into os.environ."""
    saved = {key: os.environ.get(key) for key in ("DATABASE_URL", "REDIS_URL")}
    os.environ.setdefault("DATABASE_URL", "postgresql://unused:unused@127.0.0.1:5432/gateway")
    os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:6379/0")
    try:
        from worker import main as mod

        return mod
    finally:
        for key, original in saved.items():
            if original is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = original


worker_main = _import_worker_module()


def _hs256_token(secret: str, *, iss: str, aud: str, nbf: int | None = None, roles=None) -> str:
    now = int(time.time())
    claims = {
        "sub": "user-1",
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "permissions": ["tool:math.add"],
        "roles": roles or [],
        "iss": iss,
        "aud": aud,
        "iat": now,
        "exp": now + 300,
    }
    if nbf is not None:
        claims["nbf"] = nbf
    return jwt.encode(claims, secret, algorithm="HS256")


# --- PY-01: runtime/admin mode split ---


def test_py01_runtime_mode_rejects_admin_env_and_hides_admin_routes(monkeypatch):
    monkeypatch.setenv("GATEWAY_MODE", "runtime")
    monkeypatch.setenv("JWT_ALLOW_HS256", "true")
    monkeypatch.setenv("JWT_SECRET", "s" * 32)
    monkeypatch.setenv("JWT_ISSUER", "test-iss")
    monkeypatch.setenv("JWT_AUDIENCE", RUNTIME_JWT_AUDIENCE)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("GATEWAY_DATABASE_URL", raising=False)
    monkeypatch.delenv("GATEWAY_ADMIN_DATABASE_URL", raising=False)

    monkeypatch.setenv("GATEWAY_ADMIN_DATABASE_URL", "postgresql://unused/db")
    with pytest.raises(RuntimeError, match="GATEWAY_ADMIN_DATABASE_URL"):
        create_app()
    monkeypatch.delenv("GATEWAY_ADMIN_DATABASE_URL")

    monkeypatch.setenv("JWT_AUDIENCE", ADMIN_JWT_AUDIENCE)
    with pytest.raises(RuntimeError, match="admin JWT_AUDIENCE"):
        create_app()
    monkeypatch.setenv("JWT_AUDIENCE", RUNTIME_JWT_AUDIENCE)

    client = TestClient(create_app())
    tok = _hs256_token("s" * 32, iss="test-iss", aud=RUNTIME_JWT_AUDIENCE, roles=["gateway.admin"])
    tid = str(uuid.uuid4())
    eid = str(uuid.uuid4())
    assert client.post(
        f"/admin/tasks/{tid}/cancel",
        headers={"Authorization": f"Bearer {tok}"},
    ).status_code == 404
    assert client.post(
        f"/admin/tasks/{tid}/executions/{eid}/resolve",
        json={"outcome": "FAILED"},
        headers={"Authorization": f"Bearer {tok}"},
    ).status_code == 404
    assert client.post(
        "/tasks",
        json={"agent_id": "agent-a", "name": "ok"},
        headers={"Authorization": f"Bearer {tok}"},
    ).status_code == 201


def test_py01_admin_mode_rejects_runtime_env_and_hides_runtime_routes(monkeypatch):
    monkeypatch.setenv("GATEWAY_MODE", "admin")
    monkeypatch.setenv("JWT_ALLOW_HS256", "true")
    monkeypatch.setenv("JWT_SECRET", "s" * 32)
    monkeypatch.setenv("JWT_ISSUER", "test-iss")
    monkeypatch.setenv("JWT_AUDIENCE", ADMIN_JWT_AUDIENCE)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.delenv("GATEWAY_DATABASE_URL", raising=False)
    monkeypatch.delenv("TASK_CONTEXT_PRIVATE_KEY_PEM", raising=False)
    monkeypatch.delenv("TASK_CONTEXT_SIGNING_KEYRING_FILE", raising=False)
    monkeypatch.delenv("TASK_CONTEXT_KEY_ID", raising=False)

    monkeypatch.setenv("GATEWAY_DATABASE_URL", "postgresql://unused/db")
    with pytest.raises(RuntimeError, match="GATEWAY_DATABASE_URL"):
        create_app()
    monkeypatch.delenv("GATEWAY_DATABASE_URL")

    monkeypatch.setenv("TASK_CONTEXT_PRIVATE_KEY_PEM", "dummy")
    with pytest.raises(RuntimeError, match="TASK_CONTEXT_PRIVATE_KEY_PEM"):
        create_app()
    monkeypatch.delenv("TASK_CONTEXT_PRIVATE_KEY_PEM")

    monkeypatch.setenv("JWT_AUDIENCE", RUNTIME_JWT_AUDIENCE)
    with pytest.raises(RuntimeError, match=ADMIN_JWT_AUDIENCE):
        create_app()
    monkeypatch.setenv("JWT_AUDIENCE", ADMIN_JWT_AUDIENCE)

    client = TestClient(create_app())
    tok = _hs256_token("s" * 32, iss="test-iss", aud=ADMIN_JWT_AUDIENCE, roles=["gateway.admin"])
    assert client.post(
        "/tasks",
        json={"agent_id": "agent-a", "name": "blocked"},
        headers={"Authorization": f"Bearer {tok}"},
    ).status_code == 404
    assert client.get(
        "/audit",
        headers={"Authorization": f"Bearer {tok}"},
    ).status_code == 404


def test_py01_invalid_gateway_mode_rejected(monkeypatch):
    monkeypatch.setenv("GATEWAY_MODE", "bogus")
    with pytest.raises(ValueError, match="GATEWAY_MODE"):
        create_app()


# --- PY-02: args_hash signing & verification parity ---


def test_py02_args_hash_signing_verification_and_tamper_detection(monkeypatch):
    priv_pem, pub_pem = generate_ed25519_keypair()
    monkeypatch.setenv("TASK_CONTEXT_ISSUER", "agent-gateway")
    monkeypatch.setenv("TASK_CONTEXT_AUDIENCE", "agent-worker")
    monkeypatch.setenv("TASK_CONTEXT_PUBLIC_KEYS_JSON", f'{{"k1": {__import__("json").dumps(pub_pem)}}}')
    monkeypatch.delenv("TASK_CONTEXT_PUBLIC_KEYS_FILE", raising=False)
    monkeypatch.delenv("REQUIRE_ARGS_HASH", raising=False)

    tenant_id = str(uuid.uuid4())
    agent_id = str(uuid.uuid4())
    task_id = str(uuid.uuid4())
    exec_id = str(uuid.uuid4())
    payload = {"action": "add", "arguments": {"b": 2.0, "a": 1, "nested": {"z": 10.0, "a": "żółć"}}}
    equivalent = {"arguments": {"a": 1.0, "b": 2, "nested": {"a": "żółć", "z": 10}}, "action": "add"}
    tampered = {"action": "add", "arguments": {"a": 999, "b": 2}}

    h = canonical_args_hash(payload)
    assert h.startswith("v2:")
    assert h == worker_canonical_args_hash(equivalent)

    tok_with = sign_task_context(
        priv_pem,
        "k1",
        "agent-gateway",
        "agent-worker",
        subject="u1",
        agent_id=agent_id,
        tenant_id=tenant_id,
        task_id=task_id,
        execution_id=exec_id,
        permissions=["tools:execute", "tool:math.add"],
        allowed_tools=["math.add"],
        policy_version="v1",
        args_hash=h,
    )
    claims = verify_task_context(tok_with, tenant_id, task_id, exec_id, expected_payload=equivalent)
    assert claims["args_hash"] == h

    with pytest.raises(InvalidTaskContext, match="args_hash mismatch"):
        verify_task_context(tok_with, tenant_id, task_id, exec_id, expected_payload=tampered)

    tok_without = sign_task_context(
        priv_pem,
        "k1",
        "agent-gateway",
        "agent-worker",
        subject="u1",
        agent_id=agent_id,
        tenant_id=tenant_id,
        task_id=task_id,
        execution_id=exec_id,
        permissions=["tools:execute", "tool:math.add"],
        allowed_tools=["math.add"],
        policy_version="v1",
    )
    assert verify_task_context(
        tok_without, tenant_id, task_id, exec_id, expected_payload=payload, require_args_hash=False
    )
    with pytest.raises(InvalidTaskContext, match="Missing required args_hash"):
        verify_task_context(
            tok_without, tenant_id, task_id, exec_id, expected_payload=payload, require_args_hash=True
        )


# --- PY-03: JWT_JWKS_ALLOWED_HOSTS + verify_nbf ---


def test_py03_jwks_allowed_hosts_and_userinfo():
    allowed = auth.parse_allowed_hosts(" , IDP.Example.COM. , other.internal ")
    assert allowed == ["idp.example.com", "other.internal"]
    assert auth.validate_jwks_url(
        "https://idp.example.com./.well-known/jwks.json",
        allow_http=False,
        allowed_hosts=allowed,
    )
    assert not auth.validate_jwks_url(
        "https://evil.example.com/.well-known/jwks.json",
        allow_http=False,
        allowed_hosts=allowed,
    )
    assert not auth.validate_jwks_url(
        "https://user:pass@idp.example.com/.well-known/jwks.json",
        allow_http=False,
        allowed_hosts=allowed,
    )
    assert not auth.validate_jwks_url(
        "http://idp.example.com/.well-known/jwks.json",
        allow_http=False,
        allowed_hosts=allowed,
    )


def test_py03_verify_nbf_rejects_future_token(monkeypatch):
    monkeypatch.setenv("GATEWAY_MODE", "runtime")
    monkeypatch.setenv("JWT_ALLOW_HS256", "true")
    monkeypatch.setenv("JWT_SECRET", "s" * 32)
    monkeypatch.setenv("JWT_ISSUER", "test-iss")
    monkeypatch.setenv("JWT_AUDIENCE", RUNTIME_JWT_AUDIENCE)
    monkeypatch.delenv("GATEWAY_ADMIN_DATABASE_URL", raising=False)
    monkeypatch.delenv("GATEWAY_DATABASE_URL", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    client = TestClient(create_app())

    future_tok = _hs256_token(
        "s" * 32,
        iss="test-iss",
        aud=RUNTIME_JWT_AUDIENCE,
        nbf=int(time.time()) + 600,
    )
    resp = client.get("/tasks/" + str(uuid.uuid4()), headers={"Authorization": f"Bearer {future_tok}"})
    assert resp.status_code == 401


# --- PY-04: external.webhook SSRF + 1xx + no unbounded resp.read() ---


def test_py04_webhook_blocks_cgnat_nat64_6to4_and_userinfo(monkeypatch):
    for ip in ("100.64.0.1", "64:ff9b::a00:1", "64:ff9b:1::1", "2002:a00:1::1"):
        assert worker_main._is_disallowed_ip(ip), f"{ip} must be disallowed"
    assert not worker_main._is_disallowed_ip("93.184.216.34")

    monkeypatch.setenv("EXTERNAL_WEBHOOK_ALLOWED_HOSTS", "hook.example.com.")
    with pytest.raises(worker_main.InvalidToolArguments, match="userinfo"):
        worker_main.resolve_and_pin_webhook_target("https://user:pass@hook.example.com/hook")


def test_py04_webhook_rejects_1xx_and_closes_without_full_read():
    target = worker_main.PinnedWebhookTarget(
        url="https://hook.example.com/hook",
        scheme="https",
        hostname="hook.example.com",
        port=443,
        path_and_query="/hook",
        pinned_ip="93.184.216.34",
        host_header="hook.example.com",
    )
    fake_resp = MagicMock(spec=http.client.HTTPResponse)
    fake_resp.status = 100
    fake_conn = MagicMock()
    fake_conn.getresponse.return_value = fake_resp

    with patch.object(worker_main, "_PinnedHTTPSConnection", return_value=fake_conn):
        with pytest.raises(worker_main.ExternalClientError, match="100"):
            worker_main.execute_tool(
                "external.webhook",
                (target, b"{}"),
                tenant_id="t1",
                execution_id="e1",
                fencing_token=1,
            )
    fake_resp.read.assert_not_called()
    fake_resp.close.assert_called_once()
