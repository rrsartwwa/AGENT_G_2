import json
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from agent_gateway.auth import _JWKS_PROVIDER
from agent_gateway.main import create_app


def _rsa_jwk_pair(kid: str):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return priv, jwk


def _ed_jwk_pair(kid: str):
    priv = Ed25519PrivateKey.generate()
    jwk = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "EdDSA"})
    return priv, jwk


def _sign(priv, *, alg: str, kid: str, iss="https://idp.example", aud="agent-gateway-api", expired=False):
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": "oidc-user-1",
            "tenant_id": "tenant-jwks",
            "agent_id": "agent-jwks",
            "permissions": ["tools:execute"],
            "roles": [],
            "iss": iss,
            "aud": aud,
            "iat": now,
            "exp": now - timedelta(minutes=1) if expired else now + timedelta(minutes=5),
        },
        priv,
        algorithm=alg,
        headers={"kid": kid},
    )


@pytest.fixture
def jwks_env(monkeypatch, tmp_path):
    jwks_path = tmp_path / "jwks.json"
    rsa_priv, rsa_jwk = _rsa_jwk_pair("rsa-1")
    jwks_path.write_text(json.dumps({"keys": [rsa_jwk]}), encoding="utf-8")

    monkeypatch.delenv("GATEWAY_DATABASE_URL", raising=False)
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.setenv("JWT_JWKS_FILE", str(jwks_path))
    monkeypatch.setenv("JWT_ISSUER", "https://idp.example")
    monkeypatch.setenv("JWT_AUDIENCE", "agent-gateway-api")
    _JWKS_PROVIDER._source = None
    _JWKS_PROVIDER._jwk_set = None
    return jwks_path, rsa_priv, rsa_jwk


def test_jwks_rs256_valid_and_ready_without_jwt_secret(jwks_env):
    _, rsa_priv, _ = jwks_env
    client = TestClient(create_app())

    assert client.get("/health/ready").status_code == 200
    tok = _sign(rsa_priv, alg="RS256", kid="rsa-1")
    resp = client.post(
        "/tasks",
        headers={"Authorization": f"Bearer {tok}"},
        json={"agent_id": "agent-jwks", "name": "oidc task"},
    )
    assert resp.status_code == 201


def test_jwks_rejects_expired_wrong_iss_aud_and_hs256(jwks_env):
    _, rsa_priv, _ = jwks_env
    client = TestClient(create_app())

    bad_tokens = [
        _sign(rsa_priv, alg="RS256", kid="rsa-1", expired=True),
        _sign(rsa_priv, alg="RS256", kid="rsa-1", iss="https://evil.example"),
        _sign(rsa_priv, alg="RS256", kid="rsa-1", aud="wrong-audience"),
        jwt.encode(
            {
                "sub": "attacker",
                "tenant_id": "tenant-jwks",
                "agent_id": "agent-jwks",
                "iss": "https://idp.example",
                "aud": "agent-gateway-api",
                "iat": datetime.now(timezone.utc),
                "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            },
            "symmetric-secret-at-least-32-bytes-long",
            algorithm="HS256",
            headers={"kid": "rsa-1"},
        ),
    ]
    for tok in bad_tokens:
        resp = client.post(
            "/tasks",
            headers={"Authorization": f"Bearer {tok}"},
            json={"agent_id": "agent-jwks", "name": "bad"},
        )
        assert resp.status_code == 401


def test_jwks_hot_reloads_on_unknown_kid_and_supports_eddsa(jwks_env):
    jwks_path, rsa_priv, rsa_jwk = jwks_env
    client = TestClient(create_app())

    # Prime cache with rsa-1 only.
    tok_old = _sign(rsa_priv, alg="RS256", kid="rsa-1")
    assert client.post(
        "/tasks",
        headers={"Authorization": f"Bearer {tok_old}"},
        json={"agent_id": "agent-jwks", "name": "before-rotation"},
    ).status_code == 201

    # Rotate by adding EdDSA key ed-2 to JWKS file without restarting app.
    ed_priv, ed_jwk = _ed_jwk_pair("ed-2")
    jwks_path.write_text(json.dumps({"keys": [rsa_jwk, ed_jwk]}), encoding="utf-8")

    tok_new = _sign(ed_priv, alg="EdDSA", kid="ed-2")
    assert client.post(
        "/tasks",
        headers={"Authorization": f"Bearer {tok_new}"},
        json={"agent_id": "agent-jwks", "name": "after-rotation"},
    ).status_code == 201

    # Unknown kid still fails closed with 401.
    tok_unknown = _sign(ed_priv, alg="EdDSA", kid="missing-kid")
    assert client.post(
        "/tasks",
        headers={"Authorization": f"Bearer {tok_unknown}"},
        json={"agent_id": "agent-jwks", "name": "unknown-kid"},
    ).status_code == 401


def test_jwks_requires_issuer_and_audience(jwks_env, monkeypatch):
    monkeypatch.delenv("JWT_AUDIENCE")
    client = TestClient(create_app())
    assert client.get("/health/ready").status_code == 503


def test_hs256_rejected_when_allow_hs256_unset(monkeypatch):
    monkeypatch.delenv("GATEWAY_DATABASE_URL", raising=False)
    monkeypatch.delenv("JWT_JWKS_FILE", raising=False)
    monkeypatch.delenv("JWT_JWKS_URL", raising=False)
    monkeypatch.delenv("JWT_ALLOW_HS256", raising=False)
    monkeypatch.setenv("JWT_SECRET", "symmetric-secret-at-least-32-bytes-long")
    monkeypatch.setenv("JWT_ISSUER", "https://idp.example")
    monkeypatch.setenv("JWT_AUDIENCE", "agent-gateway-api")
    _JWKS_PROVIDER._source = None
    _JWKS_PROVIDER._jwk_set = None

    now = datetime.now(timezone.utc)
    hs256_token = jwt.encode(
        {
            "sub": "dev-user",
            "tenant_id": "tenant-hs256",
            "agent_id": "agent-hs256",
            "permissions": ["tools:execute"],
            "roles": [],
            "iss": "https://idp.example",
            "aud": "agent-gateway-api",
            "iat": now,
            "exp": now + timedelta(minutes=5),
        },
        "symmetric-secret-at-least-32-bytes-long",
        algorithm="HS256",
    )

    client = TestClient(create_app())
    assert client.get("/health/ready").status_code == 503
    resp = client.post(
        "/tasks",
        headers={"Authorization": f"Bearer {hs256_token}"},
        json={"agent_id": "agent-hs256", "name": "should-fail-closed"},
    )
    assert resp.status_code == 503
