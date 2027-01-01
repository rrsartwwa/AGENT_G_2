#!/usr/bin/env python3
"""Local MUSE AI Ed25519 key bootstrap and short-lived JWT minter.

Security invariants:
- Stores keys ONLY outside the repository and outside /tmp (default: ~/.config/agent-gateway-muse/).
- Enforces directory mode 0700 and private key mode 0600.
- Prints minted short-lived JWTs strictly to stdout; NEVER writes tokens to disk.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import stat
import sys
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
import jwt


DEFAULT_KEY_DIR = Path.home() / ".config" / "agent-gateway-muse"
DEFAULT_KID = "muse-local-k1"
DEFAULT_ISSUER = "muse-local-idp"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _write_private_key(path: Path, key: ed25519.Ed25519PrivateKey) -> None:
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, pem)
    finally:
        os.close(fd)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def ensure_keys(key_dir: Path, kid: str) -> ed25519.Ed25519PrivateKey:
    resolved = key_dir.expanduser().resolve()
    if str(resolved).startswith("/tmp"):
        raise SystemExit("Refusing to store Ed25519 keys under /tmp; use ~/.config/agent-gateway-muse")

    resolved.mkdir(parents=True, exist_ok=True)
    os.chmod(resolved, 0o700)
    public_dir = resolved / "public"
    public_dir.mkdir(parents=True, exist_ok=True)

    # Ensure default empty workspace/vault directories exist if user hasn't overridden them.
    (resolved / "workspace").mkdir(parents=True, exist_ok=True)
    (resolved / "vault").mkdir(parents=True, exist_ok=True)

    idp_priv_path = resolved / "idp_ed25519_private.pem"
    if idp_priv_path.exists():
        os.chmod(idp_priv_path, 0o600)
        idp_key = serialization.load_pem_private_key(idp_priv_path.read_bytes(), password=None)
        if not isinstance(idp_key, ed25519.Ed25519PrivateKey):
            raise SystemExit(f"Expected Ed25519 private key at {idp_priv_path}")
    else:
        idp_key = ed25519.Ed25519PrivateKey.generate()
        _write_private_key(idp_priv_path, idp_key)

    pub_raw = idp_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwks = {
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid,
                "x": _b64url(pub_raw),
            }
        ]
    }
    (public_dir / "jwks.json").write_text(json.dumps(jwks, indent=2) + "\n", encoding="utf-8")

    # Separate Ed25519 keypair for AGW-Task+JWT signed task context
    tc_priv_path = resolved / "task_context_ed25519_private.pem"
    if tc_priv_path.exists():
        os.chmod(tc_priv_path, 0o600)
        tc_key = serialization.load_pem_private_key(tc_priv_path.read_bytes(), password=None)
        if not isinstance(tc_key, ed25519.Ed25519PrivateKey):
            raise SystemExit(f"Expected Ed25519 private key at {tc_priv_path}")
    else:
        tc_key = ed25519.Ed25519PrivateKey.generate()
        _write_private_key(tc_priv_path, tc_key)

    tc_pub_pem = tc_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    (public_dir / f"{kid}.pem").write_bytes(tc_pub_pem)
    return idp_key


def mint_jwt(
    idp_key: ed25519.Ed25519PrivateKey,
    *,
    role: str,
    tenant_id: str,
    agent_id: str,
    ttl_seconds: int,
    kid: str,
    issuer: str,
) -> str:
    if not (60 <= ttl_seconds <= 3600):
        raise SystemExit("ttl_seconds must be between 60 and 3600")
    now = int(time.time())
    if role == "admin":
        aud = "agent-gateway-admin-api"
        roles = ["gateway.admin"]
        permissions = ["admin:executions:read", "admin:executions:decide", "admin:tasks:cancel"]
        sub = "muse-local-operator"
    else:
        aud = "agent-gateway-api"
        roles = ["gateway.agent"]
        permissions = ["tasks:create", "tasks:read", "tools:execute", "audit:read"]
        sub = "muse-local-agent"

    claims = {
        "iss": issuer,
        "aud": aud,
        "sub": sub,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "exp": now + ttl_seconds,
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "roles": roles,
        "permissions": permissions,
    }
    return jwt.encode(claims, idp_key, algorithm="EdDSA", headers={"kid": kid})


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bootstrap ~/.config/agent-gateway-muse Ed25519 keys and mint a short-lived JWT to stdout."
    )
    parser.add_argument("--key-dir", type=Path, default=DEFAULT_KEY_DIR)
    parser.add_argument("--role", choices=("admin", "runtime"), default="admin")
    parser.add_argument("--tenant-id", required=True, help="Tenant UUID")
    parser.add_argument("--agent-id", default=str(uuid.uuid4()), help="Agent UUID")
    parser.add_argument("--ttl", type=int, default=900, help="Token TTL in seconds (60..3600)")
    parser.add_argument("--kid", default=DEFAULT_KID)
    parser.add_argument("--issuer", default=DEFAULT_ISSUER)
    parser.add_argument("--init-only", action="store_true", help="Only initialize Ed25519 keys and jwks.json")
    args = parser.parse_args()

    # Validate UUIDs fail-closed
    uuid.UUID(args.tenant_id)
    uuid.UUID(args.agent_id)

    idp_key = ensure_keys(args.key_dir, args.kid)
    if args.init_only:
        sys.stderr.write(f"Initialized Ed25519 keys in {args.key_dir.expanduser().resolve()} (chmod 600)\n")
        return

    token = mint_jwt(
        idp_key,
        role=args.role,
        tenant_id=args.tenant_id,
        agent_id=args.agent_id,
        ttl_seconds=args.ttl,
        kid=args.kid,
        issuer=args.issuer,
    )
    # Emit token strictly to stdout; never write JWTs to disk.
    sys.stdout.write(token + "\n")


if __name__ == "__main__":
    main()
