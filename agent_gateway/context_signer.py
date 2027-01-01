"""Gateway issuer and keyring loader for short-lived task authorization contexts."""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
import uuid
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_SIGNING_KEYRING_CACHE: dict[str, tuple[int, str, dict[str, str]]] = {}
_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


def canonicalize_json(value: Any) -> Any:
    """Canonicalize JSON to match Rust serde_json key ordering and integer-valued float normalization."""
    if isinstance(value, dict):
        return {k: canonicalize_json(value[k]) for k in sorted(value.keys())}
    if isinstance(value, list):
        return [canonicalize_json(item) for item in value]
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer() and _I64_MIN <= value <= _I64_MAX:
            return int(value)
        return value
    return value


def canonical_args_hash(payload: Any) -> str:
    canonical = canonicalize_json(payload)
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "v2:" + hashlib.sha256(encoded).hexdigest()


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate a PEM-encoded (private_pem, public_pem) Ed25519 key pair."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return private_pem, public_pem


def load_signing_key() -> tuple[str, str]:
    """Return (active_kid, private_key_pem) from file-backed keyring or env vars."""
    keyring_file = os.getenv("TASK_CONTEXT_SIGNING_KEYRING_FILE")
    if keyring_file:
        path = Path(keyring_file)
        mtime_ns = path.stat().st_mtime_ns
        cached = _SIGNING_KEYRING_CACHE.get(keyring_file)
        if cached is not None and cached[0] == mtime_ns:
            _, active_kid, keys = cached
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise RuntimeError("Task context signing keyring must be a JSON object")
            active_kid = data.get("active_kid")
            keys = data.get("keys")
            if not isinstance(active_kid, str) or not active_kid.strip():
                raise RuntimeError("Task context signing keyring missing active_kid")
            if not isinstance(keys, dict) or active_kid not in keys:
                raise RuntimeError("Task context signing keyring missing active key entry")
            _SIGNING_KEYRING_CACHE[keyring_file] = (mtime_ns, active_kid, keys)
        pem = keys[active_kid]
        if not isinstance(pem, str) or not pem.strip():
            raise RuntimeError("Active task context signing key is invalid")
        pem = pem.replace("\\n", "\n")
    else:
        active_kid = os.getenv("TASK_CONTEXT_KEY_ID", "")
        pem = os.getenv("TASK_CONTEXT_PRIVATE_KEY_PEM", "").replace("\\n", "\n")
        if not active_kid.strip() or not pem.strip():
            raise RuntimeError("Gateway task context signing key is not configured")

    try:
        loaded = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (TypeError, ValueError):
        raise RuntimeError("Task context signing key is not a valid PEM private key") from None
    if not isinstance(loaded, Ed25519PrivateKey):
        raise RuntimeError("Task context signing key must be Ed25519")
    return active_kid, pem


def sign_task_context(
    private_key_pem: str,
    key_id: str,
    issuer: str,
    audience: str,
    *,
    subject: str,
    agent_id: str,
    tenant_id: str,
    task_id: str,
    execution_id: str,
    permissions: list[str],
    allowed_tools: list[str],
    policy_version: str,
    args_hash: str | None = None,
    lifetime_seconds: int = 300,
    now: int | None = None,
) -> str:
    agent_id = str(uuid.UUID(str(agent_id)))
    if not all(isinstance(value, str) and value.strip() for value in (
        key_id, issuer, audience, subject, agent_id, policy_version
    )):
        raise ValueError("Task context identity fields are required")
    if not 0 < lifetime_seconds <= 900:
        raise ValueError("Task context lifetime must be between 1 and 900 seconds")
    if not all(isinstance(items, list) and all(isinstance(item, str) and item for item in items)
               for items in (permissions, allowed_tools)):
        raise ValueError("Task context permissions and tools must be string lists")

    issued_at = int(time.time()) if now is None else int(now)
    claims = {
        "v": "1.0",
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "agent_id": str(uuid.UUID(str(agent_id))),
        "tenant_id": str(uuid.UUID(str(tenant_id))),
        "task_id": str(uuid.UUID(str(task_id))),
        "execution_id": str(uuid.UUID(str(execution_id))),
        "jti": str(uuid.uuid4()),
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + lifetime_seconds,
        "permissions": permissions,
        "allowed_tools": allowed_tools,
        "policy_version": policy_version,
    }
    if args_hash is not None:
        claims["args_hash"] = args_hash
    return jwt.encode(
        claims,
        private_key_pem,
        algorithm="EdDSA",
        headers={"kid": key_id, "typ": "AGW-Task+JWT"},
    )
