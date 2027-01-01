"""Verification of short-lived, gateway-signed task authorization contexts."""
import hashlib
import json
import math
import os
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_PUBLIC_KEY_FILE_CACHE = {}
_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


def canonicalize_json(value):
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


def canonical_args_hash(payload):
    canonical = canonicalize_json(payload)
    encoded = json.dumps(canonical, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return 'v2:' + hashlib.sha256(encoded).hexdigest()


class InvalidTaskContext(ValueError):
    pass


class TaskContextConfigurationError(RuntimeError):
    pass


class ExpiredTaskContext(RuntimeError):
    pass


REQUIRED_CLAIMS = [
    'v',
    'iss',
    'aud',
    'sub',
    'agent_id',
    'tenant_id',
    'task_id',
    'execution_id',
    'jti',
    'iat',
    'nbf',
    'exp',
    'permissions',
    'allowed_tools',
    'policy_version',
]


def _load_public_keys_from_file(file_path, *, force=False):
    path = Path(file_path)
    try:
        mtime_ns = path.stat().st_mtime_ns
    except OSError:
        raise TaskContextConfigurationError('Task context public key file is unreadable') from None
    ttl = max(1.0, float(os.getenv('TASK_CONTEXT_KEYS_CACHE_TTL_SECONDS', '300')))
    now = time.monotonic()
    cached = _PUBLIC_KEY_FILE_CACHE.get(file_path)
    if (
        not force
        and cached is not None
        and cached[0] == mtime_ns
        and (now - cached[1]) < ttl
    ):
        return cached[2]
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError):
        raise TaskContextConfigurationError('Task context public key configuration is invalid') from None
    if isinstance(raw, dict) and isinstance(raw.get('keys'), dict):
        public_keys = raw['keys']
    elif isinstance(raw, dict):
        public_keys = raw
    else:
        raise TaskContextConfigurationError('No task context verification keys configured')
    if not public_keys:
        raise TaskContextConfigurationError('No task context verification keys configured')
    _PUBLIC_KEY_FILE_CACHE[file_path] = (mtime_ns, now, public_keys)
    return public_keys


def _get_public_keys(*, force=False):
    key_file = os.getenv('TASK_CONTEXT_PUBLIC_KEYS_FILE')
    if key_file:
        return _load_public_keys_from_file(key_file, force=force), True
    key_map = os.getenv('TASK_CONTEXT_PUBLIC_KEYS_JSON')
    if not key_map:
        raise TaskContextConfigurationError('Task context verification is not configured')
    try:
        public_keys = json.loads(key_map)
    except json.JSONDecodeError:
        raise TaskContextConfigurationError('Task context public key configuration is invalid') from None
    if not isinstance(public_keys, dict) or not public_keys:
        raise TaskContextConfigurationError('No task context verification keys configured')
    return public_keys, False


def verify_task_context(
    token,
    tenant_id,
    task_id,
    execution_id,
    *,
    expected_payload=None,
    require_args_hash=None,
):
    if not isinstance(token, str) or not token:
        raise InvalidTaskContext('Missing signed task context')

    issuer = os.getenv('TASK_CONTEXT_ISSUER')
    audience = os.getenv('TASK_CONTEXT_AUDIENCE')
    if not issuer or not audience:
        raise TaskContextConfigurationError('Task context verification is not configured')

    public_keys, is_file_backed = _get_public_keys(force=False)

    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        raise InvalidTaskContext('Malformed signed task context') from None
    if header.get('alg') != 'EdDSA':
        raise InvalidTaskContext('Unsupported task context algorithm')
    if header.get('typ') != 'AGW-Task+JWT':
        raise InvalidTaskContext('Invalid task context type')
    key_id = header.get('kid')
    if not isinstance(key_id, str) or not key_id:
        raise InvalidTaskContext('Missing task context key id')
    public_key_pem = public_keys.get(key_id)
    if not isinstance(public_key_pem, str) and is_file_backed:
        # Force one reload from disk to pick up newly staged keys without restart.
        public_keys, _ = _get_public_keys(force=True)
        public_key_pem = public_keys.get(key_id)
    if not isinstance(public_key_pem, str):
        raise InvalidTaskContext('Unknown task context key id')

    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        if not isinstance(public_key, Ed25519PublicKey):
            raise TaskContextConfigurationError('Task context key must be Ed25519')
    except (ValueError, TypeError):
        raise TaskContextConfigurationError('Task context public key configuration is invalid') from None

    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=['EdDSA'],
            issuer=issuer,
            audience=audience,
            options={'require': REQUIRED_CLAIMS, 'verify_nbf': True},
        )
    except jwt.ExpiredSignatureError:
        raise ExpiredTaskContext('Signed task context expired; keep execution pending for reissue') from None
    except InvalidTaskContext:
        raise
    except (jwt.PyJWTError, TypeError, ValueError):
        raise InvalidTaskContext('Invalid signed task context') from None

    if claims.get('v') != '1.0':
        raise InvalidTaskContext('Unsupported task context version')
    if claims.get('iss') != issuer or claims.get('aud') != audience:
        raise InvalidTaskContext('Task context issuer or audience mismatch')

    bound_ids = {
        'tenant_id': tenant_id,
        'task_id': task_id,
        'execution_id': execution_id,
    }
    if any(str(claims.get(name)) != value for name, value in bound_ids.items()):
        raise InvalidTaskContext('Task context identity mismatch')

    for name in ('sub', 'agent_id', 'jti', 'policy_version'):
        if not isinstance(claims.get(name), str) or not claims[name].strip():
            raise InvalidTaskContext('Invalid task context claim')

    for name in ('permissions', 'allowed_tools'):
        value = claims.get(name)
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise InvalidTaskContext('Invalid task context authorization claims')

    issued_at = claims['iat']
    expires_at = claims['exp']
    if not all(isinstance(value, int) for value in (issued_at, claims.get('nbf'), expires_at)):
        raise InvalidTaskContext('Invalid task context lifetime')
    try:
        max_lifetime = int(os.getenv('TASK_CONTEXT_MAX_LIFETIME_SECONDS', '900'))
    except ValueError:
        raise TaskContextConfigurationError('Task context maximum lifetime is invalid') from None
    if max_lifetime <= 0:
        raise TaskContextConfigurationError('Task context maximum lifetime must be positive')
    if expires_at <= issued_at or expires_at - issued_at > max_lifetime:
        raise InvalidTaskContext('Task context lifetime exceeds policy')

    if expected_payload is not None:
        must_have_hash = (
            require_args_hash
            if require_args_hash is not None
            else os.getenv('REQUIRE_ARGS_HASH', 'false').strip().lower() in ('1', 'true')
        )
        token_args_hash = claims.get('args_hash')
        if token_args_hash is not None:
            if not isinstance(token_args_hash, str) or token_args_hash != canonical_args_hash(expected_payload):
                raise InvalidTaskContext('Task context args_hash mismatch')
        elif must_have_hash:
            raise InvalidTaskContext('Missing required args_hash claim')

    return claims
