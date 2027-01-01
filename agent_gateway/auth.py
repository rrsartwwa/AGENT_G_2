from __future__ import annotations

import json
import os
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import jwt
from fastapi import Header, HTTPException

from .models import Identity

ALLOWED_JWKS_ALGORITHMS = ("RS256", "ES256", "EdDSA")
_DEFAULT_CACHE_TTL_SECONDS = 300.0
_DEFAULT_REFRESH_COOLDOWN_SECONDS = 5.0
_DEFAULT_HTTP_TIMEOUT_SECONDS = 5.0
_DEFAULT_STALE_GRACE_SECONDS = 600.0
MAX_JWKS_BYTES = 1_048_576
MAX_JWKS_KEYS = 64


class JWKSKeyProvider:
    """Thread-safe singleflight TTL/mtime cache for OIDC/JWKS public keys."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._source: tuple[str, str] | None = None
        self._jwk_set: jwt.PyJWKSet | None = None
        self._fetched_at: float = 0.0
        self._file_mtime_ns: int | None = None
        self._last_forced_refresh: float = 0.0

    def _current_source(self) -> tuple[str, str] | None:
        jwks_file = os.getenv("JWT_JWKS_FILE")
        if jwks_file:
            return ("file", jwks_file)
        jwks_url = os.getenv("JWT_JWKS_URL")
        if jwks_url:
            return ("url", jwks_url)
        return None

    def _ttl_seconds(self) -> float:
        try:
            return max(1.0, float(os.getenv("JWT_JWKS_CACHE_TTL_SECONDS", str(_DEFAULT_CACHE_TTL_SECONDS))))
        except ValueError:
            return _DEFAULT_CACHE_TTL_SECONDS

    def _cooldown_seconds(self) -> float:
        try:
            return max(
                0.0,
                float(os.getenv("JWT_JWKS_REFRESH_COOLDOWN_SECONDS", str(_DEFAULT_REFRESH_COOLDOWN_SECONDS))),
            )
        except ValueError:
            return _DEFAULT_REFRESH_COOLDOWN_SECONDS

    @staticmethod
    def _validate_jwks_payload(raw_bytes: bytes) -> jwt.PyJWKSet:
        if len(raw_bytes) > MAX_JWKS_BYTES:
            raise ValueError("JWKS payload exceeds maximum allowed size")
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("keys"), list) or not data["keys"]:
            raise ValueError("JWKS must contain a non-empty 'keys' list")
        if len(data["keys"]) > MAX_JWKS_KEYS:
            raise ValueError("JWKS exceeds maximum allowed key count")
        seen_kids: set[str] = set()
        for entry in data["keys"]:
            if isinstance(entry, dict) and isinstance(entry.get("kid"), str):
                kid = entry["kid"]
                if kid in seen_kids:
                    raise ValueError(f"Duplicate kid in JWKS: {kid}")
                seen_kids.add(kid)
        return jwt.PyJWKSet.from_dict(data)

    def _load_from_source(self, source: tuple[str, str]) -> tuple[jwt.PyJWKSet, int | None]:
        kind, value = source
        if kind == "file":
            path = Path(value)
            stat = path.stat()
            if stat.st_size > MAX_JWKS_BYTES:
                raise ValueError("JWKS file exceeds maximum allowed size")
            return self._validate_jwks_payload(path.read_bytes()), stat.st_mtime_ns
        if not validate_jwks_url(
            value,
            allow_http=_is_jwks_http_allowed(),
            allowed_hosts=parse_allowed_hosts(os.getenv("JWT_JWKS_ALLOWED_HOSTS")),
        ):
            raise ValueError("JWKS URL must use https:// and satisfy userinfo/allowed-hosts policy")
        timeout = float(os.getenv("JWT_JWKS_TIMEOUT_SECONDS", str(_DEFAULT_HTTP_TIMEOUT_SECONDS)))
        req = urllib.request.Request(value, headers={"Accept": "application/json"})
        with _JWKS_OPENER.open(req, timeout=timeout) as resp:
            status_code = int(getattr(resp, "status", resp.getcode()))
            if 300 <= status_code < 400:
                raise ValueError(f"JWKS endpoint redirect rejected: HTTP {status_code}")
            raw_bytes = resp.read(MAX_JWKS_BYTES + 1)
        return self._validate_jwks_payload(raw_bytes), None

    def _ensure_loaded(self, source: tuple[str, str], *, force: bool = False) -> jwt.PyJWKSet:
        with self._lock:
            now = time.monotonic()
            if self._source != source:
                self._jwk_set = None
                self._file_mtime_ns = None
                self._fetched_at = 0.0
                self._last_forced_refresh = 0.0
                self._source = source

            should_reload = self._jwk_set is None
            if not should_reload and source[0] == "file":
                try:
                    mtime_ns = Path(source[1]).stat().st_mtime_ns
                except OSError:
                    mtime_ns = None
                if mtime_ns != self._file_mtime_ns:
                    should_reload = True
            if not should_reload and (now - self._fetched_at) >= self._ttl_seconds():
                should_reload = True
            if force and not should_reload:
                if source[0] == "file" or (now - self._last_forced_refresh) >= self._cooldown_seconds():
                    should_reload = True
                    self._last_forced_refresh = now

            if should_reload:
                try:
                    jwk_set, mtime_ns = self._load_from_source(source)
                except (OSError, ValueError):
                    if (
                        self._jwk_set is not None
                        and (now - self._fetched_at) <= self._ttl_seconds() + _DEFAULT_STALE_GRACE_SECONDS
                    ):
                        return self._jwk_set
                    raise
                self._jwk_set = jwk_set
                self._file_mtime_ns = mtime_ns
                self._fetched_at = now
            assert self._jwk_set is not None
            return self._jwk_set

    def get_signing_key(self, token: str) -> tuple[Any, str]:
        source = self._current_source()
        if source is None:
            raise RuntimeError("JWKS is not configured")
        header = jwt.get_unverified_header(token)
        alg = header.get("alg")
        if alg not in ALLOWED_JWKS_ALGORITHMS:
            raise jwt.InvalidAlgorithmError(f"Unsupported algorithm: {alg}")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise jwt.InvalidTokenError("Missing key id")

        jwk_set = self._ensure_loaded(source, force=False)
        for attempt in range(2):
            for jwk in jwk_set.keys:
                if jwk.key_id == kid:
                    return jwk.key, alg
            if attempt == 0:
                jwk_set = self._ensure_loaded(source, force=True)
        raise jwt.InvalidTokenError("Unknown key id")


class _JwksNoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler: never follow 3xx responses when fetching JWKS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_JWKS_OPENER = urllib.request.build_opener(_JwksNoRedirectHandler())


def _is_jwks_http_allowed() -> bool:
    return os.getenv("JWT_JWKS_ALLOW_HTTP") == "1"


def normalize_host(raw: str) -> str | None:
    normalized = raw.strip().rstrip(".").lower()
    return normalized or None


def parse_allowed_hosts(raw: str | None) -> list[str]:
    if not raw:
        return []
    hosts: list[str] = []
    for item in raw.split(","):
        norm = normalize_host(item)
        if norm is not None:
            hosts.append(norm)
    return hosts


def validate_jwks_url(
    url: str,
    *,
    allow_http: bool,
    allowed_hosts: list[str],
) -> bool:
    if not isinstance(url, str) or not url.strip():
        return False
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.username is not None or parsed.password is not None:
        return False
    scheme_ok = parsed.scheme == "https" or (parsed.scheme == "http" and allow_http)
    if not scheme_ok or not parsed.hostname:
        return False
    host = normalize_host(parsed.hostname)
    if host is None:
        return False
    if allowed_hosts and host not in allowed_hosts:
        return False
    return True


_JWKS_PROVIDER = JWKSKeyProvider()


def is_jwks_mode() -> bool:
    return bool(os.getenv("JWT_JWKS_FILE") or os.getenv("JWT_JWKS_URL"))


def _is_hs256_allowed() -> bool:
    return os.getenv("JWT_ALLOW_HS256", "false").strip().lower() in ("true", "1")


def is_auth_configured() -> bool:
    if is_jwks_mode():
        jwks_url = os.getenv("JWT_JWKS_URL", "")
        if jwks_url and not os.getenv("JWT_JWKS_FILE"):
            if not validate_jwks_url(
                jwks_url,
                allow_http=_is_jwks_http_allowed(),
                allowed_hosts=parse_allowed_hosts(os.getenv("JWT_JWKS_ALLOWED_HOSTS")),
            ):
                return False
        return bool(os.getenv("JWT_ISSUER") and os.getenv("JWT_AUDIENCE"))
    if not _is_hs256_allowed():
        return False
    return bool(os.getenv("JWT_SECRET") and os.getenv("JWT_ISSUER") and os.getenv("JWT_AUDIENCE"))


def verify_bearer_token(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> Identity:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")

    token = authorization.removeprefix("Bearer ").strip()
    issuer = os.getenv("JWT_ISSUER")
    audience = os.getenv("JWT_AUDIENCE")

    if is_jwks_mode():
        if not issuer or not audience:
            raise HTTPException(status_code=503, detail="Authentication is not configured")
        try:
            key, alg = _JWKS_PROVIDER.get_signing_key(token)
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=[alg],
                issuer=issuer,
                audience=audience,
                options={
                    "require": ["sub", "tenant_id", "exp", "iat"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Token expired")
        except jwt.InvalidIssuerError:
            raise HTTPException(status_code=401, detail="Invalid token issuer")
        except jwt.InvalidAudienceError:
            raise HTTPException(status_code=401, detail="Invalid token audience")
        except jwt.InvalidTokenError:
            raise HTTPException(status_code=401, detail="Invalid token")
        except (OSError, ValueError, RuntimeError):
            raise HTTPException(status_code=503, detail="Authentication provider unavailable")
    else:
        if not _is_hs256_allowed():
            raise HTTPException(status_code=503, detail="Authentication is not configured")
        if not issuer or not audience:
            raise HTTPException(status_code=503, detail="Authentication is not configured")
        secret = os.getenv("JWT_SECRET")
        if not secret:
            raise HTTPException(status_code=503, detail="Authentication is not configured")
        try:
            claims = jwt.decode(
                token,
                secret,
                algorithms=["HS256"],
                issuer=issuer,
                audience=audience,
                options={
                    "require": ["sub", "tenant_id", "exp", "iat", "iss", "aud"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Token expired")
        except jwt.InvalidIssuerError:
            raise HTTPException(status_code=401, detail="Invalid token issuer")
        except jwt.InvalidAudienceError:
            raise HTTPException(status_code=401, detail="Invalid token audience")
        except jwt.InvalidTokenError:
            raise HTTPException(status_code=401, detail="Invalid token")

    tenant_id = claims["tenant_id"]
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise HTTPException(status_code=401, detail="Invalid tenant identity")

    permissions = claims.get("permissions", [])
    roles = claims.get("roles", [])
    if not isinstance(permissions, list) or not all(isinstance(v, str) for v in permissions):
        raise HTTPException(status_code=401, detail="Invalid permissions")
    if not isinstance(roles, list) or not all(isinstance(v, str) for v in roles):
        raise HTTPException(status_code=401, detail="Invalid roles")

    agent_id = claims.get("agent_id")
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise HTTPException(status_code=401, detail="Invalid agent identity")

    return Identity(
        subject=str(claims["sub"]),
        tenant_id=tenant_id,
        agent_id=agent_id,
        permissions=permissions,
        roles=roles,
    )
