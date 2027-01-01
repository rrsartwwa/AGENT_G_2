#!/usr/bin/env python3
"""Permanent, zero-dependency Operator UI server for Agent Gateway (ops-admin).

Security properties:
- Zero hardcoded secrets, zero token minting, zero disk writes (readOnlyRootFilesystem-safe).
- Strict regex route allowlist for Admin and optional Runtime upstreams.
- Rejects path traversal, control characters, and HTTP 3xx redirects from upstreams.
- Enforces strict CSP (no unsafe-inline), X-Frame-Options: DENY, nosniff, no-store.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional, Tuple

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_REQUEST_BODY_BYTES = 64 * 1024  # 64 KiB
MAX_RESPONSE_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
UPSTREAM_TIMEOUT_SECONDS = 10.0

UUID_RE = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

# Strict allowlist: (HTTP method, compiled path regex without query string)
ADMIN_ALLOWED_ROUTES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"^/health/live$")),
    ("GET", re.compile(r"^/health/ready$")),
    ("GET", re.compile(r"^/admin/executions$")),
    ("POST", re.compile(rf"^/admin/tasks/{UUID_RE}/cancel$")),
    ("POST", re.compile(rf"^/admin/tasks/{UUID_RE}/executions/{UUID_RE}/approve$")),
    ("POST", re.compile(rf"^/admin/tasks/{UUID_RE}/executions/{UUID_RE}/reject$")),
    ("POST", re.compile(rf"^/admin/tasks/{UUID_RE}/executions/{UUID_RE}/resolve$")),
)

ADMIN_QUEUE_ALLOWED_STATUSES = ("AWAITING_APPROVAL", "OUTCOME_UNKNOWN")
MAX_PREVIEW_BYTES = 1024
REDACTED_KEY_FRAGMENTS = ("token", "secret", "password", "authorization", "api_key")
SECRET_VALUE_PATTERNS = (
    re.compile(r"bearer\s+\S+", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9_\-]+"),
    re.compile(r"ghp_[A-Za-z0-9_]+"),
    re.compile(r"-----BEGIN"),
)


def _redact_string_value(val: str) -> str:
    for pat in SECRET_VALUE_PATTERNS:
        if pat.search(val):
            return "[REDACTED]"
    return val


def _redact_obj(obj: object) -> object:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            k_lower = str(k).lower()
            if any(frag in k_lower for frag in REDACTED_KEY_FRAGMENTS):
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact_obj(v)
        return out
    if isinstance(obj, list):
        return [_redact_obj(item) for item in obj]
    if isinstance(obj, str):
        return _redact_string_value(obj)
    return obj


def sanitize_payload_preview(raw: object) -> Optional[str]:
    """Two-stage secret redaction (keys + value patterns) and UTF-8 safe <=1 KiB cap."""
    if raw is None:
        return None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
            redacted = json.dumps(_redact_obj(parsed), ensure_ascii=False, separators=(",", ":"))
        except (ValueError, TypeError):
            redacted = _redact_string_value(text)
            for pat in SECRET_VALUE_PATTERNS:
                redacted = pat.sub("[REDACTED]", redacted)
    else:
        redacted = json.dumps(_redact_obj(raw), ensure_ascii=False, separators=(",", ":"))

    cleaned = "".join(ch for ch in redacted if ch >= " " and ch != "\x7f")
    out_chars = []
    byte_len = 0
    for ch in cleaned:
        ch_len = len(ch.encode("utf-8"))
        if byte_len + ch_len > MAX_PREVIEW_BYTES:
            break
        out_chars.append(ch)
        byte_len += ch_len
    result = "".join(out_chars).strip()
    return result or None

RUNTIME_ALLOWED_ROUTES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"^/health/live$")),
    ("GET", re.compile(r"^/health/ready$")),
    ("GET", re.compile(rf"^/tasks/{UUID_RE}$")),
    ("GET", re.compile(rf"^/tasks/{UUID_RE}/executions/{UUID_RE}$")),
    ("GET", re.compile(r"^/audit$")),
)

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed on upstream 3xx redirects to prevent SSRF/redirect abuse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Upstream redirect blocked",
            headers,
            fp,
        )


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def validate_upstream_url(raw: str, name: str) -> str:
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{name} must be a valid http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ValueError(f"{name} must not embed credentials")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(f"{name} must be an origin without path/query/fragment")
    return cleaned


def is_safe_subpath(subpath: str) -> bool:
    if not subpath.startswith("/"):
        return False
    if ".." in subpath or "//" in subpath or "\\" in subpath or "@" in subpath:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in subpath):
        return False
    return True


def is_route_allowed(
    method: str,
    subpath: str,
    allowlist: Tuple[Tuple[str, re.Pattern[str]], ...],
) -> bool:
    if not is_safe_subpath(subpath):
        return False
    for allowed_method, pattern in allowlist:
        if method == allowed_method and pattern.match(subpath):
            return True
    return False


class OpsUIConfig:
    def __init__(
        self,
        admin_upstream: str,
        runtime_upstream: str = "",
        bind_host: str = "127.0.0.1",
        port: int = 8080,
    ) -> None:
        self.admin_upstream = validate_upstream_url(
            admin_upstream, "OPS_UI_ADMIN_UPSTREAM"
        )
        if not self.admin_upstream:
            raise ValueError("OPS_UI_ADMIN_UPSTREAM is required")
        self.runtime_upstream = validate_upstream_url(
            runtime_upstream, "OPS_UI_RUNTIME_UPSTREAM"
        )
        self.bind_host = bind_host
        self.port = port


def make_handler(config: OpsUIConfig):
    class OpsUIHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            # Never log Authorization headers or query secrets; log method/path/status only.
            sys.stderr.write(
                f"[ops-ui] {self.command} {self.path.split('?', 1)[0]} -> {args[1] if len(args) > 1 else '-'}\n"
            )

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str = "application/json; charset=utf-8",
        ) -> None:
            self.send_response(status)
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_json(self, status: int, payload: dict) -> None:
            self._send_bytes(status, json.dumps(payload).encode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

        def do_PATCH(self) -> None:  # noqa: N802
            self._send_json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method_not_allowed"})

        def _dispatch(self, method: str) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if method == "GET" and path == "/health/live":
                self._send_json(HTTPStatus.OK, {"status": "alive"})
                return
            if method == "GET" and path == "/health/ready":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ready",
                        "runtime_proxy_enabled": bool(config.runtime_upstream),
                    },
                )
                return

            if method == "GET" and path in STATIC_FILES:
                filename, content_type = STATIC_FILES[path]
                file_path = STATIC_DIR / filename
                if not file_path.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "asset_not_found"})
                    return
                self._send_bytes(HTTPStatus.OK, file_path.read_bytes(), content_type)
                return

            if path.startswith("/api/admin/"):
                subpath = "/" + path[len("/api/admin/") :]
                self._proxy(
                    method=method,
                    upstream=config.admin_upstream,
                    subpath=subpath,
                    query=parsed.query,
                    allowlist=ADMIN_ALLOWED_ROUTES,
                )
                return

            if path.startswith("/api/runtime/"):
                if not config.runtime_upstream:
                    self._send_json(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        {"error": "runtime_upstream_disabled"},
                    )
                    return
                subpath = "/" + path[len("/api/runtime/") :]
                self._proxy(
                    method=method,
                    upstream=config.runtime_upstream,
                    subpath=subpath,
                    query=parsed.query,
                    allowlist=RUNTIME_ALLOWED_ROUTES,
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def _proxy(
            self,
            *,
            method: str,
            upstream: str,
            subpath: str,
            query: str,
            allowlist: Tuple[Tuple[str, re.Pattern[str]], ...],
        ) -> None:
            if not is_route_allowed(method, subpath, allowlist):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "route_not_allowed"},
                )
                return

            body: Optional[bytes] = None
            if method == "POST":
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    content_len = int(raw_len)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                    return
                if content_len < 0 or content_len > MAX_REQUEST_BODY_BYTES:
                    self._send_json(
                        HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                        {"error": "payload_too_large"},
                    )
                    return
                body = self.rfile.read(content_len) if content_len > 0 else b""

            target_url = f"{upstream}{subpath}"
            if method == "GET" and subpath == "/admin/executions" and query:
                qs = urllib.parse.parse_qs(query, keep_blank_values=True)
                safe_params = {}
                for key, values in qs.items():
                    if key not in ("status", "limit") or len(values) != 1:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "invalid_query_param", "param": key},
                        )
                        return
                    val = values[0]
                    if key == "status":
                        if val not in ADMIN_QUEUE_ALLOWED_STATUSES:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"error": "invalid_status", "allowed": list(ADMIN_QUEUE_ALLOWED_STATUSES)},
                            )
                            return
                        safe_params["status"] = val
                    elif key == "limit":
                        if not val.isdigit():
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"error": "invalid_limit", "range": "1..100"},
                            )
                            return
                        limit_num = int(val)
                        if limit_num < 1 or limit_num > 100:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"error": "invalid_limit", "range": "1..100"},
                            )
                            return
                        safe_params["limit"] = str(limit_num)
                if safe_params:
                    target_url = f"{target_url}?{urllib.parse.urlencode(safe_params)}"
            elif query and method == "GET" and subpath == "/audit":
                # Only allow safe integer pagination params on /audit
                qs = urllib.parse.parse_qs(query, strict_parsing=False)
                safe_params = {}
                for key in ("after_seq", "limit"):
                    if key in qs and qs[key] and qs[key][0].isdigit():
                        safe_params[key] = qs[key][0]
                if safe_params:
                    target_url = f"{target_url}?{urllib.parse.urlencode(safe_params)}"

            fwd_headers = {"Accept": "application/json"}
            auth = self.headers.get("Authorization")
            if auth:
                fwd_headers["Authorization"] = auth
            if method == "POST":
                fwd_headers["Content-Type"] = self.headers.get(
                    "Content-Type", "application/json"
                )

            req = urllib.request.Request(
                target_url,
                data=body if method == "POST" else None,
                headers=fwd_headers,
                method=method,
            )

            try:
                with _OPENER.open(req, timeout=UPSTREAM_TIMEOUT_SECONDS) as resp:
                    resp_body = resp.read(MAX_RESPONSE_BODY_BYTES + 1)
                    if len(resp_body) > MAX_RESPONSE_BODY_BYTES:
                        self._send_json(
                            HTTPStatus.BAD_GATEWAY,
                            {"error": "upstream_response_too_large"},
                        )
                        return
                    resp_ct = resp.headers.get(
                        "Content-Type", "application/json; charset=utf-8"
                    )
                    if (
                        method == "GET"
                        and subpath == "/admin/executions"
                        and resp.status == 200
                    ):
                        try:
                            payload = json.loads(resp_body.decode("utf-8"))
                            if isinstance(payload, dict) and isinstance(
                                payload.get("executions"), list
                            ):
                                for item in payload["executions"]:
                                    if isinstance(item, dict):
                                        raw_prev = item.get("request_payload_preview")
                                        if raw_prev is None and "request_payload" in item:
                                            raw_prev = item.pop("request_payload")
                                        item["request_payload_preview"] = (
                                            sanitize_payload_preview(raw_prev)
                                        )
                                resp_body = json.dumps(
                                    payload, ensure_ascii=False
                                ).encode("utf-8")
                                resp_ct = "application/json; charset=utf-8"
                        except (ValueError, UnicodeDecodeError):
                            pass
                    self._send_bytes(resp.status, resp_body, resp_ct)
            except urllib.error.HTTPError as exc:
                if 300 <= exc.code < 400:
                    self._send_json(
                        HTTPStatus.BAD_GATEWAY,
                        {"error": "upstream_redirect_blocked"},
                    )
                    return
                err_body = exc.read(MAX_RESPONSE_BODY_BYTES) if exc.fp else b"{}"
                err_ct = (
                    exc.headers.get("Content-Type", "application/json; charset=utf-8")
                    if exc.headers
                    else "application/json; charset=utf-8"
                )
                self._send_bytes(exc.code, err_body or b"{}", err_ct)
            except (urllib.error.URLError, TimeoutError, OSError):
                self._send_json(
                    HTTPStatus.BAD_GATEWAY,
                    {"error": "upstream_unreachable"},
                )

    return OpsUIHandler


def load_config_from_env() -> OpsUIConfig:
    return OpsUIConfig(
        admin_upstream=os.getenv(
            "OPS_UI_ADMIN_UPSTREAM",
            "http://gateway-admin.agent-gateway.svc.cluster.local:8000",
        ),
        runtime_upstream=os.getenv("OPS_UI_RUNTIME_UPSTREAM", ""),
        bind_host=os.getenv("OPS_UI_BIND_HOST", "127.0.0.1"),
        port=int(os.getenv("OPS_UI_PORT", "8080")),
    )


def main() -> None:
    cfg = load_config_from_env()
    server = ThreadingHTTPServer((cfg.bind_host, cfg.port), make_handler(cfg))
    sys.stderr.write(
        f"[ops-ui] listening on {cfg.bind_host}:{cfg.port} "
        f"(admin={cfg.admin_upstream}, runtime={'enabled' if cfg.runtime_upstream else 'disabled'})\n"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
