"""Security and K8s hardening tests for the permanent Operator UI (ops-ui)."""

from __future__ import annotations

import importlib.util
import json
import threading
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
OPS_UI_SERVER_PATH = REPO_ROOT / "ops-ui" / "server.py"
OPS_UI_K8S_DIR = REPO_ROOT / "deploy" / "k8s" / "ops-ui"


def _load_ops_ui_module():
    spec = importlib.util.spec_from_file_location("ops_ui_server", OPS_UI_SERVER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ops_ui_route_allowlist_and_upstream_validation():
    mod = _load_ops_ui_module()
    tid = str(uuid.uuid4())
    eid = str(uuid.uuid4())

    # Allowed admin routes
    assert mod.is_route_allowed("GET", "/health/ready", mod.ADMIN_ALLOWED_ROUTES)
    assert mod.is_route_allowed("GET", "/admin/executions", mod.ADMIN_ALLOWED_ROUTES)
    assert mod.is_route_allowed("POST", f"/admin/tasks/{tid}/cancel", mod.ADMIN_ALLOWED_ROUTES)
    assert mod.is_route_allowed(
        "POST", f"/admin/tasks/{tid}/executions/{eid}/approve", mod.ADMIN_ALLOWED_ROUTES
    )
    assert mod.is_route_allowed(
        "POST", f"/admin/tasks/{tid}/executions/{eid}/reject", mod.ADMIN_ALLOWED_ROUTES
    )
    assert mod.is_route_allowed(
        "POST", f"/admin/tasks/{tid}/executions/{eid}/resolve", mod.ADMIN_ALLOWED_ROUTES
    )

    # Disallowed admin routes & traversal attempts
    assert not mod.is_route_allowed("POST", "/tasks", mod.ADMIN_ALLOWED_ROUTES)
    assert not mod.is_route_allowed("GET", f"/admin/tasks/{tid}/cancel", mod.ADMIN_ALLOWED_ROUTES)
    assert not mod.is_route_allowed(
        "POST", f"/admin/tasks/{tid}/../executions/{eid}/approve", mod.ADMIN_ALLOWED_ROUTES
    )
    assert not mod.is_route_allowed("POST", "/admin/tasks/not-a-uuid/cancel", mod.ADMIN_ALLOWED_ROUTES)
    assert not mod.is_route_allowed("GET", "/metrics", mod.ADMIN_ALLOWED_ROUTES)

    # Allowed runtime routes (read-only only)
    assert mod.is_route_allowed("GET", f"/tasks/{tid}", mod.RUNTIME_ALLOWED_ROUTES)
    assert mod.is_route_allowed("GET", f"/tasks/{tid}/executions/{eid}", mod.RUNTIME_ALLOWED_ROUTES)
    assert mod.is_route_allowed("GET", "/audit", mod.RUNTIME_ALLOWED_ROUTES)
    assert not mod.is_route_allowed("POST", "/tasks", mod.RUNTIME_ALLOWED_ROUTES)
    assert not mod.is_route_allowed("POST", f"/tasks/{tid}/tools/execute", mod.RUNTIME_ALLOWED_ROUTES)

    # Upstream URL validation
    assert mod.validate_upstream_url("http://agent-gateway-admin:8000/", "U") == "http://agent-gateway-admin:8000"
    with pytest.raises(ValueError):
        mod.validate_upstream_url("ftp://example.com", "U")
    with pytest.raises(ValueError):
        mod.validate_upstream_url("http://user:pass@example.com", "U")
    with pytest.raises(ValueError):
        mod.validate_upstream_url("http://example.com/some/path", "U")


def test_ops_ui_live_proxy_headers_redirect_block_and_size_cap():
    mod = _load_ops_ui_module()
    seen_auth = []

    class MockAdminUpstream(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            if self.path == "/health/ready":
                # Simulate an upstream redirect attempt on /health/live vs normal 200 on ready
                body = json.dumps({"status": "ready"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/health/live":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            if self.path.startswith("/admin/executions"):
                seen_auth.append(self.headers.get("Authorization"))
                body = json.dumps({"proxied_path": self.path, "executions": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):  # noqa: N802
            seen_auth.append(self.headers.get("Authorization"))
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            body = json.dumps({"proxied_path": self.path, "echo": json.loads(raw)}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), MockAdminUpstream)
    up_port = upstream.server_address[1]
    t_up = threading.Thread(target=upstream.serve_forever, daemon=True)
    t_up.start()

    cfg = mod.OpsUIConfig(
        admin_upstream=f"http://127.0.0.1:{up_port}",
        runtime_upstream="",
        bind_host="127.0.0.1",
        port=0,
    )
    ui_server = ThreadingHTTPServer(("127.0.0.1", 0), mod.make_handler(cfg))
    ui_port = ui_server.server_address[1]
    t_ui = threading.Thread(target=ui_server.serve_forever, daemon=True)
    t_ui.start()

    try:
        base = f"http://127.0.0.1:{ui_port}"

        # 1. Static SPA + strict CSP & security headers
        with urllib.request.urlopen(f"{base}/") as resp:
            assert resp.status == 200
            csp = resp.headers.get("Content-Security-Policy", "")
            assert "script-src 'self'" in csp
            assert "unsafe-inline" not in csp
            assert resp.headers.get("X-Frame-Options") == "DENY"
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert resp.headers.get("Cache-Control") == "no-store"

        # 2. Allowed HitL approve call forwards Authorization + JSON
        tid = str(uuid.uuid4())
        eid = str(uuid.uuid4())
        req = urllib.request.Request(
            f"{base}/api/admin/admin/tasks/{tid}/executions/{eid}/approve",
            data=json.dumps({"reason": "operator-ok"}).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer test-admin-jwt",
            },
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode())
            assert data["proxied_path"] == f"/admin/tasks/{tid}/executions/{eid}/approve"
            assert data["echo"]["reason"] == "operator-ok"
        assert seen_auth == ["Bearer test-admin-jwt"]

        # 3. Disallowed route is rejected with 403
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/api/admin/metrics")
        assert exc_info.value.code == 403

        # 4. Upstream 302 redirect is blocked fail-closed with 502
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/api/admin/health/live")
        assert exc_info.value.code == 502

        # 5. Disabled runtime upstream returns 503
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{base}/api/runtime/health/ready")
        assert exc_info.value.code == 503

        # 6. Oversized payload returns 413
        big_req = urllib.request.Request(
            f"{base}/api/admin/admin/tasks/{tid}/cancel",
            data=b"x" * (mod.MAX_REQUEST_BODY_BYTES + 1),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(big_req)
        assert exc_info.value.code == 413

        # 7. GET /admin/executions forwards validated query params & rejects invalid ones with 400
        q_req = urllib.request.Request(
            f"{base}/api/admin/admin/executions?status=AWAITING_APPROVAL&limit=25",
            headers={"Authorization": "Bearer test-admin-jwt-q"},
            method="GET",
        )
        with urllib.request.urlopen(q_req) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode())
            assert data["proxied_path"] == "/admin/executions?status=AWAITING_APPROVAL&limit=25"
            assert data["executions"] == []
        assert seen_auth[-1] == "Bearer test-admin-jwt-q"

        for bad_qs in (
            "status=RUNNING",
            "status=PENDING",
            "status=AWAITING_APPROVAL&limit=0",
            "status=AWAITING_APPROVAL&limit=101",
            "status=AWAITING_APPROVAL&limit=abc",
            "status=AWAITING_APPROVAL&extra=1",
        ):
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(f"{base}/api/admin/admin/executions?{bad_qs}")
            assert exc_info.value.code == 400, f"expected 400 for ?{bad_qs}"
    finally:
        ui_server.shutdown()
        ui_server.server_close()
        upstream.shutdown()
        upstream.server_close()


def test_ops_ui_k8s_manifests_enforce_psa_restricted_and_least_privilege():
    docs = []
    for name in ("namespace.yaml", "rbac.yaml", "deployment.yaml", "networkpolicies.yaml"):
        raw = (OPS_UI_K8S_DIR / name).read_text(encoding="utf-8")
        docs.extend([d for d in yaml.safe_load_all(raw) if d])

    ns = next(d for d in docs if d["kind"] == "Namespace")
    assert ns["metadata"]["name"] == "ops-admin"
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"

    sa = next(d for d in docs if d["kind"] == "ServiceAccount")
    assert sa["metadata"]["name"] == "ops-ui-sa"
    assert sa["automountServiceAccountToken"] is False

    dep = next(d for d in docs if d["kind"] == "Deployment")
    pod_spec = dep["spec"]["template"]["spec"]
    assert pod_spec["serviceAccountName"] == "ops-ui-sa"
    assert pod_spec["automountServiceAccountToken"] is False
    assert pod_spec["securityContext"]["runAsNonRoot"] is True
    assert pod_spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    assert not pod_spec.get("volumes")  # Zero secret mounts

    container = pod_spec["containers"][0]
    sc = container["securityContext"]
    assert sc["allowPrivilegeEscalation"] is False
    assert sc["readOnlyRootFilesystem"] is True
    assert sc["capabilities"]["drop"] == ["ALL"]
    for env in container["env"]:
        assert "valueFrom" not in env  # Zero SecretKeyRef / hardcoded secrets

    netpols = [d for d in docs if d["kind"] == "NetworkPolicy"]
    names = {np["metadata"]["name"] for np in netpols}
    assert {"default-deny-all", "ops-ui-netpol"} <= names

    ops_np = next(np for np in netpols if np["metadata"]["name"] == "ops-ui-netpol")
    egress_yaml = yaml.safe_dump(ops_np["spec"]["egress"])
    assert "gateway-admin" in egress_yaml
    assert "postgres" not in egress_yaml
    assert "redis" not in egress_yaml
    assert "0.0.0.0/0" not in egress_yaml


def test_ops_ui_static_assets_enforce_dom_api_only_and_strict_csp():
    static_dir = REPO_ROOT / "ops-ui" / "static"
    index_html = (static_dir / "index.html").read_text(encoding="utf-8")
    app_js = (static_dir / "app.js").read_text(encoding="utf-8")

    # Zero inline event handlers or unsafe DOM sinks
    assert "onclick=" not in index_html.lower()
    assert "<script>" not in index_html.lower()
    assert "innerhtml" not in app_js.lower()
    assert "outerhtml" not in app_js.lower()
    assert "insertadjacenthtml" not in app_js.lower()
    assert "document.write" not in app_js.lower()
    assert "createElement" in app_js
    assert "textContent" in app_js
    assert "addEventListener" in app_js
    assert "request_payload_preview" in app_js
    assert "Payload Preview" in index_html


def test_ops_ui_payload_preview_two_stage_redaction_and_utf8_cap():
    mod = _load_ops_ui_module()

    raw_payload = {
        "arguments": {
            "path": "notes/briefing.md",
            "access_token": "tok-plain-123",
            "client_secret": "sec-plain-456",
            "user_password": "pw-plain-789",
            "Authorization": "Basic ZGVtbzpwYXNz",
            "header_val": "Bearer eyJhbGciOiJFZERTQSJ9.abc.def",
            "openai_val": "use sk-live-9876543210",
            "github_val": "pat ghp_abcdef1234567890",
            "pem_val": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEG",
            "safe_utf8": "żółć 🚀",
        }
    }
    preview = mod.sanitize_payload_preview(raw_payload)
    assert preview is not None
    assert len(preview.encode("utf-8")) <= 1024
    for leaked in (
        "tok-plain-123",
        "sec-plain-456",
        "pw-plain-789",
        "ZGVtbzpwYXNz",
        "eyJhbGciOiJFZERTQSJ9",
        "sk-live-9876543210",
        "ghp_abcdef1234567890",
        "MIGHAgEAMBMGByqGSM49AgEG",
    ):
        assert leaked not in preview
    assert "[REDACTED]" in preview
    assert "notes/briefing.md" in preview
    assert "żółć 🚀" in preview

    # Multi-byte UTF-8 truncation strictly <= 1024 bytes without breaking codepoints
    huge = mod.sanitize_payload_preview({"content": "ż" * 800})
    assert huge is not None
    assert len(huge.encode("utf-8")) <= 1024


def test_local_muse_compose_security_and_memory_bounds():
    compose_path = REPO_ROOT / "deploy" / "local-muse" / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = data["services"]

    for svc_name, svc in services.items():
        assert "mem_limit" in svc, f"{svc_name} missing mem_limit"
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{svc_name} port {port} must bind 127.0.0.1 only"

    assert services["agent-gateway"]["environment"]["JWT_ALLOW_HS256"] == "false"
    assert services["agent-gateway-admin"]["environment"]["JWT_ALLOW_HS256"] == "false"
    assert services["agent-worker"]["environment"]["REQUIRE_ARGS_HASH"] == "true"
    assert "ports" not in services["postgres"]
    assert "ports" not in services["redis"]
