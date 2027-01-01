"""Unit regression tests for OPS-01..OPS-04 hardening."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = next(
    (
        p
        for p in (Path("/app"), Path(__file__).resolve().parents[2])
        if (p / "otel-collector.yaml").is_file()
    ),
    Path("."),
)

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def test_ops01_otel_collector_redaction_and_prometheus_tls():
    cfg = yaml.safe_load((REPO_ROOT / "otel-collector.yaml").read_text(encoding="utf-8"))

    exporters = cfg.get("exporters") or {}
    assert "debug" not in exporters

    grpc_cfg = cfg["receivers"]["otlp"]["protocols"]["grpc"]
    assert grpc_cfg.get("max_recv_msg_size_mib") == 4

    redaction = cfg["processors"]["redaction"]
    assert redaction.get("allow_all_keys") is False
    assert redaction.get("allowed_keys")
    assert redaction.get("blocked_values")
    assert redaction.get("summary") == "silent"

    pipelines = cfg["service"]["pipelines"]
    for pname in ("traces", "logs"):
        assert "redaction" in pipelines[pname]["processors"]

    prom_tls = exporters["prometheus"]["tls"]
    assert prom_tls["cert_file"]
    assert prom_tls["key_file"]
    assert prom_tls["client_ca_file"]
    assert prom_tls["min_version"] == "1.2"


def test_ops02_prometheus_alerts_handle_cold_start():
    rules_doc = yaml.safe_load((REPO_ROOT / "prometheus-alerts.yaml").read_text(encoding="utf-8"))
    rules = {
        rule["alert"]: rule["expr"]
        for group in rules_doc["groups"]
        for rule in group["rules"]
    }
    for alert_name in (
        "AgentGatewayOutcomeUnknown",
        "AgentGatewayBudgetDrift",
        "AgentGatewayOutboxDead",
        "AgentGatewayRateLimited",
    ):
        expr = rules[alert_name]
        assert "offset 15m" in expr, f"{alert_name} missing cold-start offset 15m guard"
        assert "unless" in expr, f"{alert_name} missing cold-start unless guard"

    tests_doc = yaml.safe_load((REPO_ROOT / "prometheus-alerts.test.yaml").read_text(encoding="utf-8"))
    cold_start_names = [t["name"] for t in tests_doc["tests"] if "cold-start" in t["name"]]
    assert len(cold_start_names) >= 5
    has_absent_to_one = any(
        any("_ _ 1" in s.get("values", "") for s in (t.get("input_series") or []))
        for t in tests_doc["tests"]
    )
    assert has_absent_to_one


def test_ops03_dr_drill_preserves_privileges_and_verifies_rls():
    script = (REPO_ROOT / "scripts" / "dr_backup_restore_drill.sh").read_text(encoding="utf-8")

    assert "--no-privileges" not in script
    assert "umask 077" in script
    assert "trap cleanup EXIT INT TERM" in script
    assert "Invalid SOURCE_DB" in script
    assert "Invalid PG_USER" in script
    assert "Invalid PG_SERVICE" in script
    assert "relrowsecurity" in script
    assert "relforcerowsecurity" in script
    assert "rolbypassrls" in script
    assert "has_table_privilege('gateway_runtime', 'public.security_audit', 'DELETE')" in script
    assert "has_table_privilege('gateway_runtime', 'public.security_audit', 'TRUNCATE')" in script
    assert "audit_export_checkpoints" in script
    assert "rls_and_privileges_verified=true" in script
    assert "worm_checkpoints_verified=true" in script


def test_ops04_ci_workflows_pin_shas_digests_locked_and_migration_010():
    wf_dir = REPO_ROOT / ".github" / "workflows"
    wf_files = sorted(wf_dir.glob("*.yml"))
    assert wf_files

    for wf_path in wf_files:
        doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        for job_name, job in (doc.get("jobs") or {}).items():
            for svc_name, svc in (job.get("services") or {}).items():
                image = svc["image"]
                assert "@sha256:" in image, f"{wf_path.name}:{job_name}:{svc_name} unpinned image {image}"
            for step in job.get("steps") or []:
                uses = step.get("uses")
                if uses:
                    assert "@" in uses, f"{wf_path.name} unpinned action {uses}"
                    ref = uses.rsplit("@", 1)[1].strip()
                    assert SHA40_RE.match(ref), f"{wf_path.name} action ref is not 40-hex SHA: {uses}"
                run = step.get("run") or ""
                for line in run.splitlines():
                    stripped = line.strip()
                    if stripped.startswith(("if cargo check ", "cargo check ", "cargo clippy ", "cargo test ")):
                        assert "--locked" in stripped, f"{wf_path.name} missing --locked: {stripped}"

    ci_rust_text = (wf_dir / "ci-rust-workspace.yml").read_text(encoding="utf-8")
    assert "$BASE/migrations/010_up.sql" in ci_rust_text
    assert "--require-hashes -r requirements-gateway.lock.txt" in ci_rust_text

    obs_wf = yaml.safe_load((wf_dir / "observability-validation.yml").read_text(encoding="utf-8"))
    # PyYAML parses bare `on:` as boolean True.
    triggers = obs_wf.get("on", obs_wf.get(True))
    assert "push" in triggers
    assert "main" in triggers["push"]["branches"]
    assert "schedule" in triggers and len(triggers["schedule"]) >= 1
    obs_text = (wf_dir / "observability-validation.yml").read_text(encoding="utf-8")
    assert "scripts/dr_backup_restore_drill.sh" in obs_text
    assert "bash -n scripts/dr_backup_restore_drill.sh" in obs_text
