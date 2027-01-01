"""P0-02 observability tests: OTel collector TLS/no-debug, traceparent continuity, /metrics."""
import os
import socket
import sys
import urllib.request
from pathlib import Path

import pytest
import yaml

REPO_ROOT = next(
    (
        p
        for p in (Path('/app'), Path(__file__).resolve().parents[2])
        if (p / 'agent_gateway').is_dir()
    ),
    Path('.'),
)
PKG_ROOT = next(
    (
        p
        for p in (
            Path('/app/agent_gateway_p02/agent_gateway_p01'),
            Path('/app'),
            Path(__file__).resolve().parents[2] / 'agent_gateway_p02' / 'agent_gateway_p01',
        )
        if (p / 'worker' / 'main.py').is_file() and (p / 'publisher' / 'main.py').is_file()
    ),
    Path('.'),
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])


def test_otel_collector_config_has_no_debug_exporter_and_requires_tls():
    cfg_path = REPO_ROOT / 'otel-collector.yaml'
    if not cfg_path.is_file():
        pytest.skip('otel-collector.yaml not mounted in container context')
    cfg = yaml.safe_load(cfg_path.read_text(encoding='utf-8'))
    exporters = cfg.get('exporters') or {}
    assert 'debug' not in exporters, 'debug exporter must not be present in otel-collector.yaml'
    for name, pipeline in (cfg.get('service', {}).get('pipelines') or {}).items():
        assert 'debug' not in (pipeline.get('exporters') or []), (
            f'Pipeline {name} must not route to debug exporter'
        )
    otlp_protocols = cfg['receivers']['otlp']['protocols']
    for proto in ('grpc', 'http'):
        assert otlp_protocols[proto]['tls']['min_version'] == '1.2'
    for exp_name in ('otlp/traces', 'otlp/logs'):
        assert exp_name in exporters
        exp = exporters[exp_name]
        assert exp['tls']['min_version'] == '1.2'
        auth_header = (exp.get('headers') or {}).get('authorization', '')
        assert '${env:' in auth_header, f'{exp_name} must read bearer token from env'


def test_otlp_telemetry_rejects_plaintext_http_by_default():
    from agent_gateway.telemetry import configure_telemetry

    with pytest.raises(ValueError, match='https://'):
        configure_telemetry(endpoint='http://otel-collector:4318/v1/traces', allow_insecure_http=False)


def test_traceparent_continuity_gateway_publisher_worker():
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

    from agent_gateway.telemetry import extract_traceparent_context, inject_current_traceparent

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer('test.e2e')
    propagator = TraceContextTextMapPropagator()

    with tracer.start_as_current_span('gateway.request') as gw_span:
        gw_ctx = gw_span.get_span_context()
        carrier = {}
        propagator.inject(carrier)
        gw_tp = carrier['traceparent']
        assert gw_tp.startswith(f'00-{gw_ctx.trace_id:032x}-')

        pub_parent = extract_traceparent_context(gw_tp)
        with tracer.start_as_current_span('agent_gateway.publisher.publish', context=pub_parent) as pub_span:
            pub_tp = inject_current_traceparent(fallback=gw_tp)
            assert pub_tp is not None
            wrk_parent = extract_traceparent_context(pub_tp)
            with tracer.start_as_current_span('agent_gateway.worker.process', context=wrk_parent) as wrk_span:
                wrk_ctx = wrk_span.get_span_context()

    spans = exporter.get_finished_spans()
    assert len(spans) == 3
    by_name = {s.name: s for s in spans}
    gw_s = by_name['gateway.request']
    pub_s = by_name['agent_gateway.publisher.publish']
    wrk_s = by_name['agent_gateway.worker.process']

    assert pub_s.context.trace_id == gw_s.context.trace_id
    assert wrk_s.context.trace_id == gw_s.context.trace_id
    assert pub_s.parent.span_id == gw_s.context.span_id
    assert wrk_s.parent.span_id == pub_s.context.span_id or wrk_s.parent.span_id == gw_s.context.span_id
    assert wrk_ctx.trace_id == gw_s.context.trace_id


def test_background_services_expose_prometheus_metrics_endpoint():
    os.environ.setdefault('DATABASE_URL', 'postgresql://unused:unused@127.0.0.1:5432/gateway')
    os.environ.setdefault('PUBLISHER_DATABASE_URL', 'postgresql://unused:unused@127.0.0.1:5432/gateway')
    os.environ.setdefault('RECONCILER_DATABASE_URL', 'postgresql://unused:unused@127.0.0.1:5432/gateway')
    os.environ.setdefault('REDIS_URL', 'redis://127.0.0.1:6379/0')
    root_str = str(PKG_ROOT)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)

    from publisher import main as publisher_mod
    from reconciler import main as reconciler_mod
    from worker import main as worker_mod

    # Touch each counter so its metric family appears cleanly in Prometheus exposition text.
    worker_mod.WORKER_JOBS_TOTAL.labels(outcome='succeeded')
    publisher_mod.OUTBOX_EVENTS_TOTAL.labels(status='published')
    reconciler_mod.RECONCILER_ACTIONS_TOTAL.labels(action='dead_outbox')

    port = _free_port()
    server, thread = worker_mod.start_metrics_server(port=port, addr='127.0.0.1')
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/metrics', timeout=5) as resp:
            assert resp.status == 200
            body = resp.read().decode('utf-8')
        assert 'agent_gateway_worker_jobs_total' in body
        assert 'agent_gateway_outbox_events_total' in body
        assert 'agent_gateway_reconciler_actions_total' in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
