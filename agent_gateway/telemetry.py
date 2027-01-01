"""Low-cardinality Prometheus metrics and W3C traceparent/OTel helpers for Agent Gateway."""
from __future__ import annotations

import os
import re
import uuid

from opentelemetry import trace
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from prometheus_client import Counter, Histogram

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_PROPAGATOR = TraceContextTextMapPropagator()

TRACER = trace.get_tracer("agent_gateway")

REQUESTS_TOTAL = Counter(
    "agent_gateway_requests_total",
    "Total HTTP requests handled by Agent Gateway",
    ["status_class"],
)

REQUEST_DURATION_SECONDS = Histogram(
    "agent_gateway_request_duration_seconds",
    "HTTP request duration in seconds",
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0),
)


def status_class(code: int) -> str:
    if 200 <= code < 300:
        return "2xx"
    if 300 <= code < 400:
        return "3xx"
    if 400 <= code < 500:
        return "4xx"
    if 500 <= code < 600:
        return "5xx"
    return "other"


def parse_or_create_traceparent(header: str | None) -> tuple[str, str]:
    """Return (trace_id, traceparent) in valid W3C trace-context format."""
    if isinstance(header, str):
        match = _TRACEPARENT_RE.match(header.strip().lower())
        if match:
            trace_id, parent_id, flags = match.groups()
            if trace_id != "0" * 32 and parent_id != "0" * 16:
                return trace_id, f"00-{trace_id}-{parent_id}-{flags}"
    trace_id = uuid.uuid4().hex
    span_id = uuid.uuid4().hex[:16]
    return trace_id, f"00-{trace_id}-{span_id}-01"


def extract_traceparent_context(traceparent: str | None):
    """Extract an OpenTelemetry parent Context from a valid W3C traceparent header."""
    if isinstance(traceparent, str) and _TRACEPARENT_RE.match(traceparent.strip().lower()):
        return _PROPAGATOR.extract({"traceparent": traceparent.strip().lower()})
    return None


def inject_current_traceparent(fallback: str | None = None) -> str | None:
    """Inject the active OTel span context as W3C traceparent, or return fallback."""
    carrier: dict[str, str] = {}
    _PROPAGATOR.inject(carrier)
    injected = carrier.get("traceparent")
    if isinstance(injected, str) and _TRACEPARENT_RE.match(injected.lower()):
        return injected
    if isinstance(fallback, str) and _TRACEPARENT_RE.match(fallback.strip().lower()):
        return fallback.strip().lower()
    return None


def configure_telemetry(
    service_name: str = "agent-gateway",
    *,
    endpoint: str | None = None,
    allow_insecure_http: bool | None = None,
    certificate_file: str | None = None,
):
    """Configure OpenTelemetry TracerProvider with TLS-verified OTLP/HTTP export."""
    otlp_endpoint = endpoint if endpoint is not None else os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
    if not otlp_endpoint:
        return None
    insecure_allowed = (
        allow_insecure_http
        if allow_insecure_http is not None
        else os.getenv("OTEL_EXPORTER_OTLP_INSECURE_ALLOW_HTTP") == "1"
    )
    normalized = otlp_endpoint.strip()
    if normalized.lower().startswith("http://") and not insecure_allowed:
        raise ValueError("OTLP endpoint must use https:// unless OTEL_EXPORTER_OTLP_INSECURE_ALLOW_HTTP=1")
    if not normalized.lower().startswith(("https://", "http://")):
        raise ValueError("OTLP endpoint must start with https:// or http://")

    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    ca_file = certificate_file if certificate_file is not None else os.getenv("OTEL_EXPORTER_OTLP_CERTIFICATE")
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    exporter_kwargs: dict[str, object] = {"endpoint": normalized}
    if ca_file:
        exporter_kwargs["certificate_file"] = ca_file
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(**exporter_kwargs)))
    trace.set_tracer_provider(provider)
    return provider
