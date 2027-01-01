use std::{
    fs,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use prometheus::{
    Encoder, Histogram, HistogramOpts, IntCounter, IntCounterVec, Opts, Registry, TextEncoder,
};
use reqwest::{Certificate, Client, redirect};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

const DEFAULT_OTLP_QUEUE_CAPACITY: usize = 256;
const DEFAULT_OTLP_TIMEOUT_SECONDS: u64 = 5;

#[derive(Clone)]
pub struct OtlpHttpExporter {
    sender: mpsc::Sender<Value>,
    #[cfg_attr(not(test), allow(dead_code))]
    endpoint: String,
    service_name: String,
    dropped_total: IntCounter,
}

impl OtlpHttpExporter {
    pub fn new(
        endpoint: String,
        service_name: String,
        bearer_token: Option<String>,
        allow_insecure_http: bool,
        ca_cert_path: Option<&str>,
        dropped_total: IntCounter,
        queue_capacity: usize,
    ) -> Result<Self, String> {
        let normalized = endpoint.trim().trim_end_matches('/').to_string();
        let lower = normalized.to_ascii_lowercase();
        if lower.starts_with("http://") && !allow_insecure_http {
            return Err(
                "OTLP endpoint must use https:// unless OTEL_EXPORTER_OTLP_INSECURE_ALLOW_HTTP=1"
                    .to_string(),
            );
        }
        if !lower.starts_with("https://") && !lower.starts_with("http://") {
            return Err("OTLP endpoint must start with https:// or http://".to_string());
        }
        let traces_url = if lower.ends_with("/v1/traces") {
            normalized
        } else {
            format!("{normalized}/v1/traces")
        };

        let mut builder = Client::builder()
            .timeout(Duration::from_secs(DEFAULT_OTLP_TIMEOUT_SECONDS))
            .redirect(redirect::Policy::none());
        if let Some(ca_path) = ca_cert_path {
            let pem = fs::read(ca_path)
                .map_err(|e| format!("failed reading OTEL_EXPORTER_OTLP_CERTIFICATE: {e}"))?;
            let cert = Certificate::from_pem(&pem)
                .map_err(|e| format!("invalid OTEL_EXPORTER_OTLP_CERTIFICATE PEM: {e}"))?;
            builder = builder.add_root_certificate(cert);
        }
        let client = builder
            .build()
            .map_err(|e| format!("failed to build OTLP HTTP client: {e}"))?;

        let cap = queue_capacity.max(1);
        let (sender, mut receiver) = mpsc::channel::<Value>(cap);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let worker_endpoint = traces_url.clone();
            handle.spawn(async move {
                while let Some(payload) = receiver.recv().await {
                    let mut req = client.post(&worker_endpoint).json(&payload);
                    if let Some(ref token) = bearer_token {
                        req = req.bearer_auth(token);
                    }
                    if let Err(err) = req.send().await {
                        tracing::warn!(error = %err, "otlp span export failed");
                    }
                }
            });
        }

        Ok(Self {
            sender,
            endpoint: traces_url,
            service_name,
            dropped_total,
        })
    }

    pub fn from_env(dropped_total: IntCounter) -> Result<Option<Self>, String> {
        let endpoint = match std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
            Ok(val) if !val.trim().is_empty() => val,
            _ => return Ok(None),
        };
        let allow_insecure = std::env::var("OTEL_EXPORTER_OTLP_INSECURE_ALLOW_HTTP")
            .map(|v| v == "1")
            .unwrap_or(false);
        let service_name =
            std::env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| "agent-gateway-rust".to_string());
        let bearer_token = std::env::var("OTEL_EXPORTER_OTLP_BEARER_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let ca_cert = std::env::var("OTEL_EXPORTER_OTLP_CERTIFICATE")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let capacity = std::env::var("OTEL_EXPORTER_OTLP_QUEUE_CAPACITY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(DEFAULT_OTLP_QUEUE_CAPACITY);
        Self::new(
            endpoint,
            service_name,
            bearer_token,
            allow_insecure,
            ca_cert.as_deref(),
            dropped_total,
            capacity,
        )
        .map(Some)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_otlp_payload(
        service_name: &str,
        span_name: &str,
        trace_id: &str,
        span_id: &str,
        parent_span_id: Option<&str>,
        start_ns: u128,
        end_ns: u128,
        status_code: u16,
    ) -> Value {
        let mut span = json!({
            "traceId": trace_id,
            "spanId": span_id,
            "name": span_name,
            "kind": 2,
            "startTimeUnixNano": start_ns.to_string(),
            "endTimeUnixNano": end_ns.to_string(),
            "attributes": [
                {
                    "key": "http.response.status_code",
                    "value": { "intValue": status_code.to_string() }
                },
                {
                    "key": "http.status_class",
                    "value": { "stringValue": status_class(status_code) }
                }
            ]
        });
        if let Some(parent_id) = parent_span_id {
            span["parentSpanId"] = json!(parent_id);
        }
        json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [{
                        "key": "service.name",
                        "value": { "stringValue": service_name }
                    }]
                },
                "scopeSpans": [{
                    "scope": { "name": "agent_gateway_rust" },
                    "spans": [span]
                }]
            }]
        })
    }

    pub fn export_span(
        &self,
        span_name: &'static str,
        trace_id: String,
        parent_span_id: Option<String>,
        start_ns: u128,
        end_ns: u128,
        status_code: u16,
    ) {
        let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
        let payload = Self::build_otlp_payload(
            &self.service_name,
            span_name,
            &trace_id,
            &span_id,
            parent_span_id.as_deref(),
            start_ns,
            end_ns,
            status_code,
        );
        if self.sender.try_send(payload).is_err() {
            self.dropped_total.inc();
        }
    }
}

pub fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct Telemetry {
    registry: Registry,
    pub requests_total: IntCounterVec,
    pub request_duration_seconds: Histogram,
    pub otlp_spans_dropped_total: IntCounter,
    pub rate_limited_total: IntCounter,
    pub otlp: Option<OtlpHttpExporter>,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl Telemetry {
    pub fn new() -> Self {
        let registry = Registry::new();
        let requests_total = IntCounterVec::new(
            Opts::new(
                "agent_gateway_requests_total",
                "Total HTTP requests handled by Agent Gateway",
            ),
            &["status_class"],
        )
        .expect("valid requests_total metric");
        let request_duration_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "agent_gateway_request_duration_seconds",
                "HTTP request duration in seconds",
            )
            .buckets(vec![0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0]),
        )
        .expect("valid request_duration_seconds metric");
        let otlp_spans_dropped_total = IntCounter::new(
            "agent_gateway_otlp_spans_dropped_total",
            "OTLP spans dropped due to bounded export queue saturation",
        )
        .expect("valid otlp_spans_dropped_total metric");
        // No tenant_id/agent_id labels to prevent Prometheus cardinality explosion.
        let rate_limited_total = IntCounter::new(
            "agent_gateway_rate_limited_total",
            "Total runtime HTTP requests rejected with 429 Too Many Requests by per-replica rate limiter",
        )
        .expect("valid rate_limited_total metric");

        registry
            .register(Box::new(requests_total.clone()))
            .expect("register requests_total");
        registry
            .register(Box::new(request_duration_seconds.clone()))
            .expect("register request_duration_seconds");
        registry
            .register(Box::new(otlp_spans_dropped_total.clone()))
            .expect("register otlp_spans_dropped_total");
        registry
            .register(Box::new(rate_limited_total.clone()))
            .expect("register rate_limited_total");

        let otlp = match OtlpHttpExporter::from_env(otlp_spans_dropped_total.clone()) {
            Ok(exp) => exp,
            Err(err) => {
                tracing::warn!(error = %err, "OTLP exporter disabled due to invalid configuration");
                None
            }
        };

        Self {
            registry,
            requests_total,
            request_duration_seconds,
            otlp_spans_dropped_total,
            rate_limited_total,
            otlp,
        }
    }

    pub fn observe_request(&self, status_code: u16, elapsed_seconds: f64) {
        self.requests_total
            .with_label_values(&[status_class(status_code)])
            .inc();
        self.request_duration_seconds.observe(elapsed_seconds);
    }

    pub fn encode_metrics(&self) -> Result<String, prometheus::Error> {
        let mut buffer = Vec::new();
        let encoder = TextEncoder::new();
        let metric_families = self.registry.gather();
        encoder.encode(&metric_families, &mut buffer)?;
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }
}

pub fn status_class(code: u16) -> &'static str {
    match code {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

pub fn parse_traceparent_parts(header: &str) -> Option<(String, String)> {
    let lower = header.trim().to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('-').collect();
    if parts.len() == 4
        && parts[0] == "00"
        && parts[1].len() == 32
        && parts[2].len() == 16
        && parts[3].len() == 2
        && parts[1].bytes().all(|b| b.is_ascii_hexdigit())
        && parts[2].bytes().all(|b| b.is_ascii_hexdigit())
        && parts[3].bytes().all(|b| b.is_ascii_hexdigit())
        && parts[1] != "00000000000000000000000000000000"
        && parts[2] != "0000000000000000"
    {
        return Some((parts[1].to_string(), parts[2].to_string()));
    }
    None
}

pub fn parse_or_create_traceparent(header: Option<&str>) -> (String, String) {
    if let Some(raw) = header
        && let Some((trace_id, parent_id)) = parse_traceparent_parts(raw)
    {
        let flags = raw.trim().rsplit('-').next().unwrap_or("01");
        return (
            trace_id.clone(),
            format!("00-{trace_id}-{parent_id}-{}", flags.to_ascii_lowercase()),
        );
    }
    let trace_id = Uuid::new_v4().simple().to_string();
    let span_id = Uuid::new_v4().simple().to_string()[..16].to_string();
    let traceparent = format!("00-{trace_id}-{span_id}-01");
    (trace_id, traceparent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otlp_exporter_rejects_plaintext_http_by_default() {
        let counter = IntCounter::new("test_dropped", "dropped").unwrap();
        let err = OtlpHttpExporter::new(
            "http://otel-collector:4318".to_string(),
            "agent-gateway-rust".to_string(),
            None,
            false,
            None,
            counter,
            4,
        );
        match err {
            Ok(_) => panic!("expected plaintext http:// OTLP endpoint to be rejected"),
            Err(msg) => assert!(msg.contains("https://")),
        }
    }

    #[test]
    fn otlp_exporter_bounded_queue_drops_and_counts_when_saturated() {
        let counter = IntCounter::new("test_dropped_sat", "dropped").unwrap();
        let exp = OtlpHttpExporter::new(
            "https://otel-collector:4318".to_string(),
            "agent-gateway-rust".to_string(),
            Some("ephemeral".to_string()),
            false,
            None,
            counter.clone(),
            1,
        )
        .expect("https endpoint should be accepted");
        assert_eq!(exp.endpoint, "https://otel-collector:4318/v1/traces");

        // Outside a Tokio runtime receiver is dropped immediately, so try_send increments dropped_total.
        exp.export_span(
            "http.request",
            "0123456789abcdef0123456789abcdef".to_string(),
            Some("2222222222222222".to_string()),
            100,
            200,
            201,
        );
        assert_eq!(counter.get(), 1);
    }

    #[test]
    fn otlp_exporter_accepts_https_and_builds_valid_resource_spans() {
        let payload = OtlpHttpExporter::build_otlp_payload(
            "agent-gateway-rust",
            "http.request",
            "0123456789abcdef0123456789abcdef",
            "1111111111111111",
            Some("2222222222222222"),
            100,
            200,
            201,
        );
        let span = &payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["traceId"], "0123456789abcdef0123456789abcdef");
        assert_eq!(span["parentSpanId"], "2222222222222222");
        assert_eq!(span["spanId"], "1111111111111111");
    }
}
