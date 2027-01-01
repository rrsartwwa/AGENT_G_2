use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use rust_decimal::Decimal;
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::circuit_breaker::CircuitBreaker;

pub const SUPPORTED_TOOLS: &[&str] = &["system.noop", "math.add", "external.webhook"];
pub const MAX_WEBHOOK_PAYLOAD_BYTES: usize = 16384;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid tool arguments: {0}")]
    InvalidArguments(String),
    #[error("external client error: {0}")]
    ExternalClient(String),
    #[error("external side effect unknown: {0}")]
    ExternalUnknown(String),
    #[error("external target rejected stale fencing token")]
    StaleFencingToken,
    #[error("circuit breaker open for host '{host}' (retry after {retry_after_secs}s)")]
    CircuitOpen { host: String, retry_after_secs: u64 },
}

#[derive(Debug, Clone)]
pub struct ToolContext {
    pub tenant_id: Uuid,
    pub task_id: Uuid,
    pub execution_id: Uuid,
    pub fencing_token: i64,
    pub circuit_breaker: Arc<CircuitBreaker>,
}

pub struct PreparedInvocation {
    pub tool_name: String,
    pub payload: Box<dyn Any + Send + Sync>,
}

pub trait ToolHandler: Send + Sync {
    fn name(&self) -> &str;

    fn validate(&self, request_payload: &Value) -> Result<Box<dyn Any + Send + Sync>, ToolError>;

    fn execute<'a>(
        &'a self,
        prepared: Box<dyn Any + Send + Sync>,
        ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, ToolError>>;
}

#[derive(Clone, Default)]
pub struct ToolRegistry {
    handlers: HashMap<String, Arc<dyn ToolHandler>>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self {
            handlers: HashMap::new(),
        }
    }

    pub fn with_builtins() -> Self {
        let mut reg = Self::new();
        reg.register(Arc::new(NoopHandler));
        reg.register(Arc::new(MathAddHandler));
        reg.register(Arc::new(ExternalWebhookHandler));
        reg
    }

    pub fn register(&mut self, handler: Arc<dyn ToolHandler>) {
        self.handlers.insert(handler.name().to_string(), handler);
    }

    pub fn is_supported(&self, tool: &str) -> bool {
        self.handlers.contains_key(tool)
    }

    pub fn validate(
        &self,
        tool: &str,
        request_payload: &Value,
    ) -> Result<PreparedInvocation, ToolError> {
        let Some(handler) = self.handlers.get(tool) else {
            return Err(ToolError::InvalidArguments(
                "No handler is registered for this tool".into(),
            ));
        };
        let payload = handler.validate(request_payload)?;
        Ok(PreparedInvocation {
            tool_name: tool.to_string(),
            payload,
        })
    }

    pub async fn execute(
        &self,
        prepared: PreparedInvocation,
        ctx: &ToolContext,
    ) -> Result<Value, ToolError> {
        let Some(handler) = self.handlers.get(&prepared.tool_name) else {
            return Err(ToolError::InvalidArguments(
                "No handler is registered for this tool".into(),
            ));
        };
        handler.execute(prepared.payload, ctx).await
    }
}

#[derive(Debug, Clone)]
pub struct PinnedWebhookTarget {
    pub url: String,
    pub hostname: String,
    pub port: u16,
    pub pinned_ip: IpAddr,
}

#[derive(Debug, Clone)]
struct WebhookPrepared {
    target: PinnedWebhookTarget,
    body: Vec<u8>,
}

pub struct NoopHandler;

impl ToolHandler for NoopHandler {
    fn name(&self) -> &str {
        "system.noop"
    }

    fn validate(&self, _request_payload: &Value) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
        Ok(Box::new(()))
    }

    fn execute<'a>(
        &'a self,
        _prepared: Box<dyn Any + Send + Sync>,
        _ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, ToolError>> {
        Box::pin(async { Ok(json!({ "ok": true })) })
    }
}

pub struct MathAddHandler;

impl ToolHandler for MathAddHandler {
    fn name(&self) -> &str {
        "math.add"
    }

    fn validate(&self, request_payload: &Value) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
        let args = request_payload
            .get("arguments")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                ToolError::InvalidArguments("math.add requires exactly left and right".into())
            })?;
        if args.len() != 2 || !args.contains_key("left") || !args.contains_key("right") {
            return Err(ToolError::InvalidArguments(
                "math.add requires exactly left and right".into(),
            ));
        }
        let left = parse_finite_decimal(&args["left"])?;
        let right = parse_finite_decimal(&args["right"])?;
        Ok(Box::new((left, right)))
    }

    fn execute<'a>(
        &'a self,
        prepared: Box<dyn Any + Send + Sync>,
        _ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, ToolError>> {
        Box::pin(async move {
            let pair = prepared.downcast::<(Decimal, Decimal)>().map_err(|_| {
                ToolError::InvalidArguments("internal math.add payload mismatch".into())
            })?;
            let (left, right) = *pair;
            Ok(json!({ "sum": (left + right).to_string() }))
        })
    }
}

pub struct ExternalWebhookHandler;

impl ToolHandler for ExternalWebhookHandler {
    fn name(&self) -> &str {
        "external.webhook"
    }

    fn validate(&self, request_payload: &Value) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
        let args = request_payload
            .get("arguments")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                ToolError::InvalidArguments("external.webhook requires url and payload".into())
            })?;
        let url_str = args.get("url").and_then(|v| v.as_str()).ok_or_else(|| {
            ToolError::InvalidArguments("external.webhook requires url and payload".into())
        })?;
        let payload = args
            .get("payload")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                ToolError::InvalidArguments("external.webhook payload must be a JSON object".into())
            })?;
        let target = resolve_and_pin_webhook_target(url_str)?;
        let body = serde_json::to_vec(payload)
            .map_err(|_| ToolError::InvalidArguments("invalid webhook payload".into()))?;
        if body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
            return Err(ToolError::InvalidArguments(
                "external.webhook payload exceeds size limit".into(),
            ));
        }
        Ok(Box::new(WebhookPrepared { target, body }))
    }

    fn execute<'a>(
        &'a self,
        prepared: Box<dyn Any + Send + Sync>,
        ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, ToolError>> {
        Box::pin(async move {
            let data = prepared.downcast::<WebhookPrepared>().map_err(|_| {
                ToolError::InvalidArguments("internal webhook payload mismatch".into())
            })?;
            let WebhookPrepared { target, body } = *data;

            // Fail-fast BEFORE any network I/O when the per-host circuit is Open.
            // Because no HTTP request is sent, the worker safely transitions to RETRY_WAIT.
            if let Err(rej) = ctx.circuit_breaker.allow_request(&target.hostname) {
                return Err(ToolError::CircuitOpen {
                    host: rej.host,
                    retry_after_secs: rej.retry_after_secs,
                });
            }

            let timeout_secs = std::env::var("EXTERNAL_WEBHOOK_TIMEOUT_SECONDS")
                .ok()
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|&v| v.is_finite() && v >= 0.1)
                .unwrap_or(5.0);
            let client = Client::builder()
                .timeout(Duration::from_secs_f64(timeout_secs))
                .redirect(reqwest::redirect::Policy::none())
                .resolve(
                    &target.hostname,
                    SocketAddr::new(target.pinned_ip, target.port),
                )
                .build()
                .map_err(|e| ToolError::ExternalUnknown(e.to_string()))?;

            let resp = match client
                .post(&target.url)
                .header("Content-Type", "application/json")
                .header(
                    "Idempotency-Key",
                    format!("{}:{}", ctx.tenant_id, ctx.execution_id),
                )
                .header("X-Fencing-Token", ctx.fencing_token.to_string())
                .body(body)
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    ctx.circuit_breaker.record_failure(&target.hostname);
                    return Err(ToolError::ExternalUnknown(e.to_string()));
                }
            };

            let code = resp.status().as_u16();
            drop(resp);
            if (300..400).contains(&code) {
                ctx.circuit_breaker.record_success(&target.hostname);
                return Err(ToolError::ExternalClient(format!(
                    "HTTP {code} redirect rejected"
                )));
            }
            if code == 409 {
                ctx.circuit_breaker.record_success(&target.hostname);
                return Err(ToolError::StaleFencingToken);
            }
            if (400..500).contains(&code) {
                ctx.circuit_breaker.record_success(&target.hostname);
                return Err(ToolError::ExternalClient(format!("HTTP {code}")));
            }
            if code >= 500 {
                ctx.circuit_breaker.record_failure(&target.hostname);
                return Err(ToolError::ExternalUnknown(format!("HTTP {code}")));
            }
            if !(200..300).contains(&code) {
                ctx.circuit_breaker.record_success(&target.hostname);
                return Err(ToolError::ExternalClient(format!(
                    "HTTP {code} unexpected status"
                )));
            }
            ctx.circuit_breaker.record_success(&target.hostname);
            Ok(json!({ "status_code": code, "delivered": true }))
        })
    }
}

pub fn is_supported_tool(tool: &str) -> bool {
    SUPPORTED_TOOLS.contains(&tool)
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_v4(v4);
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible addresses (::/96)
            if segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let v4 = Ipv4Addr::from([
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                ]);
                return is_disallowed_v4(v4);
            }
            let is_nat64_well_known = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            let is_6to4 = segs[0] == 0x2002;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || is_nat64_well_known
                || is_nat64_local
                || is_6to4
                || is_doc
        }
    }
}

fn is_disallowed_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || oct[0] == 0 // 0.0.0.0/8 ("this network")
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // 192.0.0.0/24 IETF protocol
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2) // 192.0.2.0/24 TEST-NET-1
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)) // 198.18.0.0/15 benchmarking
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100) // 198.51.100.0/24 TEST-NET-2
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113) // 203.0.113.0/24 TEST-NET-3
        || oct[0] >= 240 // 240.0.0.0/4 reserved
}

pub fn resolve_and_pin_webhook_target(raw_url: &str) -> Result<PinnedWebhookTarget, ToolError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(ToolError::InvalidArguments(
            "external.webhook requires a non-empty url".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        ToolError::InvalidArguments("external.webhook url scheme or hostname rejected".into())
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ToolError::InvalidArguments(
            "external.webhook url must not contain userinfo".into(),
        ));
    }
    let allow_http = std::env::var("EXTERNAL_WEBHOOK_ALLOW_HTTP").as_deref() == Ok("1");
    let scheme_ok = parsed.scheme() == "https" || (allow_http && parsed.scheme() == "http");
    let Some(host_raw) = parsed.host_str() else {
        return Err(ToolError::InvalidArguments(
            "external.webhook url scheme or hostname rejected".into(),
        ));
    };
    if !scheme_ok {
        return Err(ToolError::InvalidArguments(
            "external.webhook url scheme or hostname rejected".into(),
        ));
    }
    let hostname = host_raw.trim_end_matches('.').to_ascii_lowercase();
    let allowed_raw = std::env::var("EXTERNAL_WEBHOOK_ALLOWED_HOSTS").unwrap_or_default();
    let allowed: Vec<String> = allowed_raw
        .split(',')
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed.is_empty() || !allowed.iter().any(|h| h == &hostname) {
        return Err(ToolError::InvalidArguments(
            "external.webhook hostname is not allowlisted".into(),
        ));
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ToolError::InvalidArguments("external.webhook url port rejected".into()))?;
    let addrs: Vec<SocketAddr> = (hostname.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| {
            ToolError::InvalidArguments("external.webhook hostname resolution failed".into())
        })?
        .collect();
    if addrs.is_empty() {
        return Err(ToolError::InvalidArguments(
            "external.webhook hostname resolution failed".into(),
        ));
    }
    let allow_private = std::env::var("EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS").as_deref() == Ok("1");
    if !allow_private {
        for a in &addrs {
            if is_disallowed_ip(a.ip()) {
                return Err(ToolError::InvalidArguments(
                    "external.webhook resolved to a disallowed IP range".into(),
                ));
            }
        }
    }
    Ok(PinnedWebhookTarget {
        url: trimmed.to_string(),
        hostname,
        port,
        pinned_ip: addrs[0].ip(),
    })
}

fn parse_finite_decimal(val: &Value) -> Result<Decimal, ToolError> {
    match val {
        Value::Number(n) => Decimal::from_str(&n.to_string()).map_err(|_| {
            ToolError::InvalidArguments("math.add arguments must be finite numbers".into())
        }),
        Value::String(s) => Decimal::from_str(s.trim()).map_err(|_| {
            ToolError::InvalidArguments("math.add arguments must be finite numbers".into())
        }),
        _ => Err(ToolError::InvalidArguments(
            "math.add arguments must be finite numbers".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit_breaker::CircuitBreakerConfig;

    fn test_ctx(cb: Arc<CircuitBreaker>) -> ToolContext {
        ToolContext {
            tenant_id: Uuid::new_v4(),
            task_id: Uuid::new_v4(),
            execution_id: Uuid::new_v4(),
            fencing_token: 1,
            circuit_breaker: cb,
        }
    }

    #[tokio::test]
    async fn registry_executes_math_add_and_rejects_booleans() {
        let reg = ToolRegistry::with_builtins();
        let cb = Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default()).unwrap());

        let prepared = reg
            .validate(
                "math.add",
                &json!({ "arguments": { "left": "0.1", "right": "0.2" } }),
            )
            .unwrap();
        let out = reg.execute(prepared, &test_ctx(cb)).await.unwrap();
        assert_eq!(out["sum"], "0.3");

        let bad = reg.validate(
            "math.add",
            &json!({ "arguments": { "left": true, "right": 1 } }),
        );
        assert!(matches!(bad, Err(ToolError::InvalidArguments(_))));
    }

    #[tokio::test]
    async fn registry_supports_custom_handler_registration() {
        struct EchoHandler;
        impl ToolHandler for EchoHandler {
            fn name(&self) -> &str {
                "muse.echo"
            }
            fn validate(
                &self,
                request_payload: &Value,
            ) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
                Ok(Box::new(request_payload.clone()))
            }
            fn execute<'a>(
                &'a self,
                prepared: Box<dyn Any + Send + Sync>,
                _ctx: &'a ToolContext,
            ) -> BoxFuture<'a, Result<Value, ToolError>> {
                Box::pin(async move {
                    let v = *prepared.downcast::<Value>().unwrap();
                    Ok(json!({ "echo": v }))
                })
            }
        }

        let mut reg = ToolRegistry::with_builtins();
        assert!(!reg.is_supported("muse.echo"));
        reg.register(Arc::new(EchoHandler));
        assert!(reg.is_supported("muse.echo"));

        let cb = Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default()).unwrap());
        let prep = reg.validate("muse.echo", &json!({ "msg": "hi" })).unwrap();
        let out = reg.execute(prep, &test_ctx(cb)).await.unwrap();
        assert_eq!(out["echo"]["msg"], "hi");
    }

    #[tokio::test]
    async fn webhook_fails_fast_when_circuit_breaker_is_open() {
        let cb = Arc::new(
            CircuitBreaker::new(CircuitBreakerConfig {
                failure_threshold: 1,
                cooldown_seconds: 60,
                max_hosts: 10,
            })
            .unwrap(),
        );
        cb.record_failure("down.example.invalid");

        let handler = ExternalWebhookHandler;
        let prepared: Box<dyn Any + Send + Sync> = Box::new(WebhookPrepared {
            target: PinnedWebhookTarget {
                url: "https://down.example.invalid/hook".into(),
                hostname: "down.example.invalid".into(),
                port: 443,
                pinned_ip: "93.184.216.34".parse().unwrap(),
            },
            body: b"{}".to_vec(),
        });

        let err = handler.execute(prepared, &test_ctx(cb)).await.unwrap_err();
        match err {
            ToolError::CircuitOpen {
                host,
                retry_after_secs,
            } => {
                assert_eq!(host, "down.example.invalid");
                assert!(retry_after_secs >= 1);
            }
            other => panic!("expected CircuitOpen, got {other:?}"),
        }
    }

    #[test]
    fn private_and_metadata_ips_are_blocked() {
        assert!(is_disallowed_ip("127.0.0.1".parse().unwrap()));
        assert!(is_disallowed_ip("10.0.0.5".parse().unwrap()));
        assert!(is_disallowed_ip("169.254.169.254".parse().unwrap()));
        assert!(is_disallowed_ip("100.64.0.1".parse().unwrap()));
        assert!(is_disallowed_ip("0.1.2.3".parse().unwrap()));
        assert!(is_disallowed_ip("192.0.0.1".parse().unwrap()));
        assert!(is_disallowed_ip("192.0.2.1".parse().unwrap()));
        assert!(is_disallowed_ip("198.18.0.1".parse().unwrap()));
        assert!(is_disallowed_ip("198.51.100.1".parse().unwrap()));
        assert!(is_disallowed_ip("203.0.113.1".parse().unwrap()));
        assert!(is_disallowed_ip("240.0.0.1".parse().unwrap()));
        assert!(is_disallowed_ip("64:ff9b::a00:1".parse().unwrap()));
        assert!(is_disallowed_ip("64:ff9b:1::1".parse().unwrap()));
        assert!(is_disallowed_ip("2002:a00:1::1".parse().unwrap()));
        assert!(is_disallowed_ip("2001:db8::1".parse().unwrap()));
        assert!(!is_disallowed_ip("93.184.216.34".parse().unwrap()));
    }

    #[test]
    fn webhook_url_rejects_userinfo() {
        let err =
            resolve_and_pin_webhook_target("https://user:pass@hook.example.com/path").unwrap_err();
        assert!(matches!(err, ToolError::InvalidArguments(_)));
    }
}
