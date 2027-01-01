use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::tools::{BoxFuture, ToolContext, ToolError, ToolHandler, is_disallowed_ip};

pub const DEFAULT_MCP_TIMEOUT_SECONDS: f64 = 10.0;
pub const MAX_MCP_PARAMS_BYTES: usize = 32 * 1024;
pub const MAX_MCP_RESPONSE_BYTES: usize = 256 * 1024;
const RESERVED_TOOL_NAMES: &[&str] = &[
    "mcp.call",
    "system.noop",
    "math.add",
    "external.webhook",
    "workspace.read",
    "workspace.write",
    "vault.read",
];

#[derive(Debug, Clone, Deserialize)]
struct RawMcpConfig {
    #[serde(default)]
    servers: HashMap<String, RawMcpServer>,
    #[serde(default)]
    tools: HashMap<String, RawMcpToolMapping>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawMcpServer {
    url: String,
    #[serde(default)]
    token_file: Option<PathBuf>,
    #[serde(default)]
    timeout_seconds: Option<f64>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawMcpToolMapping {
    server: String,
    method: String,
    #[serde(default)]
    mcp_tool: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct McpSecurityPolicy {
    pub allow_http: bool,
    pub allow_private_ips: bool,
    pub allowed_hosts: Vec<String>,
}

impl McpSecurityPolicy {
    pub fn from_env() -> Self {
        let allow_http = std::env::var("MCP_ALLOW_HTTP").as_deref() == Ok("1");
        let allow_private_ips = std::env::var("MCP_ALLOW_PRIVATE_IPS").as_deref() == Ok("1");
        let allowed_hosts = std::env::var("MCP_ALLOWED_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            allow_http,
            allow_private_ips,
            allowed_hosts,
        }
    }
}

#[derive(Clone)]
pub struct ResolvedMcpTool {
    pub tool_name: String,
    pub server_alias: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub allow_private_ips: bool,
    pub method: String,
    pub mcp_tool: Option<String>,
    pub bearer_token: Option<String>,
    pub timeout_seconds: f64,
}

impl fmt::Debug for ResolvedMcpTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedMcpTool")
            .field("tool_name", &self.tool_name)
            .field("server_alias", &self.server_alias)
            .field("url", &self.url)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("allow_private_ips", &self.allow_private_ips)
            .field("method", &self.method)
            .field("mcp_tool", &self.mcp_tool)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_seconds", &self.timeout_seconds)
            .finish()
    }
}

#[derive(Debug, Clone, Default)]
pub struct McpConfig {
    pub tools: Vec<ResolvedMcpTool>,
}

impl McpConfig {
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("MCP_SERVERS_JSON") {
            Err(std::env::VarError::NotPresent) => Ok(Self::default()),
            Err(e) => Err(format!("invalid MCP_SERVERS_JSON: {e}")),
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Ok(Self::default());
                }
                let policy = McpSecurityPolicy::from_env();
                Self::parse_json_with_policy(trimmed, &policy)
            }
        }
    }

    pub fn parse_json(raw: &str) -> Result<Self, String> {
        Self::parse_json_with_policy(raw, &McpSecurityPolicy::default())
    }

    pub fn parse_json_with_policy(raw: &str, policy: &McpSecurityPolicy) -> Result<Self, String> {
        let parsed: RawMcpConfig =
            serde_json::from_str(raw).map_err(|e| format!("invalid MCP_SERVERS_JSON: {e}"))?;

        let mut resolved_servers: HashMap<String, (String, String, u16, Option<String>, f64)> =
            HashMap::new();
        for (alias, srv) in parsed.servers {
            let alias_trim = alias.trim();
            if alias_trim.is_empty() {
                return Err("MCP server alias cannot be empty".into());
            }
            let url = Url::parse(srv.url.trim())
                .map_err(|_| format!("invalid URL for MCP server '{alias_trim}'"))?;
            if !url.username().is_empty() || url.password().is_some() {
                return Err(format!(
                    "MCP server '{alias_trim}' URL must not contain userinfo"
                ));
            }
            let scheme_ok =
                url.scheme() == "https" || (policy.allow_http && url.scheme() == "http");
            if !scheme_ok {
                return Err(format!(
                    "MCP server '{alias_trim}' URL must use https:// (unless MCP_ALLOW_HTTP=1)"
                ));
            }
            let host = url
                .host_str()
                .ok_or_else(|| format!("MCP server '{alias_trim}' URL missing host"))?
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !policy.allowed_hosts.is_empty()
                && !policy.allowed_hosts.iter().any(|allowed| {
                    allowed.trim().trim_end_matches('.').to_ascii_lowercase() == host
                })
            {
                return Err(format!(
                    "MCP server '{alias_trim}' host '{host}' is not in MCP_ALLOWED_HOSTS"
                ));
            }
            let port = url
                .port_or_known_default()
                .ok_or_else(|| format!("MCP server '{alias_trim}' URL port rejected"))?;
            let timeout = srv.timeout_seconds.unwrap_or(DEFAULT_MCP_TIMEOUT_SECONDS);
            if !timeout.is_finite() || timeout < 0.1 {
                return Err(format!(
                    "MCP server '{alias_trim}' timeout_seconds must be finite and >= 0.1"
                ));
            }
            let token = if let Some(tf) = srv.token_file {
                let content = fs::read_to_string(&tf).map_err(|e| {
                    format!("failed reading token_file for MCP server '{alias_trim}': {e}")
                })?;
                let tok = content.trim().to_string();
                if tok.is_empty() {
                    return Err(format!("token_file for MCP server '{alias_trim}' is empty"));
                }
                Some(tok)
            } else {
                None
            };
            resolved_servers.insert(
                alias_trim.to_string(),
                (url.to_string(), host, port, token, timeout),
            );
        }

        let mut tools = Vec::with_capacity(parsed.tools.len());
        for (tool_name, mapping) in parsed.tools {
            let name_trim = tool_name.trim();
            if name_trim.is_empty() {
                return Err("MCP tool name cannot be empty".into());
            }
            if RESERVED_TOOL_NAMES.contains(&name_trim) {
                return Err(format!(
                    "MCP tool name '{name_trim}' is reserved or disallowed (use granular 1:1 tool names)"
                ));
            }
            let method_trim = mapping.method.trim();
            if method_trim.is_empty() {
                return Err(format!(
                    "MCP tool '{name_trim}' requires a non-empty method"
                ));
            }
            let server_alias = mapping.server.trim();
            let Some((url, host, port, bearer_token, timeout_seconds)) =
                resolved_servers.get(server_alias)
            else {
                return Err(format!(
                    "MCP tool '{name_trim}' references unknown server alias '{server_alias}'"
                ));
            };
            let mcp_tool = mapping
                .mcp_tool
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            tools.push(ResolvedMcpTool {
                tool_name: name_trim.to_string(),
                server_alias: server_alias.to_string(),
                url: url.clone(),
                host: host.clone(),
                port: *port,
                allow_private_ips: policy.allow_private_ips,
                method: method_trim.to_string(),
                mcp_tool,
                bearer_token: bearer_token.clone(),
                timeout_seconds: *timeout_seconds,
            });
        }

        Ok(Self { tools })
    }
}

pub struct McpToolHandler {
    spec: ResolvedMcpTool,
}

impl McpToolHandler {
    pub fn new(spec: ResolvedMcpTool) -> Self {
        Self { spec }
    }
}

impl ToolHandler for McpToolHandler {
    fn name(&self) -> &str {
        &self.spec.tool_name
    }

    fn validate(&self, request_payload: &Value) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
        let params = match request_payload.get("arguments") {
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                return Err(ToolError::InvalidArguments(format!(
                    "{} arguments must be a JSON object",
                    self.spec.tool_name
                )));
            }
            None => json!({}),
        };
        let encoded = serde_json::to_vec(&params)
            .map_err(|_| ToolError::InvalidArguments("invalid MCP arguments".into()))?;
        if encoded.len() > MAX_MCP_PARAMS_BYTES {
            return Err(ToolError::InvalidArguments(format!(
                "{} arguments exceed limit of {MAX_MCP_PARAMS_BYTES} bytes",
                self.spec.tool_name
            )));
        }
        Ok(Box::new(params))
    }

    fn execute<'a>(
        &'a self,
        prepared: Box<dyn Any + Send + Sync>,
        ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, ToolError>> {
        Box::pin(async move {
            let agent_params = *prepared
                .downcast::<Value>()
                .map_err(|_| ToolError::InvalidArguments("internal MCP payload mismatch".into()))?;

            // Fail-fast BEFORE any network I/O when the per-host circuit is Open.
            if let Err(rej) = ctx.circuit_breaker.allow_request(&self.spec.host) {
                return Err(ToolError::CircuitOpen {
                    host: rej.host,
                    retry_after_secs: rej.retry_after_secs,
                });
            }

            let rpc_params = match &self.spec.mcp_tool {
                Some(tool_id) => json!({
                    "name": tool_id,
                    "arguments": agent_params,
                }),
                None => agent_params,
            };
            let rpc_body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": ctx.execution_id.to_string(),
                "method": self.spec.method,
                "params": rpc_params,
            }))
            .map_err(|_| ToolError::InvalidArguments("failed encoding JSON-RPC body".into()))?;

            let addrs: Vec<SocketAddr> = (self.spec.host.as_str(), self.spec.port)
                .to_socket_addrs()
                .map_err(|_| ToolError::InvalidArguments("MCP hostname resolution failed".into()))?
                .collect();
            if addrs.is_empty() {
                return Err(ToolError::InvalidArguments(
                    "MCP hostname resolution failed".into(),
                ));
            }
            if !self.spec.allow_private_ips {
                for a in &addrs {
                    if is_disallowed_ip(a.ip()) {
                        return Err(ToolError::InvalidArguments(
                            "MCP server resolved to a disallowed IP range".into(),
                        ));
                    }
                }
            }
            let pinned_ip = addrs[0].ip();

            let client = Client::builder()
                .timeout(Duration::from_secs_f64(self.spec.timeout_seconds))
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .resolve(&self.spec.host, SocketAddr::new(pinned_ip, self.spec.port))
                .build()
                .map_err(|e| ToolError::ExternalUnknown(e.to_string()))?;

            let mut req = client
                .post(&self.spec.url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header(
                    "Idempotency-Key",
                    format!("{}:{}", ctx.tenant_id, ctx.execution_id),
                )
                .header("X-Fencing-Token", ctx.fencing_token.to_string())
                .body(rpc_body);
            if let Some(tok) = &self.spec.bearer_token {
                req = req.header("Authorization", format!("Bearer {tok}"));
            }

            let mut resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    ctx.circuit_breaker.record_failure(&self.spec.host);
                    return Err(ToolError::ExternalUnknown(e.to_string()));
                }
            };

            let code = resp.status().as_u16();
            if (300..400).contains(&code) {
                ctx.circuit_breaker.record_success(&self.spec.host);
                return Err(ToolError::ExternalClient(format!(
                    "HTTP {code} redirect rejected"
                )));
            }
            if code == 409 {
                ctx.circuit_breaker.record_success(&self.spec.host);
                return Err(ToolError::StaleFencingToken);
            }
            if (400..500).contains(&code) {
                ctx.circuit_breaker.record_success(&self.spec.host);
                return Err(ToolError::ExternalClient(format!("HTTP {code}")));
            }
            if code >= 500 {
                ctx.circuit_breaker.record_failure(&self.spec.host);
                return Err(ToolError::ExternalUnknown(format!("HTTP {code}")));
            }
            if !(200..300).contains(&code) {
                ctx.circuit_breaker.record_success(&self.spec.host);
                return Err(ToolError::ExternalClient(format!(
                    "HTTP {code} unexpected status"
                )));
            }

            let mut body_bytes = Vec::new();
            while let Some(chunk) = match resp.chunk().await {
                Ok(c) => c,
                Err(e) => {
                    ctx.circuit_breaker.record_failure(&self.spec.host);
                    return Err(ToolError::ExternalUnknown(e.to_string()));
                }
            } {
                if body_bytes.len().saturating_add(chunk.len()) > MAX_MCP_RESPONSE_BYTES {
                    ctx.circuit_breaker.record_failure(&self.spec.host);
                    return Err(ToolError::ExternalUnknown(
                        "MCP response exceeds size limit".into(),
                    ));
                }
                body_bytes.extend_from_slice(&chunk);
            }

            ctx.circuit_breaker.record_success(&self.spec.host);
            let parsed: Value = serde_json::from_slice(&body_bytes).map_err(|_| {
                ToolError::ExternalUnknown("MCP server returned invalid JSON-RPC response".into())
            })?;
            if let Some(err_obj) = parsed.get("error") {
                let msg = err_obj
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("JSON-RPC error");
                return Err(ToolError::ExternalClient(format!("MCP error: {msg}")));
            }
            Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitState};

    fn test_ctx(cb: Arc<CircuitBreaker>) -> ToolContext {
        ToolContext {
            tenant_id: Uuid::new_v4(),
            task_id: Uuid::new_v4(),
            execution_id: Uuid::new_v4(),
            fencing_token: 7,
            circuit_breaker: cb,
        }
    }

    #[test]
    fn debug_redacts_bearer_token() {
        let secret = "sk-live-super-secret-mcp-token-999";
        let cfg = McpConfig {
            tools: vec![ResolvedMcpTool {
                tool_name: "gmail.search".into(),
                server_alias: "gmail".into(),
                url: "http://127.0.0.1:18101/mcp".into(),
                host: "127.0.0.1".into(),
                port: 18101,
                allow_private_ips: false,
                method: "tools/call".into(),
                mcp_tool: Some("gmail_search".into()),
                bearer_token: Some(secret.into()),
                timeout_seconds: 10.0,
            }],
        };
        let rendered = format!("{cfg:?}");
        assert!(
            !rendered.contains(secret),
            "Debug output must never expose bearer_token"
        );
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_generic_mcp_call_and_unknown_server_alias() {
        let dev_policy = McpSecurityPolicy {
            allow_http: true,
            allow_private_ips: true,
            allowed_hosts: vec![],
        };
        let generic = r#"{
            "servers": { "gmail": { "url": "http://127.0.0.1:18101/mcp" } },
            "tools": { "mcp.call": { "server": "gmail", "method": "tools/call" } }
        }"#;
        assert!(McpConfig::parse_json_with_policy(generic, &dev_policy).is_err());

        let unknown = r#"{
            "servers": {},
            "tools": { "gmail.search": { "server": "missing", "method": "tools/call" } }
        }"#;
        assert!(McpConfig::parse_json_with_policy(unknown, &dev_policy).is_err());
    }

    #[tokio::test]
    async fn enforces_https_no_userinfo_allowlist_and_private_ip_block_by_default() {
        let http_cfg = r#"{
            "servers": { "gmail": { "url": "http://mcp.example.com/mcp" } },
            "tools": { "gmail.search": { "server": "gmail", "method": "tools/call" } }
        }"#;
        assert!(McpConfig::parse_json(http_cfg).is_err());

        let userinfo_cfg = r#"{
            "servers": { "gmail": { "url": "https://user:pass@mcp.example.com/mcp" } },
            "tools": { "gmail.search": { "server": "gmail", "method": "tools/call" } }
        }"#;
        assert!(McpConfig::parse_json(userinfo_cfg).is_err());

        let allowlist_policy = McpSecurityPolicy {
            allow_http: false,
            allow_private_ips: false,
            allowed_hosts: vec!["allowed.example.com".into()],
        };
        let unlisted_cfg = r#"{
            "servers": { "gmail": { "url": "https://evil.example.com/mcp" } },
            "tools": { "gmail.search": { "server": "gmail", "method": "tools/call" } }
        }"#;
        assert!(McpConfig::parse_json_with_policy(unlisted_cfg, &allowlist_policy).is_err());

        let cb = Arc::new(CircuitBreaker::new(CircuitBreakerConfig::default()).unwrap());
        for private_ip in ["127.0.0.1", "169.254.169.254"] {
            let private_cfg = format!(
                r#"{{
                    "servers": {{ "meta": {{ "url": "https://{private_ip}/latest/meta-data" }} }},
                    "tools": {{ "meta.read": {{ "server": "meta", "method": "tools/call" }} }}
                }}"#
            );
            let parsed = McpConfig::parse_json(&private_cfg).unwrap();
            let h = McpToolHandler::new(parsed.tools[0].clone());
            let prep = h.validate(&json!({ "arguments": {} })).unwrap();
            assert!(matches!(
                h.execute(prep, &test_ctx(cb.clone())).await,
                Err(ToolError::InvalidArguments(_))
            ));
        }
    }

    #[tokio::test]
    async fn mcp_handler_handles_200_302_500_and_circuit_open() {
        let dev_policy = McpSecurityPolicy {
            allow_http: true,
            allow_private_ips: true,
            allowed_hosts: vec![],
        };
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(_) => {
                // Sandboxed environments without loopback bind fall back to CircuitOpen check only.
                let cfg = McpConfig::parse_json_with_policy(
                    r#"{
                        "servers": { "gmail": { "url": "http://mcp.local.invalid:18101/mcp" } },
                        "tools": { "gmail.search": { "server": "gmail", "method": "tools/call", "mcp_tool": "gmail_search" } }
                    }"#,
                    &dev_policy,
                )
                .unwrap();
                let cb = Arc::new(
                    CircuitBreaker::new(CircuitBreakerConfig {
                        failure_threshold: 1,
                        cooldown_seconds: 60,
                        max_hosts: 10,
                    })
                    .unwrap(),
                );
                cb.record_failure("mcp.local.invalid");
                let h = McpToolHandler::new(cfg.tools[0].clone());
                let prep = h
                    .validate(&json!({ "arguments": { "q": "security" } }))
                    .unwrap();
                assert!(matches!(
                    h.execute(prep, &test_ctx(cb)).await,
                    Err(ToolError::CircuitOpen { .. })
                ));
                return;
            }
        };
        let addr = listener.local_addr().unwrap();

        let app = Router::new()
            .route(
                "/ok",
                post(|body: String| async move {
                    let v: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(v["method"], "tools/call");
                    assert_eq!(v["params"]["name"], "gmail_search");
                    assert_eq!(v["params"]["arguments"]["q"], "inbox");
                    (
                        StatusCode::OK,
                        json!({ "jsonrpc": "2.0", "id": v["id"], "result": { "hits": 3 } })
                            .to_string(),
                    )
                }),
            )
            .route(
                "/redir",
                post(|| async {
                    (
                        StatusCode::FOUND,
                        [("location", "http://169.254.169.254/latest")],
                        "",
                    )
                }),
            )
            .route(
                "/boom",
                post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "upstream error") }),
            );

        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let raw_cfg = format!(
            r#"{{
                "servers": {{
                    "ok_srv": {{ "url": "http://{addr}/ok" }},
                    "redir_srv": {{ "url": "http://{addr}/redir" }},
                    "boom_srv": {{ "url": "http://{addr}/boom" }}
                }},
                "tools": {{
                    "gmail.search": {{ "server": "ok_srv", "method": "tools/call", "mcp_tool": "gmail_search" }},
                    "calendar.list": {{ "server": "redir_srv", "method": "tools/call", "mcp_tool": "calendar_list" }},
                    "gmail.send": {{ "server": "boom_srv", "method": "tools/call", "mcp_tool": "gmail_send" }}
                }}
            }}"#
        );
        let cfg = McpConfig::parse_json_with_policy(&raw_cfg, &dev_policy).unwrap();
        let by_name: HashMap<String, ResolvedMcpTool> = cfg
            .tools
            .into_iter()
            .map(|t| (t.tool_name.clone(), t))
            .collect();

        let cb = Arc::new(
            CircuitBreaker::new(CircuitBreakerConfig {
                failure_threshold: 1,
                cooldown_seconds: 60,
                max_hosts: 10,
            })
            .unwrap(),
        );

        // 1. 200 OK
        let h_ok = McpToolHandler::new(by_name["gmail.search"].clone());
        let prep_ok = h_ok
            .validate(&json!({ "arguments": { "q": "inbox" } }))
            .unwrap();
        let out = h_ok.execute(prep_ok, &test_ctx(cb.clone())).await.unwrap();
        assert_eq!(out["hits"], 3);

        // 2. 302 Redirect rejected as ExternalClient (does NOT follow redirect)
        let h_redir = McpToolHandler::new(by_name["calendar.list"].clone());
        let prep_redir = h_redir.validate(&json!({ "arguments": {} })).unwrap();
        assert!(matches!(
            h_redir.execute(prep_redir, &test_ctx(cb.clone())).await,
            Err(ToolError::ExternalClient(_))
        ));

        // 3. 500 -> ExternalUnknown + trips CircuitBreaker to Open
        let h_boom = McpToolHandler::new(by_name["gmail.send"].clone());
        let prep_boom = h_boom.validate(&json!({ "arguments": {} })).unwrap();
        assert!(matches!(
            h_boom.execute(prep_boom, &test_ctx(cb.clone())).await,
            Err(ToolError::ExternalUnknown(_))
        ));
        assert_eq!(cb.state_of("127.0.0.1"), CircuitState::Open);

        // 4. Subsequent call fails fast with CircuitOpen (RETRY_WAIT path, no HTTP sent)
        let prep_cb = h_ok
            .validate(&json!({ "arguments": { "q": "inbox" } }))
            .unwrap();
        assert!(matches!(
            h_ok.execute(prep_cb, &test_ctx(cb.clone())).await,
            Err(ToolError::CircuitOpen { .. })
        ));

        srv.abort();
    }
}
