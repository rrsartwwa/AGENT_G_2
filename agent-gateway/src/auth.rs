use std::{
    collections::HashSet,
    fs,
    path::PathBuf,
    time::{Duration, Instant, SystemTime},
};

use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{Jwk, JwkSet},
};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

use crate::{
    config::{GatewayConfig, validate_jwks_url},
    models::Identity,
};

const ALLOWED_JWKS_ALGORITHMS: [Algorithm; 3] =
    [Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA];
const MAX_JWKS_BYTES: usize = 1_048_576;
const MAX_JWKS_KEYS: usize = 64;
const DEFAULT_STALE_GRACE_SECONDS: u64 = 600;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing bearer token")]
    MissingToken,
    #[error("authentication is not configured")]
    NotConfigured,
    #[error("authentication provider unavailable")]
    ProviderUnavailable,
    #[error("invalid or expired token")]
    InvalidToken,
    #[error("invalid tenant or agent identity")]
    InvalidIdentity,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    tenant_id: String,
    agent_id: String,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[allow(dead_code)]
    iss: Option<String>,
    #[allow(dead_code)]
    aud: Option<serde_json::Value>,
    #[allow(dead_code)]
    exp: u64,
    #[allow(dead_code)]
    iat: u64,
}

enum JwksSource {
    File(PathBuf),
    Url(String),
}

struct JwksCache {
    jwk_set: JwkSet,
    fetched_at: Instant,
    file_mtime: Option<SystemTime>,
    last_forced_refresh: Option<Instant>,
}

pub struct AuthProvider {
    jwks_source: Option<JwksSource>,
    jwks_allow_http: bool,
    jwks_allowed_hosts: Vec<String>,
    hs256_secret: Option<String>,
    allow_hs256: bool,
    issuer: Option<String>,
    audience: Option<String>,
    cache_ttl: Duration,
    refresh_cooldown: Duration,
    stale_grace: Duration,
    http_client: Option<reqwest::Client>,
    cache: RwLock<Option<JwksCache>>,
    refresh_lock: Mutex<()>,
}

impl AuthProvider {
    pub fn from_config(config: &GatewayConfig) -> Result<Self, AuthError> {
        let jwks_source = if let Some(path) = &config.jwt_jwks_file {
            Some(JwksSource::File(path.clone()))
        } else {
            config.jwt_jwks_url.clone().map(JwksSource::Url)
        };

        let http_client = match &jwks_source {
            Some(JwksSource::Url(_)) => Some(
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(config.jwt_jwks_timeout_seconds))
                    .build()
                    .map_err(|_| AuthError::ProviderUnavailable)?,
            ),
            _ => None,
        };

        Ok(Self {
            jwks_source,
            jwks_allow_http: config.jwt_jwks_allow_http,
            jwks_allowed_hosts: config.jwt_jwks_allowed_hosts.clone(),
            hs256_secret: config.jwt_secret.clone(),
            allow_hs256: config.jwt_allow_hs256,
            issuer: config.jwt_issuer.clone(),
            audience: config.jwt_audience.clone(),
            cache_ttl: Duration::from_secs(config.jwt_jwks_cache_ttl_seconds),
            refresh_cooldown: Duration::from_secs(config.jwt_jwks_refresh_cooldown_seconds),
            stale_grace: Duration::from_secs(DEFAULT_STALE_GRACE_SECONDS),
            http_client,
            cache: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        })
    }

    pub fn is_configured(&self) -> bool {
        if let Some(source) = &self.jwks_source {
            if let JwksSource::Url(url) = source
                && !validate_jwks_url(url, self.jwks_allow_http, &self.jwks_allowed_hosts)
            {
                return false;
            }
            return self.issuer.is_some() && self.audience.is_some();
        }
        self.allow_hs256
            && self.hs256_secret.is_some()
            && self.issuer.is_some()
            && self.audience.is_some()
    }

    pub async fn authenticate(&self, authorization: Option<&str>) -> Result<Identity, AuthError> {
        let token = authorization
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or(AuthError::MissingToken)?;

        let claims = if let Some(source) = &self.jwks_source {
            let issuer = self.issuer.as_deref().ok_or(AuthError::NotConfigured)?;
            let audience = self.audience.as_deref().ok_or(AuthError::NotConfigured)?;
            let header = decode_header(token).map_err(|_| AuthError::InvalidToken)?;
            if !ALLOWED_JWKS_ALGORITHMS.contains(&header.alg) {
                return Err(AuthError::InvalidToken);
            }
            let kid = header
                .kid
                .as_deref()
                .filter(|k| !k.is_empty())
                .ok_or(AuthError::InvalidToken)?;
            let jwk = self.find_jwk(source, kid).await?;
            let key = DecodingKey::from_jwk(&jwk).map_err(|_| AuthError::InvalidToken)?;
            let mut validation = Validation::new(header.alg);
            validation.leeway = 0;
            validation.set_issuer(&[issuer]);
            validation.set_audience(&[audience]);
            validation.set_required_spec_claims(&["sub", "exp", "iat", "iss", "aud"]);
            decode::<Claims>(token, &key, &validation)
                .map_err(|_| AuthError::InvalidToken)?
                .claims
        } else {
            if !self.allow_hs256 {
                return Err(AuthError::NotConfigured);
            }
            let issuer = self.issuer.as_deref().ok_or(AuthError::NotConfigured)?;
            let audience = self.audience.as_deref().ok_or(AuthError::NotConfigured)?;
            let secret = self
                .hs256_secret
                .as_deref()
                .ok_or(AuthError::NotConfigured)?;
            let mut validation = Validation::new(Algorithm::HS256);
            validation.leeway = 0;
            validation.validate_exp = true;
            validation.set_issuer(&[issuer]);
            validation.set_audience(&[audience]);
            validation.set_required_spec_claims(&["sub", "exp", "iat", "iss", "aud"]);
            decode::<Claims>(
                token,
                &DecodingKey::from_secret(secret.as_bytes()),
                &validation,
            )
            .map_err(|_| AuthError::InvalidToken)?
            .claims
        };

        if claims.tenant_id.trim().is_empty() || claims.agent_id.trim().is_empty() {
            return Err(AuthError::InvalidIdentity);
        }

        Ok(Identity {
            subject: claims.sub,
            tenant_id: claims.tenant_id,
            agent_id: claims.agent_id,
            permissions: claims.permissions,
            roles: claims.roles,
        })
    }

    async fn find_jwk(&self, source: &JwksSource, kid: &str) -> Result<Jwk, AuthError> {
        let jwk_set = self.ensure_loaded(source, false).await?;
        if let Some(found) = jwk_set.find(kid) {
            return Ok(found.clone());
        }
        let refreshed = self.ensure_loaded(source, true).await?;
        refreshed.find(kid).cloned().ok_or(AuthError::InvalidToken)
    }

    fn validate_jwk_set(raw: &[u8]) -> Result<JwkSet, AuthError> {
        if raw.len() > MAX_JWKS_BYTES {
            return Err(AuthError::ProviderUnavailable);
        }
        let parsed: JwkSet =
            serde_json::from_slice(raw).map_err(|_| AuthError::ProviderUnavailable)?;
        if parsed.keys.is_empty() || parsed.keys.len() > MAX_JWKS_KEYS {
            return Err(AuthError::ProviderUnavailable);
        }
        let mut seen_kids = HashSet::with_capacity(parsed.keys.len());
        for jwk in &parsed.keys {
            if let Some(kid) = jwk.common.key_id.as_deref()
                && !seen_kids.insert(kid)
            {
                return Err(AuthError::ProviderUnavailable);
            }
        }
        Ok(parsed)
    }

    async fn ensure_loaded(&self, source: &JwksSource, force: bool) -> Result<JwkSet, AuthError> {
        let check_cached =
            |cached: &JwksCache, now: Instant, file_mtime: Option<SystemTime>| -> Option<JwkSet> {
                let mtime_changed =
                    matches!(source, JwksSource::File(_)) && cached.file_mtime != file_mtime;
                let ttl_expired = now.duration_since(cached.fetched_at) >= self.cache_ttl;
                let can_force = matches!(source, JwksSource::File(_))
                    || cached
                        .last_forced_refresh
                        .map(|prev| now.duration_since(prev) >= self.refresh_cooldown)
                        .unwrap_or(true);
                if !mtime_changed && !ttl_expired && !(force && can_force) {
                    return Some(cached.jwk_set.clone());
                }
                None
            };

        let now = Instant::now();
        let file_mtime = match source {
            JwksSource::File(path) => fs::metadata(path).ok().and_then(|m| m.modified().ok()),
            JwksSource::Url(_) => None,
        };
        if let Some(cached) = self.cache.read().await.as_ref()
            && let Some(hit) = check_cached(cached, now, file_mtime)
        {
            return Ok(hit);
        }

        // Singleflight mutex prevents thundering herd on IdP JWKS endpoint; double-check under lock.
        let _sf = self.refresh_lock.lock().await;
        let now = Instant::now();
        let file_mtime = match source {
            JwksSource::File(path) => fs::metadata(path).ok().and_then(|m| m.modified().ok()),
            JwksSource::Url(_) => None,
        };
        if let Some(cached) = self.cache.read().await.as_ref()
            && let Some(hit) = check_cached(cached, now, file_mtime)
        {
            return Ok(hit);
        }

        let fetched: Result<JwkSet, AuthError> = match source {
            JwksSource::File(path) => fs::read(path)
                .map_err(|_| AuthError::ProviderUnavailable)
                .and_then(|bytes| Self::validate_jwk_set(&bytes)),
            JwksSource::Url(url) => {
                if !validate_jwks_url(url, self.jwks_allow_http, &self.jwks_allowed_hosts) {
                    Err(AuthError::ProviderUnavailable)
                } else if let Some(client) = self.http_client.as_ref() {
                    match client
                        .get(url)
                        .header("Accept", "application/json")
                        .send()
                        .await
                    {
                        Ok(mut resp) if resp.status().is_success() => {
                            let mut buf = Vec::new();
                            let mut ok = true;
                            while let Ok(Some(chunk)) = resp.chunk().await {
                                if buf.len().saturating_add(chunk.len()) > MAX_JWKS_BYTES {
                                    ok = false;
                                    break;
                                }
                                buf.extend_from_slice(&chunk);
                            }
                            if ok {
                                Self::validate_jwk_set(&buf)
                            } else {
                                Err(AuthError::ProviderUnavailable)
                            }
                        }
                        _ => Err(AuthError::ProviderUnavailable),
                    }
                } else {
                    Err(AuthError::ProviderUnavailable)
                }
            }
        };

        let jwk_set = match fetched {
            Ok(set) => set,
            Err(err) => {
                // Bounded stale-cache fallback on transient IdP outage.
                if let Some(cached) = self.cache.read().await.as_ref()
                    && now.duration_since(cached.fetched_at) <= self.cache_ttl + self.stale_grace
                {
                    return Ok(cached.jwk_set.clone());
                }
                return Err(err);
            }
        };

        let mut guard = self.cache.write().await;
        let last_forced_refresh = if force {
            Some(now)
        } else {
            guard.as_ref().and_then(|c| c.last_forced_refresh)
        };
        *guard = Some(JwksCache {
            jwk_set: jwk_set.clone(),
            fetched_at: now,
            file_mtime,
            last_forced_refresh,
        });
        Ok(jwk_set)
    }
}

#[cfg(test)]
mod tests {
    use rust_decimal::Decimal;

    use super::*;

    fn base_cfg() -> GatewayConfig {
        GatewayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            metrics_bind_addr: "127.0.0.1:0".to_string(),
            database_url: None,
            admin_database_url: None,
            require_persistence: false,
            jwt_secret: None,
            jwt_allow_hs256: false,
            jwt_jwks_file: None,
            jwt_jwks_url: None,
            jwt_jwks_allow_http: false,
            jwt_jwks_allowed_hosts: vec![],
            jwt_issuer: Some("https://idp.example".to_string()),
            jwt_audience: Some("agent-gateway-api".to_string()),
            jwt_jwks_cache_ttl_seconds: 300,
            jwt_jwks_refresh_cooldown_seconds: 0,
            jwt_jwks_timeout_seconds: 5,
            task_context_keyring_file: None,
            task_context_key_id: None,
            task_context_private_key_pem: None,
            task_context_issuer: None,
            task_context_audience: None,
            max_tool_calls: 5,
            max_budget_usd: Decimal::ONE,
            rate_limit_rps: 100.0,
            rate_limit_burst: 200,
            rate_limit_max_entries: 10_000,
        }
    }

    #[test]
    fn jwks_url_rejects_plaintext_http_by_default() {
        let mut cfg = base_cfg();
        cfg.jwt_jwks_url = Some("http://dex:5556/dex/keys".to_string());
        let provider = AuthProvider::from_config(&cfg).expect("provider init");
        assert!(!provider.is_configured());
        assert!(!cfg.is_auth_configured());

        cfg.jwt_jwks_allow_http = true;
        let allowed = AuthProvider::from_config(&cfg).expect("provider init");
        assert!(allowed.is_configured());
    }

    #[tokio::test]
    async fn hs256_requires_issuer_and_audience() {
        let mut cfg = base_cfg();
        cfg.jwt_allow_hs256 = true;
        cfg.jwt_secret = Some("test-hs256-secret-at-least-32-bytes".to_string());
        cfg.jwt_issuer = None;
        let provider = AuthProvider::from_config(&cfg).expect("provider init");
        assert!(!provider.is_configured());
        assert!(!cfg.is_auth_configured());
        assert!(matches!(
            provider.authenticate(Some("Bearer dummy.token.sig")).await,
            Err(AuthError::NotConfigured)
        ));
    }

    #[test]
    fn jwks_validator_rejects_oversized_and_duplicate_kids() {
        let oversized = vec![b' '; MAX_JWKS_BYTES + 1];
        assert!(matches!(
            AuthProvider::validate_jwk_set(&oversized),
            Err(AuthError::ProviderUnavailable)
        ));
        let dup = br#"{"keys":[
            {"kty":"OKP","crv":"Ed25519","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
            {"kty":"OKP","crv":"Ed25519","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
        ]}"#;
        assert!(matches!(
            AuthProvider::validate_jwk_set(dup),
            Err(AuthError::ProviderUnavailable)
        ));
    }

    #[test]
    fn jwks_allowed_hosts_normalizes_and_enforces_fail_closed() {
        let mut cfg = base_cfg();
        cfg.jwt_jwks_url = Some("https://IDP.Example.COM./.well-known/jwks.json".to_string());
        cfg.jwt_jwks_allowed_hosts =
            crate::config::parse_allowed_hosts(Some(" , idp.example.com. , auth.other.local "));
        let allowed = AuthProvider::from_config(&cfg).expect("provider init");
        assert!(cfg.is_auth_configured());
        assert!(allowed.is_configured());

        cfg.jwt_jwks_url = Some("https://evil.example.com/.well-known/jwks.json".to_string());
        let denied = AuthProvider::from_config(&cfg).expect("provider init");
        assert!(!cfg.is_auth_configured());
        assert!(!denied.is_configured());
    }

    #[tokio::test]
    async fn jwks_url_blocks_302_redirect_and_unlisted_host_before_fetch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        // Build a dummy EdDSA header with kid so authenticate reaches JWKS fetch.
        let header_b64 = "eyJhbGciOiJFZERTQSIsImtpZCI6ImsxIn0";
        let payload_b64 = "eyJzdWIiOiJ1MSJ9";
        let fake_tok = format!("Bearer {header_b64}.{payload_b64}.sig");

        // 1. Disallowed host rejected fail-closed without calling the server.
        let mut cfg_blocked = base_cfg();
        cfg_blocked.jwt_jwks_url = Some(format!("http://{addr}/jwks.json"));
        cfg_blocked.jwt_jwks_allow_http = true;
        cfg_blocked.jwt_jwks_allowed_hosts = vec!["idp.allowed.internal".to_string()];
        let prov_blocked = AuthProvider::from_config(&cfg_blocked).unwrap();
        assert!(matches!(
            prov_blocked.authenticate(Some(&fake_tok)).await,
            Err(AuthError::ProviderUnavailable)
        ));

        // 2. Allowed host returning 302 redirect is rejected fail-closed (redirect::Policy::none).
        let mut cfg_redir = base_cfg();
        cfg_redir.jwt_jwks_url = Some(format!("http://{addr}/jwks.json"));
        cfg_redir.jwt_jwks_allow_http = true;
        cfg_redir.jwt_jwks_allowed_hosts = vec!["127.0.0.1".to_string()];
        let prov_redir = AuthProvider::from_config(&cfg_redir).unwrap();
        assert!(matches!(
            prov_redir.authenticate(Some(&fake_tok)).await,
            Err(AuthError::ProviderUnavailable)
        ));
        server.abort();
    }
}
