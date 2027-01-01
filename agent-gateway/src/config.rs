use std::{env, path::PathBuf, str::FromStr};

use rust_decimal::Decimal;
use thiserror::Error;

pub const RUNTIME_JWT_AUDIENCE: &str = "agent-gateway-api";
pub const ADMIN_JWT_AUDIENCE: &str = "agent-gateway-admin-api";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid numeric configuration for {name}: {value}")]
    InvalidNumber { name: &'static str, value: String },
    #[error("auth configuration invalid: {0}")]
    InvalidAuth(&'static str),
    #[error("forbidden environment variable for this binary: {0}")]
    ForbiddenEnv(&'static str),
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub bind_addr: String,
    pub metrics_bind_addr: String,
    pub database_url: Option<String>,
    pub admin_database_url: Option<String>,
    pub require_persistence: bool,
    pub jwt_secret: Option<String>,
    pub jwt_allow_hs256: bool,
    pub jwt_jwks_file: Option<PathBuf>,
    pub jwt_jwks_url: Option<String>,
    pub jwt_jwks_allow_http: bool,
    pub jwt_jwks_allowed_hosts: Vec<String>,
    pub jwt_issuer: Option<String>,
    pub jwt_audience: Option<String>,
    pub jwt_jwks_cache_ttl_seconds: u64,
    pub jwt_jwks_refresh_cooldown_seconds: u64,
    pub jwt_jwks_timeout_seconds: u64,
    pub task_context_keyring_file: Option<PathBuf>,
    pub task_context_key_id: Option<String>,
    pub task_context_private_key_pem: Option<String>,
    pub task_context_issuer: Option<String>,
    pub task_context_audience: Option<String>,
    pub max_tool_calls: u32,
    pub max_budget_usd: Decimal,
    pub rate_limit_rps: f64,
    pub rate_limit_burst: u32,
    pub rate_limit_max_entries: usize,
}

impl GatewayConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_env_lookup(|name| env::var(name).ok())
    }

    pub fn from_env_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        // Strict secret/env isolation enforced per binary feature (including empty values).
        #[cfg(feature = "runtime")]
        {
            for forbidden in ["GATEWAY_ADMIN_DATABASE_URL", "DATABASE_URL"] {
                if get(forbidden).is_some() {
                    return Err(ConfigError::ForbiddenEnv(forbidden));
                }
            }
        }
        #[cfg(feature = "admin")]
        {
            for forbidden in [
                "GATEWAY_DATABASE_URL",
                "DATABASE_URL",
                "TASK_CONTEXT_SIGNING_KEYRING_FILE",
                "TASK_CONTEXT_PRIVATE_KEY_PEM",
                "TASK_CONTEXT_KEY_ID",
            ] {
                if get(forbidden).is_some() {
                    return Err(ConfigError::ForbiddenEnv(forbidden));
                }
            }
        }

        let max_tool_calls = parse_u32_with(&get, "AGENT_MAX_TOOL_CALLS", 50)?;
        let max_budget_usd = parse_decimal_with(&get, "AGENT_MAX_BUDGET_USD", "2.0")?;
        let rate_limit_rps = parse_positive_f64_with(&get, "RATE_LIMIT_RPS", 100.0)?;
        let rate_limit_burst = parse_positive_u32_with(&get, "RATE_LIMIT_BURST", 200)?;
        let rate_limit_max_entries =
            parse_positive_usize_with(&get, "RATE_LIMIT_MAX_ENTRIES", 10_000)?;
        let jwt_jwks_cache_ttl_seconds = parse_u64_with(&get, "JWT_JWKS_CACHE_TTL_SECONDS", 300)?;
        let jwt_jwks_refresh_cooldown_seconds =
            parse_u64_with(&get, "JWT_JWKS_REFRESH_COOLDOWN_SECONDS", 5)?;
        let jwt_jwks_timeout_seconds = parse_u64_with(&get, "JWT_JWKS_TIMEOUT_SECONDS", 5)?;
        let jwt_allow_hs256 = parse_allow_hs256(get("JWT_ALLOW_HS256").as_deref());

        let jwt_jwks_file = non_empty(get("JWT_JWKS_FILE")).map(PathBuf::from);
        let jwt_jwks_url = non_empty(get("JWT_JWKS_URL"));
        let jwt_jwks_allow_http = get("JWT_JWKS_ALLOW_HTTP")
            .map(|v| v == "1")
            .unwrap_or(false);
        let jwt_jwks_allowed_hosts = parse_allowed_hosts(get("JWT_JWKS_ALLOWED_HOSTS").as_deref());
        let jwt_issuer = non_empty(get("JWT_ISSUER"));
        let jwt_audience = non_empty(get("JWT_AUDIENCE"));

        if (jwt_jwks_file.is_some() || jwt_jwks_url.is_some())
            && (jwt_issuer.is_none() || jwt_audience.is_none())
        {
            return Err(ConfigError::InvalidAuth(
                "JWT_ISSUER and JWT_AUDIENCE are required in JWKS mode",
            ));
        }

        // Non-interchangeable JWT audiences between runtime and admin binaries.
        #[cfg(feature = "runtime")]
        if jwt_audience.as_deref() == Some(ADMIN_JWT_AUDIENCE) {
            return Err(ConfigError::InvalidAuth(
                "runtime gateway must not use admin JWT_AUDIENCE",
            ));
        }
        #[cfg(feature = "admin")]
        if jwt_audience.as_deref() != Some(ADMIN_JWT_AUDIENCE) {
            return Err(ConfigError::InvalidAuth(
                "admin gateway requires JWT_AUDIENCE=agent-gateway-admin-api",
            ));
        }

        let jwt_secret = non_empty(get("JWT_SECRET"));
        let task_context_keyring_file =
            non_empty(get("TASK_CONTEXT_SIGNING_KEYRING_FILE")).map(PathBuf::from);
        let task_context_key_id = non_empty(get("TASK_CONTEXT_KEY_ID"));
        let task_context_private_key_pem =
            non_empty(get("TASK_CONTEXT_PRIVATE_KEY_PEM")).map(|s| s.replace("\\n", "\n"));
        let task_context_issuer = non_empty(get("TASK_CONTEXT_ISSUER"));
        let task_context_audience = non_empty(get("TASK_CONTEXT_AUDIENCE"));

        Ok(Self {
            bind_addr: non_empty(get("BIND_ADDR")).unwrap_or_else(|| "0.0.0.0:8000".to_string()),
            metrics_bind_addr: non_empty(get("METRICS_BIND_ADDR"))
                .unwrap_or_else(|| "0.0.0.0:9090".to_string()),
            database_url: non_empty(get("GATEWAY_DATABASE_URL")),
            admin_database_url: non_empty(get("GATEWAY_ADMIN_DATABASE_URL")),
            require_persistence: get("GATEWAY_REQUIRE_PERSISTENCE")
                .map(|v| v == "1")
                .unwrap_or(false),
            jwt_secret,
            jwt_allow_hs256,
            jwt_jwks_file,
            jwt_jwks_url,
            jwt_jwks_allow_http,
            jwt_jwks_allowed_hosts,
            jwt_issuer,
            jwt_audience,
            jwt_jwks_cache_ttl_seconds: jwt_jwks_cache_ttl_seconds.max(1),
            jwt_jwks_refresh_cooldown_seconds,
            jwt_jwks_timeout_seconds: jwt_jwks_timeout_seconds.max(1),
            task_context_keyring_file,
            task_context_key_id,
            task_context_private_key_pem,
            task_context_issuer,
            task_context_audience,
            max_tool_calls,
            max_budget_usd,
            rate_limit_rps,
            rate_limit_burst,
            rate_limit_max_entries,
        })
    }

    pub fn is_jwks_mode(&self) -> bool {
        self.jwt_jwks_file.is_some() || self.jwt_jwks_url.is_some()
    }

    pub fn is_auth_configured(&self) -> bool {
        if self.is_jwks_mode() {
            if self.jwt_jwks_file.is_none()
                && let Some(url) = &self.jwt_jwks_url
                && !validate_jwks_url(url, self.jwt_jwks_allow_http, &self.jwt_jwks_allowed_hosts)
            {
                return false;
            }
            return self.jwt_issuer.is_some() && self.jwt_audience.is_some();
        }
        if !self.jwt_allow_hs256 {
            return false;
        }
        self.jwt_secret.is_some() && self.jwt_issuer.is_some() && self.jwt_audience.is_some()
    }
}

pub fn normalize_host(raw: &str) -> Option<String> {
    let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

pub fn parse_allowed_hosts(raw: Option<&str>) -> Vec<String> {
    raw.map(|csv| csv.split(',').filter_map(normalize_host).collect())
        .unwrap_or_default()
}

pub fn validate_jwks_url(url: &str, allow_http: bool, allowed_hosts: &[String]) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    let scheme_ok = match parsed.scheme() {
        "https" => true,
        "http" => allow_http,
        _ => false,
    };
    if !scheme_ok {
        return false;
    }
    let Some(host) = parsed.host_str().and_then(normalize_host) else {
        return false;
    };
    allowed_hosts.is_empty() || allowed_hosts.iter().any(|allowed| allowed == &host)
}

fn parse_allow_hs256(raw: Option<&str>) -> bool {
    raw.map(|v| {
        let trimmed = v.trim();
        trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
    })
    .unwrap_or(false)
}

fn non_empty(raw: Option<String>) -> Option<String> {
    raw.filter(|v| !v.trim().is_empty())
}

fn parse_u32_with(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: u32,
) -> Result<u32, ConfigError> {
    match get(name) {
        Some(raw) if !raw.trim().is_empty() => raw
            .parse::<u32>()
            .map_err(|_| ConfigError::InvalidNumber { name, value: raw }),
        _ => Ok(default),
    }
}

fn parse_u64_with(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: u64,
) -> Result<u64, ConfigError> {
    match get(name) {
        Some(raw) if !raw.trim().is_empty() => raw
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidNumber { name, value: raw }),
        _ => Ok(default),
    }
}

fn parse_decimal_with(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: &str,
) -> Result<Decimal, ConfigError> {
    let raw = non_empty(get(name)).unwrap_or_else(|| default.to_string());
    Decimal::from_str(&raw).map_err(|_| ConfigError::InvalidNumber { name, value: raw })
}

fn parse_positive_f64_with(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: f64,
) -> Result<f64, ConfigError> {
    match get(name) {
        Some(raw) if !raw.trim().is_empty() => {
            let v = raw
                .trim()
                .parse::<f64>()
                .map_err(|_| ConfigError::InvalidNumber {
                    name,
                    value: raw.clone(),
                })?;
            if !v.is_finite() || v <= 0.0 {
                return Err(ConfigError::InvalidNumber { name, value: raw });
            }
            Ok(v)
        }
        _ => Ok(default),
    }
}

fn parse_positive_u32_with(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: u32,
) -> Result<u32, ConfigError> {
    match get(name) {
        Some(raw) if !raw.trim().is_empty() => {
            let v = raw
                .trim()
                .parse::<u32>()
                .map_err(|_| ConfigError::InvalidNumber {
                    name,
                    value: raw.clone(),
                })?;
            if v == 0 {
                return Err(ConfigError::InvalidNumber { name, value: raw });
            }
            Ok(v)
        }
        _ => Ok(default),
    }
}

fn parse_positive_usize_with(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: usize,
) -> Result<usize, ConfigError> {
    match get(name) {
        Some(raw) if !raw.trim().is_empty() => {
            let v = raw
                .trim()
                .parse::<usize>()
                .map_err(|_| ConfigError::InvalidNumber {
                    name,
                    value: raw.clone(),
                })?;
            if v == 0 {
                return Err(ConfigError::InvalidNumber { name, value: raw });
            }
            Ok(v)
        }
        _ => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{
        ADMIN_JWT_AUDIENCE, ConfigError, GatewayConfig, RUNTIME_JWT_AUDIENCE, parse_allow_hs256,
    };

    #[test]
    fn jwt_allow_hs256_defaults_false_and_only_true_or_one_enables() {
        assert!(!parse_allow_hs256(None));
        assert!(!parse_allow_hs256(Some("")));
        assert!(!parse_allow_hs256(Some("false")));
        assert!(!parse_allow_hs256(Some("FALSE")));
        assert!(!parse_allow_hs256(Some("0")));
        assert!(!parse_allow_hs256(Some("yes")));
        assert!(!parse_allow_hs256(Some("enabled")));
        assert!(parse_allow_hs256(Some("true")));
        assert!(parse_allow_hs256(Some("TRUE")));
        assert!(parse_allow_hs256(Some(" True ")));
        assert!(parse_allow_hs256(Some("1")));
    }

    #[test]
    fn rate_limit_config_rejects_non_positive_nan_and_inf() {
        #[cfg(feature = "runtime")]
        let aud = RUNTIME_JWT_AUDIENCE;
        #[cfg(feature = "admin")]
        let aud = ADMIN_JWT_AUDIENCE;

        for bad_rps in ["0", "-1", "-0.5", "NaN", "inf", "-inf", "abc"] {
            let env = HashMap::from([("JWT_AUDIENCE", aud), ("RATE_LIMIT_RPS", bad_rps)]);
            let err = GatewayConfig::from_env_lookup(|k| env.get(k).map(|v| (*v).to_string()))
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidNumber {
                        name: "RATE_LIMIT_RPS",
                        ..
                    }
                ),
                "expected InvalidNumber for RATE_LIMIT_RPS={bad_rps}"
            );
        }
        for (k, bad) in [("RATE_LIMIT_BURST", "0"), ("RATE_LIMIT_MAX_ENTRIES", "0")] {
            let env = HashMap::from([("JWT_AUDIENCE", aud), (k, bad)]);
            let err =
                GatewayConfig::from_env_lookup(|name| env.get(name).map(|v| (*v).to_string()))
                    .unwrap_err();
            assert!(matches!(err, ConfigError::InvalidNumber { name, .. } if name == k));
        }
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn runtime_rejects_forbidden_env_and_admin_audience() {
        let mut env = HashMap::from([
            ("GATEWAY_ADMIN_DATABASE_URL", ""),
            ("JWT_AUDIENCE", RUNTIME_JWT_AUDIENCE),
        ]);
        let err =
            GatewayConfig::from_env_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::ForbiddenEnv("GATEWAY_ADMIN_DATABASE_URL")
        ));

        env.remove("GATEWAY_ADMIN_DATABASE_URL");
        env.insert("DATABASE_URL", "postgresql://x");
        let err =
            GatewayConfig::from_env_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap_err();
        assert!(matches!(err, ConfigError::ForbiddenEnv("DATABASE_URL")));

        env.remove("DATABASE_URL");
        env.insert("JWT_AUDIENCE", ADMIN_JWT_AUDIENCE);
        let err =
            GatewayConfig::from_env_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidAuth(_)));
    }

    #[cfg(feature = "admin")]
    #[test]
    fn admin_rejects_forbidden_env_and_runtime_audience() {
        for forbidden in [
            "GATEWAY_DATABASE_URL",
            "DATABASE_URL",
            "TASK_CONTEXT_SIGNING_KEYRING_FILE",
            "TASK_CONTEXT_PRIVATE_KEY_PEM",
            "TASK_CONTEXT_KEY_ID",
        ] {
            let env = HashMap::from([(forbidden, ""), ("JWT_AUDIENCE", ADMIN_JWT_AUDIENCE)]);
            let err = GatewayConfig::from_env_lookup(|k| env.get(k).map(|v| (*v).to_string()))
                .unwrap_err();
            assert!(matches!(err, ConfigError::ForbiddenEnv(name) if name == forbidden));
        }

        let env = HashMap::from([("JWT_AUDIENCE", RUNTIME_JWT_AUDIENCE)]);
        let err =
            GatewayConfig::from_env_lookup(|k| env.get(k).map(|v| (*v).to_string())).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidAuth(_)));
    }
}
