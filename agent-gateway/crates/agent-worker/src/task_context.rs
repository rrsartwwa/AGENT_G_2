use std::collections::HashMap;

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const TASK_CONTEXT_TYP: &str = "AGW-Task+JWT";
pub const TASK_CONTEXT_VERSION: &str = "1.0";

pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(v) = map.get(k) {
                    sorted.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Number(Number::from(i))
            } else if let Some(u) = n.as_u64() {
                Value::Number(Number::from(u))
            } else if let Some(f) = n.as_f64() {
                if f.is_finite()
                    && f.fract() == 0.0
                    && f >= (i64::MIN as f64)
                    && f <= (i64::MAX as f64)
                {
                    Value::Number(Number::from(f as i64))
                } else {
                    Value::Number(n.clone())
                }
            } else {
                Value::Number(n.clone())
            }
        }
        other => other.clone(),
    }
}

pub fn canonical_args_hash(payload: &Value) -> String {
    let canonical = canonicalize_json(payload);
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(encoded);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("v2:{hex}")
}

#[derive(Debug, Error)]
pub enum TaskContextError {
    #[error("task context verifier misconfigured: {0}")]
    Config(String),
    #[error("task context expired")]
    Expired,
    #[error("invalid task context: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone)]
pub struct TaskContextVerifierConfig {
    pub issuer: String,
    pub audience: String,
    pub public_keys_pem: HashMap<String, String>,
    pub max_lifetime_seconds: i64,
    pub require_args_hash: bool,
}

impl TaskContextVerifierConfig {
    pub fn from_env() -> Result<Self, TaskContextError> {
        let issuer =
            std::env::var("TASK_CONTEXT_ISSUER").unwrap_or_else(|_| "agent-gateway".into());
        let audience =
            std::env::var("TASK_CONTEXT_AUDIENCE").unwrap_or_else(|_| "agent-worker".into());
        let max_lifetime_seconds = std::env::var("TASK_CONTEXT_MAX_LIFETIME_SECONDS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(900);

        let mut public_keys_pem: HashMap<String, String> = HashMap::new();
        if let Ok(raw_json) = std::env::var("TASK_CONTEXT_PUBLIC_KEYS_JSON")
            && !raw_json.trim().is_empty()
        {
            let parsed: HashMap<String, String> = serde_json::from_str(&raw_json).map_err(|e| {
                TaskContextError::Config(format!("invalid TASK_CONTEXT_PUBLIC_KEYS_JSON: {e}"))
            })?;
            public_keys_pem.extend(parsed);
        }
        if let Ok(single_pem) = std::env::var("TASK_CONTEXT_PUBLIC_KEY_PEM")
            && !single_pem.trim().is_empty()
        {
            let kid = std::env::var("TASK_CONTEXT_KEY_ID").unwrap_or_else(|_| "default".into());
            public_keys_pem.insert(kid, single_pem);
        }
        if public_keys_pem.is_empty() {
            return Err(TaskContextError::Config(
                "TASK_CONTEXT_PUBLIC_KEYS_JSON or TASK_CONTEXT_PUBLIC_KEY_PEM is required".into(),
            ));
        }

        let require_args_hash = std::env::var("REQUIRE_ARGS_HASH")
            .ok()
            .map(|v| {
                let t = v.trim();
                t.eq_ignore_ascii_case("true") || t == "1"
            })
            .unwrap_or(false);

        Ok(Self {
            issuer,
            audience,
            public_keys_pem,
            max_lifetime_seconds,
            require_args_hash,
        })
    }
}

#[derive(Debug, Deserialize)]
struct RawTaskContextClaims {
    v: String,
    jti: String,
    iat: i64,
    exp: i64,
    tenant_id: String,
    agent_id: String,
    task_id: String,
    execution_id: String,
    policy_version: String,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    allowed_tools: Vec<String>,
    #[serde(default)]
    args_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedTaskContext {
    pub jti: String,
    pub agent_id: String,
    pub policy_version: String,
    pub permissions: Vec<String>,
    pub allowed_tools: Vec<String>,
}

pub fn verify_task_context(
    token: &str,
    expected_tenant: Uuid,
    expected_task: Uuid,
    expected_execution: Uuid,
    expected_payload: &Value,
    cfg: &TaskContextVerifierConfig,
) -> Result<VerifiedTaskContext, TaskContextError> {
    if cfg.public_keys_pem.is_empty() {
        return Err(TaskContextError::Config("no public keys configured".into()));
    }
    let header = decode_header(token)
        .map_err(|e| TaskContextError::Invalid(format!("malformed JWT header: {e}")))?;
    if header.alg != Algorithm::EdDSA {
        return Err(TaskContextError::Invalid("alg must be EdDSA".into()));
    }
    if header.typ.as_deref() != Some(TASK_CONTEXT_TYP) {
        return Err(TaskContextError::Invalid(format!(
            "typ must be {TASK_CONTEXT_TYP}"
        )));
    }
    let kid = header
        .kid
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TaskContextError::Invalid("missing kid header".into()))?;
    let pem = cfg
        .public_keys_pem
        .get(kid)
        .ok_or_else(|| TaskContextError::Invalid(format!("unknown kid '{kid}'")))?;

    let decoding_key = DecodingKey::from_ed_pem(pem.as_bytes())
        .map_err(|e| TaskContextError::Config(format!("invalid Ed25519 public key: {e}")))?;

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[cfg.issuer.as_str()]);
    validation.set_audience(&[cfg.audience.as_str()]);
    validation.leeway = 5;
    validation.validate_exp = true;

    let decoded =
        decode::<RawTaskContextClaims>(token, &decoding_key, &validation).map_err(|e| {
            match e.kind() {
                jsonwebtoken::errors::ErrorKind::ExpiredSignature => TaskContextError::Expired,
                _ => TaskContextError::Invalid(format!("signature/claims error: {e}")),
            }
        })?;

    let c = decoded.claims;
    if c.v != TASK_CONTEXT_VERSION {
        return Err(TaskContextError::Invalid(format!(
            "unsupported context version '{}'",
            c.v
        )));
    }
    if c.exp - c.iat > cfg.max_lifetime_seconds || c.exp <= c.iat {
        return Err(TaskContextError::Invalid(
            "context lifetime exceeds max_lifetime_seconds".into(),
        ));
    }
    if c.tenant_id != expected_tenant.to_string()
        || c.task_id != expected_task.to_string()
        || c.execution_id != expected_execution.to_string()
    {
        return Err(TaskContextError::Invalid(
            "context tenant/task/execution binding mismatch".into(),
        ));
    }

    match c.args_hash.as_deref() {
        Some(token_hash) => {
            let expected_hash = canonical_args_hash(expected_payload);
            if token_hash != expected_hash {
                return Err(TaskContextError::Invalid(
                    "context args_hash mismatch".into(),
                ));
            }
        }
        None if cfg.require_args_hash => {
            return Err(TaskContextError::Invalid(
                "missing required args_hash claim".into(),
            ));
        }
        None => {}
    }

    Ok(VerifiedTaskContext {
        jti: c.jti,
        agent_id: c.agent_id,
        policy_version: c.policy_version,
        permissions: c.permissions,
        allowed_tools: c.allowed_tools,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use rand_core::OsRng;
    use serde::Serialize;

    #[derive(Serialize)]
    struct TestClaims {
        v: String,
        iss: String,
        aud: String,
        sub: String,
        jti: String,
        iat: i64,
        exp: i64,
        tenant_id: String,
        agent_id: String,
        task_id: String,
        execution_id: String,
        policy_version: String,
        permissions: Vec<String>,
        allowed_tools: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        args_hash: Option<String>,
    }

    #[test]
    fn verifies_eddsa_task_context_and_rejects_mismatched_execution() {
        let sk = SigningKey::generate(&mut OsRng);
        let priv_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let pub_pem = sk
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();

        let tenant = Uuid::new_v4();
        let agent = Uuid::new_v4();
        let task = Uuid::new_v4();
        let exec = Uuid::new_v4();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let payload = serde_json::json!({
            "action": "add",
            "arguments": {"b": 2.0, "a": 1, "nested": {"z": 10.0, "a": "ok"}}
        });
        let equivalent_payload = serde_json::json!({
            "arguments": {"a": 1.0, "b": 2, "nested": {"a": "ok", "z": 10}},
            "action": "add"
        });
        let tampered_payload = serde_json::json!({
            "action": "add",
            "arguments": {"a": 999, "b": 2}
        });

        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(TASK_CONTEXT_TYP.into());
        header.kid = Some("k1".into());

        let sign_with = |args_hash: Option<String>| {
            encode(
                &header,
                &TestClaims {
                    v: "1.0".into(),
                    iss: "agent-gateway".into(),
                    aud: "agent-worker".into(),
                    sub: "u1".into(),
                    jti: Uuid::new_v4().to_string(),
                    iat: now,
                    exp: now + 300,
                    tenant_id: tenant.to_string(),
                    agent_id: agent.to_string(),
                    task_id: task.to_string(),
                    execution_id: exec.to_string(),
                    policy_version: "v1".into(),
                    permissions: vec!["tools:execute".into(), "tool:math.add".into()],
                    allowed_tools: vec!["math.add".into()],
                    args_hash,
                },
                &EncodingKey::from_ed_pem(priv_pem.as_bytes()).unwrap(),
            )
            .unwrap()
        };

        let mut keys = HashMap::new();
        keys.insert("k1".into(), pub_pem);
        let cfg_optional = TaskContextVerifierConfig {
            issuer: "agent-gateway".into(),
            audience: "agent-worker".into(),
            public_keys_pem: keys.clone(),
            max_lifetime_seconds: 900,
            require_args_hash: false,
        };
        let cfg_required = TaskContextVerifierConfig {
            issuer: "agent-gateway".into(),
            audience: "agent-worker".into(),
            public_keys_pem: keys,
            max_lifetime_seconds: 900,
            require_args_hash: true,
        };

        // 1. Token WITH args_hash -> ALLOW for canonical-equivalent payload (key order & 1.0 vs 1).
        let tok_with_hash = sign_with(Some(canonical_args_hash(&payload)));
        let verified = verify_task_context(
            &tok_with_hash,
            tenant,
            task,
            exec,
            &equivalent_payload,
            &cfg_optional,
        )
        .unwrap();
        assert_eq!(verified.agent_id, agent.to_string());
        assert_eq!(verified.policy_version, "v1");

        // 2. Tampered payload with args_hash present -> DENIED even when REQUIRE_ARGS_HASH=false.
        let err_tampered = verify_task_context(
            &tok_with_hash,
            tenant,
            task,
            exec,
            &tampered_payload,
            &cfg_optional,
        )
        .unwrap_err();
        assert!(matches!(err_tampered, TaskContextError::Invalid(_)));

        // 3. Token WITHOUT args_hash -> ALLOW when REQUIRE_ARGS_HASH=false, DENIED when true.
        let tok_no_hash = sign_with(None);
        assert!(
            verify_task_context(&tok_no_hash, tenant, task, exec, &payload, &cfg_optional).is_ok()
        );
        let err_missing =
            verify_task_context(&tok_no_hash, tenant, task, exec, &payload, &cfg_required)
                .unwrap_err();
        assert!(matches!(err_missing, TaskContextError::Invalid(_)));

        // 4. Mismatched execution_id must fail.
        let err = verify_task_context(
            &tok_with_hash,
            tenant,
            task,
            Uuid::new_v4(),
            &payload,
            &cfg_optional,
        )
        .unwrap_err();
        assert!(matches!(err, TaskContextError::Invalid(_)));
    }
}
