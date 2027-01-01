use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::RwLock,
    time::{SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{
    SigningKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey, spki::der::pem::LineEnding},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Recursively canonicalize JSON so PostgreSQL `jsonb` round-trips (key order, `1.0` vs `1`)
/// produce an identical SHA-256 digest in both `agent-gateway` and `agent-worker`.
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

pub const TASK_CONTEXT_VERSION: &str = "1.0";
pub const TASK_CONTEXT_TYP: &str = "AGW-Task+JWT";
pub const MAX_TASK_CONTEXT_LIFETIME_SECONDS: i64 = 900;

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("task context signing key is not configured")]
    NotConfigured,
    #[error("failed to read signing keyring: {0}")]
    Io(String),
    #[error("invalid signing keyring: {0}")]
    InvalidKeyring(String),
    #[error("invalid task context claim: {0}")]
    InvalidClaim(&'static str),
    #[error("jwt encoding failed: {0}")]
    Encode(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TaskContextClaims {
    pub v: String,
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub agent_id: String,
    pub tenant_id: String,
    pub task_id: String,
    pub execution_id: String,
    pub jti: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub permissions: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub policy_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_hash: Option<String>,
}

pub struct TaskContextInput<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub subject: &'a str,
    pub agent_id: Uuid,
    pub tenant_id: Uuid,
    pub task_id: Uuid,
    pub execution_id: Uuid,
    pub permissions: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub policy_version: &'a str,
    pub args_hash: Option<String>,
    pub lifetime_seconds: i64,
    pub now: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct KeyringFile {
    active_kid: String,
    keys: HashMap<String, String>,
}

struct CachedKeyring {
    mtime: Option<SystemTime>,
    active_kid: String,
    keys: HashMap<String, String>,
}

#[derive(Clone)]
enum KeyringSource {
    File(PathBuf),
    Static { kid: String, pem: String },
    None,
}

pub struct SigningKeyringProvider {
    source: KeyringSource,
    cache: RwLock<Option<CachedKeyring>>,
}

impl SigningKeyringProvider {
    pub fn from_file(path: PathBuf) -> Self {
        Self {
            source: KeyringSource::File(path),
            cache: RwLock::new(None),
        }
    }

    pub fn from_static(kid: String, pem: String) -> Self {
        Self {
            source: KeyringSource::Static { kid, pem },
            cache: RwLock::new(None),
        }
    }

    pub fn unconfigured() -> Self {
        Self {
            source: KeyringSource::None,
            cache: RwLock::new(None),
        }
    }

    pub fn load_active_key(&self) -> Result<(String, String), SignerError> {
        match &self.source {
            KeyringSource::None => Err(SignerError::NotConfigured),
            KeyringSource::Static { kid, pem } => {
                if kid.trim().is_empty() || pem.trim().is_empty() {
                    return Err(SignerError::NotConfigured);
                }
                Ok((kid.clone(), pem.replace("\\n", "\n")))
            }
            KeyringSource::File(path) => {
                let mtime = fs::metadata(path)
                    .map_err(|e| SignerError::Io(e.to_string()))?
                    .modified()
                    .ok();
                if let Ok(guard) = self.cache.read()
                    && let Some(cached) = guard.as_ref()
                    && cached.mtime == mtime
                    && let Some(pem) = cached.keys.get(&cached.active_kid)
                {
                    return Ok((cached.active_kid.clone(), pem.clone()));
                }

                let raw = fs::read_to_string(path).map_err(|e| SignerError::Io(e.to_string()))?;
                let parsed: KeyringFile = serde_json::from_str(&raw)
                    .map_err(|e| SignerError::InvalidKeyring(e.to_string()))?;
                if parsed.active_kid.trim().is_empty() {
                    return Err(SignerError::InvalidKeyring("missing active_kid".into()));
                }
                let pem = parsed
                    .keys
                    .get(&parsed.active_kid)
                    .ok_or_else(|| {
                        SignerError::InvalidKeyring("active_kid missing in keys".into())
                    })?
                    .replace("\\n", "\n");
                let active_kid = parsed.active_kid.clone();
                if let Ok(mut guard) = self.cache.write() {
                    *guard = Some(CachedKeyring {
                        mtime,
                        active_kid: parsed.active_kid,
                        keys: parsed.keys,
                    });
                }
                Ok((active_kid, pem))
            }
        }
    }

    pub fn is_configured(&self) -> bool {
        self.load_active_key()
            .and_then(|(_, pem)| {
                EncodingKey::from_ed_pem(pem.as_bytes())
                    .map(|_| ())
                    .map_err(|e| SignerError::InvalidKeyring(e.to_string()))
            })
            .is_ok()
    }
}

pub fn generate_ed25519_keypair() -> Result<(String, String), SignerError> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let private_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| SignerError::InvalidKeyring(e.to_string()))?
        .to_string();
    let public_pem = signing_key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| SignerError::InvalidKeyring(e.to_string()))?;
    Ok((private_pem, public_pem))
}

pub fn sign_task_context(
    private_key_pem: &str,
    key_id: &str,
    input: TaskContextInput<'_>,
) -> Result<String, SignerError> {
    if key_id.trim().is_empty()
        || input.issuer.trim().is_empty()
        || input.audience.trim().is_empty()
        || input.subject.trim().is_empty()
        || input.policy_version.trim().is_empty()
    {
        return Err(SignerError::InvalidClaim("identity fields are required"));
    }
    if !(1..=MAX_TASK_CONTEXT_LIFETIME_SECONDS).contains(&input.lifetime_seconds) {
        return Err(SignerError::InvalidClaim(
            "lifetime must be between 1 and 900 seconds",
        ));
    }
    if input.permissions.iter().any(|s| s.is_empty())
        || input.allowed_tools.iter().any(|s| s.is_empty())
    {
        return Err(SignerError::InvalidClaim(
            "permissions and allowed_tools must contain non-empty strings",
        ));
    }

    let issued_at = match input.now {
        Some(ts) => ts,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SignerError::InvalidClaim("system clock before epoch"))?
            .as_secs() as i64,
    };

    let claims = TaskContextClaims {
        v: TASK_CONTEXT_VERSION.to_string(),
        iss: input.issuer.to_string(),
        aud: input.audience.to_string(),
        sub: input.subject.to_string(),
        agent_id: input.agent_id.to_string(),
        tenant_id: input.tenant_id.to_string(),
        task_id: input.task_id.to_string(),
        execution_id: input.execution_id.to_string(),
        jti: Uuid::new_v4().to_string(),
        iat: issued_at,
        nbf: issued_at,
        exp: issued_at + input.lifetime_seconds,
        permissions: input.permissions,
        allowed_tools: input.allowed_tools,
        policy_version: input.policy_version.to_string(),
        args_hash: input.args_hash,
    };

    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some(TASK_CONTEXT_TYP.to_string());
    header.kid = Some(key_id.to_string());

    let key = EncodingKey::from_ed_pem(private_key_pem.as_bytes())
        .map_err(|e| SignerError::InvalidKeyring(e.to_string()))?;
    encode(&header, &claims, &key).map_err(|e| SignerError::Encode(e.to_string()))
}
