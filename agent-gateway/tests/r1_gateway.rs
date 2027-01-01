#![cfg(feature = "runtime")]

use std::{
    collections::BTreeSet,
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

use agent_gateway::{
    config::GatewayConfig,
    context_signer::{
        SigningKeyringProvider, TASK_CONTEXT_TYP, TASK_CONTEXT_VERSION, TaskContextClaims,
        TaskContextInput, canonical_args_hash, generate_ed25519_keypair, sign_task_context,
    },
    http::{AppState, build_metrics_router, build_router},
};
use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{VerifyingKey, pkcs8::DecodePublicKey};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::str::FromStr;
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
struct TestClaims {
    sub: String,
    tenant_id: String,
    agent_id: String,
    permissions: Vec<String>,
    roles: Vec<String>,
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hs256_config(secret: &str) -> GatewayConfig {
    GatewayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        metrics_bind_addr: "127.0.0.1:0".to_string(),
        database_url: None,
        admin_database_url: None,
        require_persistence: false,
        jwt_secret: Some(secret.to_string()),
        // Explicitly enable HS256 because JWT_ALLOW_HS256 defaults to false.
        jwt_allow_hs256: true,
        jwt_jwks_file: None,
        jwt_jwks_url: None,
        jwt_jwks_allow_http: false,
        jwt_jwks_allowed_hosts: vec![],
        jwt_issuer: Some("rust-iss".to_string()),
        jwt_audience: Some("rust-aud".to_string()),
        jwt_jwks_cache_ttl_seconds: 300,
        jwt_jwks_refresh_cooldown_seconds: 0,
        jwt_jwks_timeout_seconds: 5,
        task_context_keyring_file: None,
        task_context_key_id: None,
        task_context_private_key_pem: None,
        task_context_issuer: Some("agent-gateway".to_string()),
        task_context_audience: Some("agent-worker".to_string()),
        max_tool_calls: 5,
        max_budget_usd: Decimal::from_str("0.3").unwrap(),
        rate_limit_rps: 100.0,
        rate_limit_burst: 200,
        rate_limit_max_entries: 10_000,
    }
}

fn sign_hs256(secret: &str, tenant: &str, agent: &str, perms: Vec<&str>, expired: bool) -> String {
    let now = now_secs();
    let claims = TestClaims {
        sub: "user-1".to_string(),
        tenant_id: tenant.to_string(),
        agent_id: agent.to_string(),
        permissions: perms.into_iter().map(str::to_string).collect(),
        roles: vec![],
        iss: "rust-iss".to_string(),
        aud: "rust-aud".to_string(),
        iat: now,
        exp: if expired { now - 60 } else { now + 300 },
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

fn ed25519_jwk_json(kid: &str, public_pem: &str) -> Value {
    let vk = VerifyingKey::from_public_key_pem(public_pem).unwrap();
    let x = URL_SAFE_NO_PAD.encode(vk.as_bytes());
    serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "kid": kid,
        "x": x,
    })
}

async fn response_json(resp: axum::response::Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[test]
fn agw_task_jwt_matches_python_task_context_vector_1_to_1() {
    let (priv_pem, pub_pem) = generate_ed25519_keypair().unwrap();
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    let task = Uuid::new_v4();
    let execution = Uuid::new_v4();
    let iat = now_secs() as i64;

    let token = sign_task_context(
        &priv_pem,
        "key-2026-01",
        TaskContextInput {
            issuer: "agent-gateway",
            audience: "agent-worker",
            subject: "user-42",
            agent_id: agent,
            tenant_id: tenant,
            task_id: task,
            execution_id: execution,
            permissions: vec!["tools:execute".to_string(), "tool:math.add".to_string()],
            allowed_tools: vec!["math.add".to_string()],
            policy_version: "p0-v1",
            args_hash: None,
            lifetime_seconds: 300,
            now: Some(iat),
        },
    )
    .unwrap();

    // Inspect raw Base64URL header & payload JSON against worker/task_context.py REQUIRED_CLAIMS.
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let raw_header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(raw_header["typ"], TASK_CONTEXT_TYP);
    assert_eq!(raw_header["alg"], "EdDSA");
    assert_eq!(raw_header["kid"], "key-2026-01");

    let raw_payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    let actual_keys: BTreeSet<String> = raw_payload.as_object().unwrap().keys().cloned().collect();
    let expected_keys: BTreeSet<String> = [
        "v",
        "iss",
        "aud",
        "sub",
        "agent_id",
        "tenant_id",
        "task_id",
        "execution_id",
        "jti",
        "iat",
        "nbf",
        "exp",
        "permissions",
        "allowed_tools",
        "policy_version",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(actual_keys, expected_keys);
    assert_eq!(raw_payload["v"], TASK_CONTEXT_VERSION);
    assert_eq!(raw_payload["iat"], iat);
    assert_eq!(raw_payload["nbf"], iat);
    assert_eq!(raw_payload["exp"], iat + 300);
    assert_eq!(raw_payload["tenant_id"], tenant.to_string());
    assert_eq!(raw_payload["task_id"], task.to_string());
    assert_eq!(raw_payload["execution_id"], execution.to_string());
    assert_eq!(raw_payload["agent_id"], agent.to_string());

    // Canonical args_hash parity for nested objects & numeric normalization (1.0 vs 1).
    let h1 = canonical_args_hash(&serde_json::json!({"b": 1.0, "a": {"z": 2.0, "x": "ok"}}));
    let h2 = canonical_args_hash(&serde_json::json!({"a": {"x": "ok", "z": 2}, "b": 1}));
    assert!(h1.starts_with("v2:"));
    assert_eq!(h1, h2);

    // Signature must verify with the SPKI public PEM.
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&["agent-gateway"]);
    validation.set_audience(&["agent-worker"]);
    let verified = decode::<TaskContextClaims>(
        &token,
        &DecodingKey::from_ed_pem(pub_pem.as_bytes()).unwrap(),
        &validation,
    )
    .unwrap();
    assert_eq!(verified.claims.policy_version, "p0-v1");
    assert_eq!(verified.claims.allowed_tools, vec!["math.add"]);
}

#[test]
fn file_backed_signing_keyring_hot_reloads_active_kid() {
    let dir = TempDir::new().unwrap();
    let keyring_path = dir.path().join("signing_keyring.json");
    let (priv1, _) = generate_ed25519_keypair().unwrap();
    let (priv2, _) = generate_ed25519_keypair().unwrap();

    fs::write(
        &keyring_path,
        serde_json::json!({ "active_kid": "k1", "keys": { "k1": priv1 } }).to_string(),
    )
    .unwrap();
    let provider = SigningKeyringProvider::from_file(keyring_path.clone());
    assert_eq!(provider.load_active_key().unwrap().0, "k1");

    // Rotate active_kid to k2 (sleep briefly so mtime changes on coarse filesystems).
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(
        &keyring_path,
        serde_json::json!({ "active_kid": "k2", "keys": { "k1": priv1, "k2": priv2 } }).to_string(),
    )
    .unwrap();
    assert_eq!(provider.load_active_key().unwrap().0, "k2");
    assert!(provider.is_configured());
}

#[tokio::test]
async fn jwks_eddsa_auth_hot_reloads_and_rejects_hs256() {
    let dir = TempDir::new().unwrap();
    let jwks_path = dir.path().join("jwks.json");
    let (priv1, pub1) = generate_ed25519_keypair().unwrap();
    let (priv2, pub2) = generate_ed25519_keypair().unwrap();

    fs::write(
        &jwks_path,
        serde_json::json!({ "keys": [ed25519_jwk_json("ed-1", &pub1)] }).to_string(),
    )
    .unwrap();

    let cfg = GatewayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        metrics_bind_addr: "127.0.0.1:0".to_string(),
        database_url: None,
        admin_database_url: None,
        require_persistence: false,
        jwt_secret: None,
        jwt_allow_hs256: false,
        jwt_jwks_file: Some(jwks_path.clone()),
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
        max_tool_calls: 10,
        max_budget_usd: Decimal::from_str("2.0").unwrap(),
        rate_limit_rps: 100.0,
        rate_limit_burst: 200,
        rate_limit_max_entries: 10_000,
    };
    let app = build_router(AppState::from_config(cfg).await.unwrap());

    // Ready must be 200 even without JWT_SECRET.
    let ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);

    let sign_ed = |priv_pem: &str, kid: &str| {
        let now = now_secs();
        let mut h = Header::new(Algorithm::EdDSA);
        h.kid = Some(kid.to_string());
        encode(
            &h,
            &TestClaims {
                sub: "oidc-user".to_string(),
                tenant_id: "tenant-j".to_string(),
                agent_id: "agent-j".to_string(),
                permissions: vec!["tool:math.add".to_string()],
                roles: vec![],
                iss: "https://idp.example".to_string(),
                aud: "agent-gateway-api".to_string(),
                iat: now,
                exp: now + 300,
            },
            &EncodingKey::from_ed_pem(priv_pem.as_bytes()).unwrap(),
        )
        .unwrap()
    };

    // Valid token with ed-1.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/tasks")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", sign_ed(&priv1, "ed-1")),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"agent_id":"agent-j","name":"t1"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // HS256 downgrade attempt rejected in JWKS mode.
    let hs_tok = sign_hs256(
        "symmetric-secret-at-least-32-bytes",
        "tenant-j",
        "agent-j",
        vec![],
        false,
    );
    let resp_hs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/tasks")
                .header(header::AUTHORIZATION, format!("Bearer {hs_tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"agent_id":"agent-j","name":"bad"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_hs.status(), StatusCode::UNAUTHORIZED);

    // Rotate JWKS file to include ed-2 -> unknown kid triggers hot-reload and succeeds.
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(
        &jwks_path,
        serde_json::json!({
            "keys": [
                ed25519_jwk_json("ed-1", &pub1),
                ed25519_jwk_json("ed-2", &pub2),
            ]
        })
        .to_string(),
    )
    .unwrap();
    let resp_rot = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/tasks")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", sign_ed(&priv2, "ed-2")),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"agent_id":"agent-j","name":"t2"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_rot.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn decimal_budget_policy_tenant_isolation_and_metrics_cardinality() {
    let secret = "rust-r1-test-secret-at-least-32-bytes";
    let state = AppState::from_config(hs256_config(secret)).await.unwrap();
    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state);
    let tok_a = sign_hs256(
        secret,
        "tenant-a",
        "agent-a",
        vec!["tool:math.add", "tool:kubernetes.delete"],
        false,
    );
    let tok_b = sign_hs256(secret, "tenant-b", "agent-b", vec!["tool:math.add"], false);

    // Create task with traceparent propagation.
    let trace_id = "11111111222222223333333344444444";
    let tp = format!("00-{trace_id}-5555555566666666-01");
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/tasks")
                .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                .header("traceparent", &tp)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"agent_id":"agent-a","name":"budget-test","idempotency_key":"k1"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.headers()["x-trace-id"], trace_id);
    assert_eq!(create_resp.headers()["traceparent"], tp);
    let (status, created) = response_json(create_resp).await;
    assert_eq!(status, StatusCode::CREATED);
    let task_id = created["task_id"].as_str().unwrap().to_string();

    // Cross-tenant GET must return 404.
    let cross = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/tasks/{task_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross.status(), StatusCode::NOT_FOUND);

    // Denied tool must return 403 even with explicit permission claim.
    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/tasks/{task_id}/tools/execute"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"tool":"kubernetes.delete","action":"del"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    // Exact Decimal arithmetic: 0.1 + 0.2 == 0.3 passes limit=0.3; extra 0.01 returns 409.
    for (key, cost, expected) in [
        ("c1", "0.1", StatusCode::OK),
        ("c2", "0.2", StatusCode::OK),
        ("c3", "0.01", StatusCode::CONFLICT),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{task_id}/tools/execute"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"tool":"math.add","action":"add","cost_usd":"{cost}","idempotency_key":"{key}"}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected, "failed for key={key}");
    }

    // Metrics expose alert-matching series on the dedicated metrics listener.
    let metrics_resp = metrics_app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("agent_gateway_requests_total"));
    assert!(body.contains("status_class=\"2xx\""));
    assert!(body.contains("status_class=\"4xx\""));
    assert!(body.contains("agent_gateway_request_duration_seconds_bucket"));
    for forbidden in [
        "tenant_id=\"",
        "user_id=\"",
        "trace_id=\"",
        "Authorization",
        "Bearer",
        trace_id,
    ] {
        assert!(
            !body.contains(forbidden),
            "forbidden metric label/value: {forbidden}"
        );
    }
}
