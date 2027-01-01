#![cfg(feature = "runtime")]
//! Cross-language Stage R2 integration tests:
//! Rust/Axum Gateway -> PostgreSQL 16 (gateway_runtime, RLS, migrations 001-006)
//! -> Python Publisher -> Redis 7 -> unmodified Python Worker (worker/task_context.py)
//! -> immutable SHA-256 security_audit verification.
//!
//! Skips cleanly when GATEWAY_DATABASE_URL / RLS_ADMIN_DSN are not set.

use std::{
    env, fs,
    process::Command,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use agent_gateway::{
    config::GatewayConfig,
    context_signer::generate_ed25519_keypair,
    http::{AppState, build_router},
};
use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rust_decimal::Decimal;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tempfile::TempDir;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Serialize)]
struct UserClaims {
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

fn sign_user(
    secret: &str,
    tenant: &str,
    agent: &str,
    perms: Vec<&str>,
    roles: Vec<&str>,
    expired: bool,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    encode(
        &Header::new(Algorithm::HS256),
        &UserClaims {
            sub: "rust-r2-user".to_string(),
            tenant_id: tenant.to_string(),
            agent_id: agent.to_string(),
            permissions: perms.into_iter().map(str::to_string).collect(),
            roles: roles.into_iter().map(str::to_string).collect(),
            iss: "rust-r2-iss".to_string(),
            aud: "rust-r2-aud".to_string(),
            iat: now,
            exp: if expired { now - 60 } else { now + 300 },
        },
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

async fn read_json(resp: axum::response::Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn run_python_bridge(
    pub_keys_json: &str,
    tenant: Uuid,
    stream: &str,
    group: &str,
    script: &str,
) -> String {
    let output = if let Ok(py_bin) = env::var("R2_PYTHON_BIN")
        && !py_bin.trim().is_empty()
    {
        let repo_root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        Command::new(py_bin.trim())
            .current_dir(repo_root)
            .env("TASK_CONTEXT_ISSUER", "agent-gateway-r2")
            .env("TASK_CONTEXT_AUDIENCE", "agent-worker-r2")
            .env("TASK_CONTEXT_PUBLIC_KEYS_JSON", pub_keys_json)
            .env("STREAM_NAME", stream)
            .env("CONSUMER_GROUP", group)
            .env("R2_TENANT", tenant.to_string())
            .env("EXTERNAL_WEBHOOK_ALLOW_HTTP", "1")
            .env("EXTERNAL_WEBHOOK_ALLOWED_HOSTS", "127.0.0.1")
            .env("EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS", "1")
            .env("EXTERNAL_WEBHOOK_TIMEOUT_SECONDS", "0.5")
            .args(["-c", script])
            .output()
            .expect("failed to execute R2_PYTHON_BIN python bridge")
    } else {
        let compose_file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../agent_gateway_p02/agent_gateway_p01/docker-compose.yml"
        );
        Command::new("docker")
            .args([
                "compose",
                "-f",
                compose_file,
                "--profile",
                "test",
                "run",
                "--rm",
                "--no-deps",
                "-e",
                "TASK_CONTEXT_ISSUER=agent-gateway-r2",
                "-e",
                "TASK_CONTEXT_AUDIENCE=agent-worker-r2",
                "-e",
                &format!("TASK_CONTEXT_PUBLIC_KEYS_JSON={pub_keys_json}"),
                "-e",
                &format!("STREAM_NAME={stream}"),
                "-e",
                &format!("CONSUMER_GROUP={group}"),
                "-e",
                &format!("R2_TENANT={tenant}"),
                "-e",
                "EXTERNAL_WEBHOOK_ALLOW_HTTP=1",
                "-e",
                "EXTERNAL_WEBHOOK_ALLOWED_HOSTS=127.0.0.1",
                "-e",
                "EXTERNAL_WEBHOOK_ALLOW_PRIVATE_IPS=1",
                "-e",
                "EXTERNAL_WEBHOOK_TIMEOUT_SECONDS=0.5",
                "--entrypoint",
                "python",
                "tests",
                "-c",
                script,
            ])
            .output()
            .expect("failed to execute docker compose python bridge")
    };
    assert!(
        output.status.success(),
        "python bridge failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[tokio::test]
async fn rust_gateway_postgres_rls_and_python_worker_cross_language_e2e() {
    let (Ok(gateway_dsn), Ok(admin_dsn)) =
        (env::var("GATEWAY_DATABASE_URL"), env::var("RLS_ADMIN_DSN"))
    else {
        eprintln!("skipping r2_postgres_e2e: set GATEWAY_DATABASE_URL and RLS_ADMIN_DSN");
        return;
    };

    let admin_pool = PgPool::connect(&admin_dsn).await.unwrap();
    let tenant_a = Uuid::new_v4();
    let agent_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let agent_b = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants(id, name) VALUES ($1, 'r2-a'), ($2, 'r2-b')")
        .bind(tenant_a)
        .bind(tenant_b)
        .execute(&admin_pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO agents(id, tenant_id, name) VALUES ($1, $2, 'ag-a'), ($3, $4, 'ag-b')",
    )
    .bind(agent_a)
    .bind(tenant_a)
    .bind(agent_b)
    .bind(tenant_b)
    .execute(&admin_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tenant_tool_policies(tenant_id, tool_name, policy_version, enabled) \
         VALUES ($1, 'math.add', 'r2-v1', true), ($1, 'external.webhook', 'r2-v1', true)",
    )
    .bind(tenant_a)
    .execute(&admin_pool)
    .await
    .unwrap();

    // Generate Ed25519 keyring file used by Rust Gateway signer.
    let dir = TempDir::new().unwrap();
    let keyring_path = dir.path().join("signing_keyring.json");
    let (priv_pem, pub_pem) = generate_ed25519_keypair().unwrap();
    let kid = "rust-r2-k1";
    fs::write(
        &keyring_path,
        json!({ "active_kid": kid, "keys": { kid: priv_pem } }).to_string(),
    )
    .unwrap();
    let pub_keys_json = json!({ kid: pub_pem }).to_string();

    let secret = "rust-r2-jwt-secret-must-be-at-least-32-bytes";
    let cfg = GatewayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        metrics_bind_addr: "127.0.0.1:0".to_string(),
        database_url: Some(gateway_dsn),
        admin_database_url: None,
        require_persistence: true,
        jwt_secret: Some(secret.to_string()),
        // Explicitly enable HS256 for this R2 test fixture (default is false).
        jwt_allow_hs256: true,
        jwt_jwks_file: None,
        jwt_jwks_url: None,
        jwt_jwks_allow_http: false,
        jwt_jwks_allowed_hosts: vec![],
        jwt_issuer: Some("rust-r2-iss".to_string()),
        jwt_audience: Some("rust-r2-aud".to_string()),
        jwt_jwks_cache_ttl_seconds: 300,
        jwt_jwks_refresh_cooldown_seconds: 0,
        jwt_jwks_timeout_seconds: 5,
        task_context_keyring_file: Some(keyring_path),
        task_context_key_id: None,
        task_context_private_key_pem: None,
        task_context_issuer: Some("agent-gateway-r2".to_string()),
        task_context_audience: Some("agent-worker-r2".to_string()),
        max_tool_calls: 5,
        max_budget_usd: Decimal::from_str("0.010").unwrap(),
        rate_limit_rps: 100.0,
        rate_limit_burst: 200,
        rate_limit_max_entries: 10_000,
    };
    let app = build_router(AppState::from_config(cfg).await.unwrap());

    let tok_a = sign_user(
        secret,
        &tenant_a.to_string(),
        &agent_a.to_string(),
        vec![
            "tools:execute",
            "tool:math.add",
            "tool:external.webhook",
            "gateway.audit.read",
        ],
        vec![],
        false,
    );
    let tok_a_admin = sign_user(
        secret,
        &tenant_a.to_string(),
        &agent_a.to_string(),
        vec![
            "tools:execute",
            "tool:external.webhook",
            "gateway.audit.read",
        ],
        vec!["gateway.admin"],
        false,
    );
    let tok_b = sign_user(
        secret,
        &tenant_b.to_string(),
        &agent_b.to_string(),
        vec!["tools:execute", "tool:math.add", "gateway.audit.read"],
        vec![],
        false,
    );
    let tok_expired = sign_user(
        secret,
        &tenant_a.to_string(),
        &agent_a.to_string(),
        vec!["tools:execute"],
        vec![],
        true,
    );

    // Ready check confirms PG connection + signer keyring under gateway_runtime.
    let (status, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Expired JWT rejected.
    let resp_exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/tasks")
                .header(header::AUTHORIZATION, format!("Bearer {tok_expired}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"agent_id": agent_a, "name": "exp"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_exp.status(), StatusCode::UNAUTHORIZED);

    // Create task via Rust Gateway with exact Decimal budget_limit = 0.010.
    let (st, created) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/tasks")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"agent_id": agent_a, "name": "r2-task", "idempotency_key": "r2-t1"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let task_id = created["task_id"].as_str().unwrap().to_string();

    // RLS: Tenant B cannot read or cancel Tenant A's task and sees zero audit rows.
    let cross_get = app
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
    assert_eq!(cross_get.status(), StatusCode::NOT_FOUND);
    let (_, audit_b) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/audit")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_b}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(audit_b["events"].as_array().unwrap().len(), 0);

    // Budget overflow (0.011 > 0.010) rejected with 409 and rolls back cleanly (zero tool_executions).
    let over = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/tasks/{task_id}/tools/execute"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "tool": "math.add",
                        "action": "add",
                        "arguments": {"left": 1, "right": 2},
                        "cost_usd": "0.011",
                        "idempotency_key": "over-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::CONFLICT);
    let count_after_rollback: i64 =
        sqlx::query("SELECT count(*) FROM tool_executions WHERE tenant_id = $1")
            .bind(tenant_a)
            .fetch_one(&admin_pool)
            .await
            .unwrap()
            .get(0);
    assert_eq!(count_after_rollback, 0);

    // Admit math.add(19, 23) with cost 0.001 + traceparent.
    let tp = "00-22222222333333334444444455555555-6666666677777777-01";
    let add_body = json!({
        "tool": "math.add",
        "action": "add",
        "arguments": {"left": 19, "right": 23},
        "cost_usd": "0.001",
        "idempotency_key": "r2-sum-1"
    });
    let (st_add, add_resp) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{task_id}/tools/execute"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header("traceparent", tp)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(add_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_add, StatusCode::OK, "admit failed: {add_resp}");
    let exec_add_id = add_resp["execution_id"].as_str().unwrap().to_string();

    // Idempotent replay returns same execution_id; conflicting payload returns 409.
    let (st_dup, dup_resp) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{task_id}/tools/execute"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(add_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_dup, StatusCode::OK);
    assert_eq!(dup_resp["execution_id"], exec_add_id);

    let conflict_body = json!({
        "tool": "math.add",
        "action": "add",
        "arguments": {"left": 20, "right": 23},
        "cost_usd": "0.001",
        "idempotency_key": "r2-sum-1"
    });
    let conflict_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/tasks/{task_id}/tools/execute"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(conflict_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    // Admit external.webhook pointing to unreachable local port -> Worker records OUTCOME_UNKNOWN.
    let (st_wh, wh_resp) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{task_id}/tools/execute"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "tool": "external.webhook",
                            "action": "post",
                            "arguments": {"url": "http://127.0.0.1:1/unreachable", "payload": {"k": "v"}},
                            "cost_usd": "0.002",
                            "idempotency_key": "r2-wh-1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_wh, StatusCode::OK, "webhook admit failed: {wh_resp}");
    let exec_wh_id = wh_resp["execution_id"].as_str().unwrap().to_string();

    // Run unmodified Python Publisher + Python Worker + audit_exporter chain verifier!
    let stream = format!("gateway.r2.{tenant_a}");
    let group = format!("gateway.r2-workers.{tenant_a}");
    let py_script = r#"
import json, os
from publisher import main as publisher
from worker import main as worker
from audit_exporter.main import verify_audit_chain

tenant = os.environ['R2_TENANT']
stream = os.environ['STREAM_NAME']
group = os.environ['CONSUMER_GROUP']
worker.REDIS.xgroup_create(stream, group, id='0', mkstream=True)
try:
    pub = publisher.publish_once([tenant])
    assert pub == 2, f'expected 2 published events, got {pub}'
    # Verify traceparent survived Rust Gateway -> Postgres outbox -> Python Publisher -> Redis.
    entries = worker.REDIS.xrange(stream)
    assert any(e[1].get('traceparent') == '00-22222222333333334444444455555555-6666666677777777-01' for e in entries)
    c1 = worker.consume_once()
    c2 = worker.consume_once()
    assert c1 + c2 == 2, f'expected 2 consumed, got {c1 + c2}'
    assert worker.REDIS.xpending(stream, group)['pending'] == 0
    ok, count = verify_audit_chain(tenant)
    assert ok and count >= 4, f'audit chain invalid: {(ok, count)}'
    print(json.dumps({'published': pub, 'audit_count': count}))
finally:
    worker.REDIS.delete(stream, stream + '.dlq')
"#;
    let out = run_python_bridge(&pub_keys_json, tenant_a, &stream, &group, py_script);
    let summary: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(summary["published"], 2);
    assert!(summary["audit_count"].as_u64().unwrap() >= 4);

    // Check math.add result through Rust Gateway.
    let (st_res, res_add) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/tasks/{task_id}/executions/{exec_add_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_res, StatusCode::OK);
    assert_eq!(res_add["status"], "SUCCEEDED");
    assert_eq!(res_add["result"], json!({"sum": "42"}));

    // Check external.webhook became OUTCOME_UNKNOWN with frozen reservation, then resolve via Rust admin endpoint.
    let (_, res_wh) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/tasks/{task_id}/executions/{exec_wh_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(res_wh["status"], "OUTCOME_UNKNOWN");

    // Runtime binary must NOT expose /admin/* routes (returns 404).
    let resolve_on_runtime = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/admin/tasks/{task_id}/executions/{exec_wh_id}/resolve"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {tok_a_admin}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"outcome": "FAILED", "reason": "downstream confirmed not delivered"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resolve_on_runtime.status(), StatusCode::NOT_FOUND);

    // Verify exact Decimal budget after math.add SETTLED (0.001); webhook remains OUTCOME_UNKNOWN (0.000 spent).
    let (st_task, final_task) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/tasks/{task_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_task, StatusCode::OK);
    assert_eq!(final_task["tool_calls"], 2);
    let spent = Decimal::from_str(final_task["budget_usd"].as_str().unwrap_or("0"))
        .or_else(|_| Decimal::from_str(&final_task["budget_usd"].as_f64().unwrap().to_string()))
        .unwrap();
    assert_eq!(spent, Decimal::from_str("0.001").unwrap());

    // P0-06 regression check: cancel_task rejects terminal states with 409 without audit rows,
    // and repeated cancel on CANCEL_REQUESTED is idempotent with a single audit event.
    let (st_term, term_created) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/tasks")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"agent_id": agent_a, "name": "r2-term-cancel", "idempotency_key": "r2-tc1"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_term, StatusCode::CREATED);
    let term_task_id = Uuid::parse_str(term_created["task_id"].as_str().unwrap()).unwrap();
    for terminal in ["SUCCEEDED", "FAILED", "CANCELLED"] {
        sqlx::query("UPDATE tasks SET status = $1 WHERE tenant_id = $2 AND id = $3")
            .bind(terminal)
            .bind(tenant_a)
            .bind(term_task_id)
            .execute(&admin_pool)
            .await
            .unwrap();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{term_task_id}/cancel"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::CONFLICT,
            "expected 409 cancelling terminal state {terminal}"
        );
        let db_status: String =
            sqlx::query("SELECT status FROM tasks WHERE tenant_id = $1 AND id = $2")
                .bind(tenant_a)
                .bind(term_task_id)
                .fetch_one(&admin_pool)
                .await
                .unwrap()
                .get(0);
        assert_eq!(db_status, terminal);
    }
    let cancel_audit_before: i64 = sqlx::query(
        "SELECT count(*) FROM security_audit \
         WHERE tenant_id = $1 AND task_id = $2 AND action LIKE 'gateway.task_cancel_requested%'",
    )
    .bind(tenant_a)
    .bind(term_task_id)
    .fetch_one(&admin_pool)
    .await
    .unwrap()
    .get(0);
    assert_eq!(cancel_audit_before, 0);

    sqlx::query("UPDATE tasks SET status = 'PENDING' WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_a)
        .bind(term_task_id)
        .execute(&admin_pool)
        .await
        .unwrap();
    for _ in 0..2 {
        let (st_c, body_c) = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/tasks/{term_task_id}/cancel"))
                        .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_c, StatusCode::OK);
        assert_eq!(body_c["status"], "CANCEL_REQUESTED");
    }
    let cancel_audit_after: i64 = sqlx::query(
        "SELECT count(*) FROM security_audit \
         WHERE tenant_id = $1 AND task_id = $2 AND action LIKE 'gateway.task_cancel_requested%'",
    )
    .bind(tenant_a)
    .bind(term_task_id)
    .fetch_one(&admin_pool)
    .await
    .unwrap()
    .get(0);
    assert_eq!(cancel_audit_after, 1);

    // 9. P1-04: create_task idempotency hash (same key + same payload -> replay; different payload -> 409).
    let (st_p1, body_p1) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/tasks")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"agent_id": agent_a, "name": "p104-alpha", "idempotency_key": "p104-key"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_p1, StatusCode::CREATED);
    let (st_p2, body_p2) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/tasks")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"agent_id": agent_a, "name": "p104-alpha", "idempotency_key": "p104-key"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_p2, StatusCode::CREATED);
    assert_eq!(body_p1["task_id"], body_p2["task_id"]);

    let (st_p3, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/tasks")
                    .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"agent_id": agent_a, "name": "p104-beta", "idempotency_key": "p104-key"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_p3, StatusCode::CONFLICT);

    // 10. Dynamic tenant_tool_policies (fail-closed) + hard denylist precedence over DB enabled=true.
    let dyn_task_id = Uuid::parse_str(body_p1["task_id"].as_str().unwrap()).unwrap();
    sqlx::query(
        "INSERT INTO tenant_tool_policies(tenant_id, tool_name, policy_version, enabled) \
         VALUES ($1, 'custom.analytics', 'v1', true), ($1, 'secrets.read', 'v1', true) \
         ON CONFLICT (tenant_id, tool_name) DO UPDATE SET enabled = true",
    )
    .bind(tenant_a)
    .execute(&admin_pool)
    .await
    .unwrap();

    let tok_dyn = sign_user(
        secret,
        &tenant_a.to_string(),
        &agent_a.to_string(),
        vec![
            "tools:execute",
            "tool:custom.analytics",
            "tool:custom.unlisted",
            "tool:secrets.read",
        ],
        vec![],
        false,
    );

    // 10a. Custom tool present & enabled in DB -> ALLOW (no hardcoded 4-tool allowlist!).
    let (st_custom_ok, body_custom_ok) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{dyn_task_id}/tools/execute"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_dyn}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "tool": "custom.analytics",
                            "action": "run",
                            "arguments": {"metric": "p99"},
                            "cost_usd": "0.01",
                            "idempotency_key": "dyn-ok-1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_custom_ok,
        StatusCode::OK,
        "DB-enabled custom tool must be allowed: {body_custom_ok}"
    );

    // 10b. Missing row in tenant_tool_policies -> fail-closed 403 DENY + policy.denied audit.
    let (st_unlisted, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{dyn_task_id}/tools/execute"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_dyn}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "tool": "custom.unlisted",
                            "action": "run",
                            "arguments": {},
                            "cost_usd": "0.01",
                            "idempotency_key": "dyn-miss-1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_unlisted, StatusCode::FORBIDDEN);

    // 10c. Hard denylist (secrets.read) MUST override enabled=true in tenant_tool_policies.
    let (st_hard_deny, body_hard_deny) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/tasks/{dyn_task_id}/tools/execute"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok_dyn}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "tool": "secrets.read",
                            "action": "dump",
                            "arguments": {},
                            "cost_usd": "0.01",
                            "idempotency_key": "dyn-deny-1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        st_hard_deny,
        StatusCode::FORBIDDEN,
        "hard denylist must override DB enabled=true: {body_hard_deny}"
    );
    assert_eq!(body_hard_deny["detail"]["reason"], "denied-tool");
}
