#![cfg(feature = "admin")]
//! Live PostgreSQL 16 integration tests for the dedicated `agent-gateway-admin` binary.
//!
//! Skips cleanly when GATEWAY_ADMIN_DATABASE_URL / RLS_ADMIN_DSN are not set.

use std::{
    env,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use agent_gateway::{
    config::{ADMIN_JWT_AUDIENCE, GatewayConfig, RUNTIME_JWT_AUDIENCE},
    http::{AppState, build_metrics_router, build_router},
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
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Serialize)]
struct AdminClaims {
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

fn sign_token(secret: &str, tenant: Uuid, agent: Uuid, aud: &str, roles: Vec<&str>) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    encode(
        &Header::new(Algorithm::HS256),
        &AdminClaims {
            sub: "admin-op-1".to_string(),
            tenant_id: tenant.to_string(),
            agent_id: agent.to_string(),
            permissions: vec![],
            roles: roles.into_iter().map(str::to_string).collect(),
            iss: "rust-admin-iss".to_string(),
            aud: aud.to_string(),
            iat: now,
            exp: now + 300,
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

fn admin_cfg(secret: &str, admin_dsn: String) -> GatewayConfig {
    GatewayConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        metrics_bind_addr: "127.0.0.1:0".to_string(),
        database_url: None,
        admin_database_url: Some(admin_dsn),
        require_persistence: true,
        jwt_secret: Some(secret.to_string()),
        jwt_allow_hs256: true,
        jwt_jwks_file: None,
        jwt_jwks_url: None,
        jwt_jwks_allow_http: false,
        jwt_jwks_allowed_hosts: vec![],
        jwt_issuer: Some("rust-admin-iss".to_string()),
        jwt_audience: Some(ADMIN_JWT_AUDIENCE.to_string()),
        jwt_jwks_cache_ttl_seconds: 300,
        jwt_jwks_refresh_cooldown_seconds: 0,
        jwt_jwks_timeout_seconds: 5,
        task_context_keyring_file: None,
        task_context_key_id: None,
        task_context_private_key_pem: None,
        task_context_issuer: None,
        task_context_audience: None,
        max_tool_calls: 5,
        max_budget_usd: Decimal::from_str("1.0").unwrap(),
        rate_limit_rps: 100.0,
        rate_limit_burst: 200,
        rate_limit_max_entries: 10_000,
    }
}

#[tokio::test]
async fn admin_binary_live_postgres_role_isolation_cancel_and_resolve() {
    let Ok(admin_gw_dsn) = env::var("GATEWAY_ADMIN_DATABASE_URL") else {
        eprintln!("skipping r3_admin_e2e: GATEWAY_ADMIN_DATABASE_URL not set");
        return;
    };
    let Ok(superuser_dsn) = env::var("RLS_ADMIN_DSN") else {
        eprintln!("skipping r3_admin_e2e: RLS_ADMIN_DSN not set");
        return;
    };

    let secret = "rust-admin-e2e-jwt-secret-at-least-32-bytes";

    // 1. Fail-fast if admin binary is given superuser or gateway_runtime credentials.
    let bad_super = AppState::from_config(admin_cfg(secret, superuser_dsn.clone())).await;
    assert!(
        bad_super.is_err(),
        "admin binary must fail-fast on superuser role"
    );
    if let Ok(runtime_dsn) = env::var("GATEWAY_DATABASE_URL") {
        let bad_rt = AppState::from_config(admin_cfg(secret, runtime_dsn)).await;
        assert!(
            bad_rt.is_err(),
            "admin binary must fail-fast on gateway_runtime role"
        );
    }

    // 2. Seed tenant, agent, tasks, OUTCOME_UNKNOWN execution + reservation as superuser.
    let pg_super = PgPool::connect(&superuser_dsn).await.unwrap();
    let tenant = Uuid::new_v4();
    let agent = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants(id, name) VALUES ($1, 'admin-e2e')")
        .bind(tenant)
        .execute(&pg_super)
        .await
        .unwrap();
    sqlx::query("INSERT INTO agents(id, tenant_id, name) VALUES ($1, $2, 'agent-e2e')")
        .bind(agent)
        .bind(tenant)
        .execute(&pg_super)
        .await
        .unwrap();

    // Task A: PENDING with NO executions -> admin cancel must terminalize directly to CANCELLED.
    let task_idle = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit) \
         VALUES ($1, $2, $3, 'idle-task', 'PENDING', 5, 1.0)",
    )
    .bind(task_idle)
    .bind(tenant)
    .bind(agent)
    .execute(&pg_super)
    .await
    .unwrap();

    // Task B: RUNNING with active PENDING execution -> admin cancel sets CANCEL_REQUESTED (idempotent).
    let task_active = Uuid::new_v4();
    let exec_active = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit) \
         VALUES ($1, $2, $3, 'active-task', 'RUNNING', 5, 1.0)",
    )
    .bind(task_active)
    .bind(tenant)
    .bind(agent)
    .execute(&pg_super)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tool_executions \
         (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version) \
         VALUES ($1, $2, $3, 'math.add', 'k-act', 'h-act', 'PENDING', 'v1')",
    )
    .bind(exec_active)
    .bind(tenant)
    .bind(task_active)
    .execute(&pg_super)
    .await
    .unwrap();

    // Task C: OUTCOME_UNKNOWN execution with RESERVED budget -> admin resolve releases budget.
    let task_unk = Uuid::new_v4();
    let exec_unk = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tasks \
         (id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit, budget_reserved) \
         VALUES ($1, $2, $3, 'unk-task', 'RUNNING', 5, 1.0, 0.25)",
    )
    .bind(task_unk)
    .bind(tenant)
    .bind(agent)
    .execute(&pg_super)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tool_executions \
         (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version, estimated_cost) \
         VALUES ($1, $2, $3, 'external.webhook', 'k-unk', 'h-unk', 'OUTCOME_UNKNOWN', 'v1', 0.25)",
    )
    .bind(exec_unk)
    .bind(tenant)
    .bind(task_unk)
    .execute(&pg_super)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO budget_reservations(tenant_id, execution_id, amount, status, fencing_token) \
         VALUES ($1, $2, 0.25, 'RESERVED', 1)",
    )
    .bind(tenant)
    .bind(exec_unk)
    .execute(&pg_super)
    .await
    .unwrap();

    let state = AppState::from_config(admin_cfg(secret, admin_gw_dsn))
        .await
        .expect("admin binary should start with gateway_admin_runtime");
    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state);

    // Ready + dedicated metrics listener pass.
    let ready_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
    let m_resp = metrics_app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m_resp.status(), StatusCode::OK);

    let admin_tok = sign_token(
        secret,
        tenant,
        agent,
        ADMIN_JWT_AUDIENCE,
        vec!["gateway.admin"],
    );
    let runtime_aud_tok = sign_token(
        secret,
        tenant,
        agent,
        RUNTIME_JWT_AUDIENCE,
        vec!["gateway.admin"],
    );
    let no_role_tok = sign_token(secret, tenant, agent, ADMIN_JWT_AUDIENCE, vec![]);

    // Cross-audience token -> 401; missing gateway.admin role -> 403.
    let r_aud = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/tasks/{task_idle}/cancel"))
                .header(header::AUTHORIZATION, format!("Bearer {runtime_aud_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_aud.status(), StatusCode::UNAUTHORIZED);

    let r_role = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/tasks/{task_idle}/cancel"))
                .header(header::AUTHORIZATION, format!("Bearer {no_role_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_role.status(), StatusCode::FORBIDDEN);

    // Task A: PENDING with zero active executions -> directly CANCELLED, then second cancel -> 409.
    let (st_a1, body_a1) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/tasks/{task_idle}/cancel"))
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_a1, StatusCode::OK, "idle admin cancel failed: {body_a1}");
    assert_eq!(body_a1["status"], "CANCELLED");

    let (st_a2, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/tasks/{task_idle}/cancel"))
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_a2, StatusCode::CONFLICT);

    // Task B: RUNNING with active execution -> CANCEL_REQUESTED, idempotent on 2nd call with 1 audit row.
    for _ in 0..2 {
        let (st_b, body_b) = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/admin/tasks/{task_active}/cancel"))
                        .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_b, StatusCode::OK);
        assert_eq!(body_b["status"], "CANCEL_REQUESTED");
    }
    let audit_count: i64 = sqlx::query(
        "SELECT count(*) FROM security_audit \
         WHERE tenant_id = $1 AND task_id = $2 AND action = 'gateway.task_cancel_requested.admin'",
    )
    .bind(tenant)
    .bind(task_active)
    .fetch_one(&pg_super)
    .await
    .unwrap()
    .get(0);
    assert_eq!(audit_count, 1);

    // Task C: resolve OUTCOME_UNKNOWN -> FAILED + RELEASED budget reservation.
    let (st_res, body_res) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/admin/tasks/{task_unk}/executions/{exec_unk}/resolve"
                    ))
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"outcome": "FAILED", "reason": "operator verified not sent"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_res, StatusCode::OK, "admin resolve failed: {body_res}");
    assert_eq!(body_res["status"], "FAILED");
    assert_eq!(body_res["reservation_status"], "RELEASED");
    let reserved: Decimal = sqlx::query("SELECT budget_reserved FROM tasks WHERE id = $1")
        .bind(task_unk)
        .fetch_one(&pg_super)
        .await
        .unwrap()
        .get(0);
    assert_eq!(reserved, Decimal::ZERO);

    // Task D: Human-in-the-Loop approve & reject flows on AWAITING_APPROVAL executions.
    let task_hitl = Uuid::new_v4();
    let exec_approve = Uuid::new_v4();
    let exec_reject = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit) \
         VALUES ($1, $2, $3, 'hitl-task', 'PENDING', 5, 1.0)",
    )
    .bind(task_hitl)
    .bind(tenant)
    .bind(agent)
    .execute(&pg_super)
    .await
    .unwrap();
    for (eid, ikey) in [(exec_approve, "hitl-ap"), (exec_reject, "hitl-rj")] {
        sqlx::query(
            "INSERT INTO tool_executions \
             (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version) \
             VALUES ($1, $2, $3, 'external.webhook', $4, 'h-hitl', 'AWAITING_APPROVAL', 'v1')",
        )
        .bind(eid)
        .bind(tenant)
        .bind(task_hitl)
        .bind(ikey)
        .execute(&pg_super)
        .await
        .unwrap();
    }

    // Approve -> PENDING + outbox_events created + 2nd approve returns 409.
    let (st_ap, body_ap) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/admin/tasks/{task_hitl}/executions/{exec_approve}/approve"
                    ))
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"reason": "verified payload"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_ap, StatusCode::OK, "approve failed: {body_ap}");
    assert_eq!(body_ap["status"], "PENDING");
    assert_eq!(body_ap["decision"], "APPROVED");

    let outbox_cnt: i64 = sqlx::query(
        "SELECT count(*) FROM outbox_events \
         WHERE tenant_id = $1 AND task_id = $2 AND payload->>'execution_id' = $3",
    )
    .bind(tenant)
    .bind(task_hitl)
    .bind(exec_approve.to_string())
    .fetch_one(&pg_super)
    .await
    .unwrap()
    .get(0);
    assert_eq!(outbox_cnt, 1);

    let (st_ap2, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/admin/tasks/{task_hitl}/executions/{exec_approve}/approve"
                    ))
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_ap2, StatusCode::CONFLICT);

    // Reject -> DENIED + 0 outbox_events + 2nd reject returns 409.
    let (st_rj, body_rj) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/admin/tasks/{task_hitl}/executions/{exec_reject}/reject"
                    ))
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"reason": "not authorized"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_rj, StatusCode::OK, "reject failed: {body_rj}");
    assert_eq!(body_rj["status"], "DENIED");
    assert_eq!(body_rj["decision"], "REJECTED");

    let (st_rj2, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/admin/tasks/{task_hitl}/executions/{exec_reject}/reject"
                    ))
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_rj2, StatusCode::CONFLICT);

    // 5. GET /admin/executions: RLS tenant isolation, created_at ASC ordering, limit, 400 validation, UTF-8 sanitization.
    let tenant_b = Uuid::new_v4();
    let agent_b = Uuid::new_v4();
    let task_b = Uuid::new_v4();
    let exec_b = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants(id, name) VALUES ($1, 'admin-e2e-b')")
        .bind(tenant_b)
        .execute(&pg_super)
        .await
        .unwrap();
    sqlx::query("INSERT INTO agents(id, tenant_id, name) VALUES ($1, $2, 'agent-e2e-b')")
        .bind(agent_b)
        .bind(tenant_b)
        .execute(&pg_super)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit) \
         VALUES ($1, $2, $3, 'tenant-b-task', 'PENDING', 5, 1.0)",
    )
    .bind(task_b)
    .bind(tenant_b)
    .bind(agent_b)
    .execute(&pg_super)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tool_executions \
         (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version) \
         VALUES ($1, $2, $3, 'external.webhook', 'tb-q1', 'h-tb1', 'AWAITING_APPROVAL', 'v1')",
    )
    .bind(exec_b)
    .bind(tenant_b)
    .bind(task_b)
    .execute(&pg_super)
    .await
    .unwrap();

    // Seed two AWAITING_APPROVAL rows for tenant A with distinct timestamps and one OUTCOME_UNKNOWN with multibyte UTF-8 + control chars.
    let exec_old = Uuid::new_v4();
    let exec_new = Uuid::new_v4();
    let exec_utf8_unk = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tool_executions \
         (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version, created_at) \
         VALUES ($1, $2, $3, 'external.webhook', 'q-old', 'h-old', 'AWAITING_APPROVAL', 'v1', now() - interval '10 minutes')",
    )
    .bind(exec_old)
    .bind(tenant)
    .bind(task_hitl)
    .execute(&pg_super)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tool_executions \
         (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version, created_at) \
         VALUES ($1, $2, $3, 'external.webhook', 'q-new', 'h-new', 'AWAITING_APPROVAL', 'v1', now() - interval '1 minute')",
    )
    .bind(exec_new)
    .bind(tenant)
    .bind(task_hitl)
    .execute(&pg_super)
    .await
    .unwrap();

    let dirty_utf8 = format!("err\n\r\t{}", "ąęćżźółń🚀".repeat(25));
    sqlx::query(
        "INSERT INTO tool_executions \
         (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, policy_version, last_error) \
         VALUES ($1, $2, $3, 'external.webhook', 'q-utf8', 'h-utf8', 'OUTCOME_UNKNOWN', 'v1', $4)",
    )
    .bind(exec_utf8_unk)
    .bind(tenant)
    .bind(task_hitl)
    .bind(&dirty_utf8)
    .execute(&pg_super)
    .await
    .unwrap();

    // RLS: tenant A sees only its own 2 AWAITING_APPROVAL executions ordered oldest-first (never exec_b).
    let (st_q, body_q) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/admin/executions?status=AWAITING_APPROVAL&limit=50")
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_q, StatusCode::OK, "queue list failed: {body_q}");
    let items = body_q["executions"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["execution_id"], exec_old.to_string());
    assert_eq!(items[1]["execution_id"], exec_new.to_string());
    assert!(
        items
            .iter()
            .all(|it| it["execution_id"] != exec_b.to_string()),
        "RLS leak: tenant B execution visible to tenant A"
    );

    // limit=1 returns only the oldest item.
    let (st_q1, body_q1) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/admin/executions?status=AWAITING_APPROVAL&limit=1")
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_q1, StatusCode::OK);
    assert_eq!(body_q1["executions"].as_array().unwrap().len(), 1);
    assert_eq!(
        body_q1["executions"][0]["execution_id"],
        exec_old.to_string()
    );

    // OUTCOME_UNKNOWN returns UTF-8 sanitized & char-truncated last_error (<= 160 chars, zero control chars).
    let (st_qu, body_qu) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/admin/executions?status=OUTCOME_UNKNOWN&limit=10")
                    .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(st_qu, StatusCode::OK);
    let unk_items = body_qu["executions"].as_array().unwrap();
    assert_eq!(unk_items.len(), 1);
    let sanitized = unk_items[0]["last_error"].as_str().unwrap();
    assert_eq!(sanitized.chars().count(), 160);
    assert!(sanitized.chars().all(|c| !c.is_control()));

    // Invalid query params return 400 Bad Request.
    for bad_uri in [
        "/admin/executions?status=PENDING",
        "/admin/executions?status=AWAITING_APPROVAL&limit=0",
        "/admin/executions?status=AWAITING_APPROVAL&limit=101",
    ] {
        let (st_bad, _) = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(bad_uri)
                        .header(header::AUTHORIZATION, format!("Bearer {admin_tok}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad, StatusCode::BAD_REQUEST, "uri={bad_uri}");
    }
}
