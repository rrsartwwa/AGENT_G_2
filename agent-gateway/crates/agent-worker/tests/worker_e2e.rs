use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use agent_publisher::redis_resp::{
    RedisEndpoint as PubRedisEndpoint, RedisStreamClient as PubRedisClient,
};
use agent_publisher::{PublisherConfig, PublisherMetrics, publish_once};
use agent_worker::circuit_breaker::CircuitBreakerConfig;
use agent_worker::fs_tools::FsToolsConfig;
use agent_worker::mcp_tools::McpConfig;
use agent_worker::redis_streams::{RedisEndpoint, RedisStreamsClient};
use agent_worker::task_context::{
    TASK_CONTEXT_TYP, TaskContextVerifierConfig, canonical_args_hash,
};
use agent_worker::tools::{BoxFuture, ToolContext, ToolError, ToolHandler};
use agent_worker::{
    WorkerConfig, WorkerMetrics, WorkerRuntime, connect_pool, consume_once,
    consume_once_with_runtime,
};
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rand_core::OsRng;
use rust_decimal::Decimal;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

#[derive(Serialize)]
struct TaskContextClaims {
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

#[tokio::test]
async fn full_rust_pipeline_publisher_redis_worker_pg16_e2e() {
    let Ok(worker_dsn) = std::env::var("DATABASE_URL") else {
        eprintln!("skipping full_rust_pipeline_e2e: DATABASE_URL not set");
        return;
    };
    let Ok(pub_dsn) = std::env::var("PUBLISHER_DATABASE_URL") else {
        eprintln!("skipping full_rust_pipeline_e2e: PUBLISHER_DATABASE_URL not set");
        return;
    };
    let Ok(redis_url) = std::env::var("REDIS_URL") else {
        eprintln!("skipping full_rust_pipeline_e2e: REDIS_URL not set");
        return;
    };
    let Ok(admin_dsn) = std::env::var("RLS_ADMIN_DSN") else {
        eprintln!("skipping full_rust_pipeline_e2e: RLS_ADMIN_DSN not set");
        return;
    };

    let admin_pool = connect_pool(&admin_dsn).await.expect("admin pool");
    let pub_pool = connect_pool(&pub_dsn).await.expect("pub pool");
    let worker_pool = connect_pool(&worker_dsn).await.expect("worker pool");

    // Generate Ed25519 keypair: Gateway signs with private key, Worker only holds public key.
    let sk = SigningKey::generate(&mut OsRng);
    let priv_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let pub_pem = sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();

    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let exec_id = Uuid::new_v4();
    let stream_name = format!("gateway.tasks.ruste2e.{}", Uuid::new_v4().simple());
    let group_name = format!("rust-workers-{}", Uuid::new_v4().simple());

    sqlx::query("INSERT INTO tenants(id, name) VALUES ($1, $2)")
        .bind(tenant_id)
        .bind("rust-full-tenant")
        .execute(&admin_pool)
        .await
        .expect("insert tenant");
    sqlx::query("INSERT INTO agents(id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(agent_id)
        .bind(tenant_id)
        .bind("rust-full-agent")
        .execute(&admin_pool)
        .await
        .expect("insert agent");
    sqlx::query(
        "INSERT INTO tenant_tool_policies(tenant_id, tool_name, enabled, policy_version) \
         VALUES ($1, 'math.add', true, 'v1')",
    )
    .bind(tenant_id)
    .execute(&admin_pool)
    .await
    .expect("insert policy");
    sqlx::query(
        "INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit) \
         VALUES ($1, $2, $3, 'rust-e2e-task', 'PENDING', 5, 1.00)",
    )
    .bind(task_id)
    .bind(tenant_id)
    .bind(agent_id)
    .execute(&admin_pool)
    .await
    .expect("insert task");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some(TASK_CONTEXT_TYP.into());
    header.kid = Some("k1".into());
    let payload_for_hash = json!({ "arguments": { "right": "7.5", "left": "12.5" } });
    let signed_ctx = encode(
        &header,
        &TaskContextClaims {
            v: "1.0".into(),
            iss: "agent-gateway".into(),
            aud: "agent-worker".into(),
            sub: "e2e-user".into(),
            jti: Uuid::new_v4().to_string(),
            iat: now,
            exp: now + 300,
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            task_id: task_id.to_string(),
            execution_id: exec_id.to_string(),
            policy_version: "v1".into(),
            permissions: vec!["tools:execute".into(), "tool:math.add".into()],
            allowed_tools: vec!["math.add".into()],
            args_hash: Some(canonical_args_hash(&payload_for_hash)),
        },
        &EncodingKey::from_ed_pem(priv_pem.as_bytes()).unwrap(),
    )
    .expect("sign task context");

    sqlx::query(
        "INSERT INTO tool_executions(id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, \
         policy_version, signed_task_context, request_payload, estimated_cost) \
         VALUES ($1, $2, $3, 'math.add', $4, 'h1', 'PENDING', 'v1', $5, $6, 0.05)",
    )
    .bind(exec_id)
    .bind(tenant_id)
    .bind(task_id)
    .bind(format!("idem-{}", Uuid::new_v4()))
    .bind(&signed_ctx)
    .bind(json!({ "arguments": { "left": "12.5", "right": "7.5" } }))
    .execute(&admin_pool)
    .await
    .expect("insert execution");
    sqlx::query(
        "INSERT INTO outbox_events(tenant_id, task_id, event_type, payload, status) \
         VALUES ($1, $2, 'execution.ready', $3, 'pending')",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(json!({ "execution_id": exec_id.to_string() }))
    .execute(&admin_pool)
    .await
    .expect("insert outbox");

    // 1. Rust Publisher pushes outbox event to Redis Stream
    let pub_redis_ep = PubRedisEndpoint::parse(&redis_url, None, false).unwrap();
    let mut pub_redis = PubRedisClient::new(pub_redis_ep.clone());
    let pub_cfg = PublisherConfig {
        database_url: pub_dsn,
        redis: pub_redis_ep,
        stream_name: stream_name.clone(),
        dlq_name: format!("{stream_name}.dlq"),
        publisher_id: format!("rust-pub:{}", Uuid::new_v4()),
        batch_size: 50,
        lease_seconds: 30,
        max_attempts: 3,
        retry_base_seconds: 1,
        retry_max_seconds: 10,
        metrics_bind_addr: "127.0.0.1".into(),
        metrics_port: 0,
    };
    let pub_metrics = PublisherMetrics::new();
    let published = publish_once(&pub_pool, &mut pub_redis, &pub_cfg, &pub_metrics, Some(&[tenant_id]))
        .await
        .expect("publish_once");
    assert_eq!(published, 1);

    // 2. Rust Worker consumes from Redis Stream, verifies EdDSA JWT, executes math.add, settles budget & XACKs
    let mut pub_keys = HashMap::new();
    pub_keys.insert("k1".into(), pub_pem);
    let worker_redis_ep = RedisEndpoint::parse(&redis_url, None, false).unwrap();
    let mut worker_redis = RedisStreamsClient::new(worker_redis_ep.clone());
    worker_redis
        .xgroup_create_mkstream(&stream_name, &group_name)
        .await
        .expect("xgroup_create");

    let worker_cfg = WorkerConfig {
        database_url: worker_dsn,
        redis: worker_redis_ep,
        stream_name: stream_name.clone(),
        dlq_name: format!("{stream_name}.dlq"),
        consumer_group: group_name.clone(),
        consumer_name: format!("rust-worker:{}", Uuid::new_v4()),
        max_attempts: 3,
        lease_seconds: 30,
        heartbeat_interval_seconds: 1.0,
        claim_idle_ms: 60_000,
        claim_count: 20,
        task_context: TaskContextVerifierConfig {
            issuer: "agent-gateway".into(),
            audience: "agent-worker".into(),
            public_keys_pem: pub_keys,
            max_lifetime_seconds: 900,
            require_args_hash: false,
        },
        circuit_breaker: CircuitBreakerConfig::default(),
        fs_tools: FsToolsConfig::default(),
        mcp: McpConfig::default(),
        metrics_bind_addr: "127.0.0.1".into(),
        metrics_port: 0,
    };
    let worker_metrics = WorkerMetrics::new();
    let processed = consume_once(&worker_pool, &mut worker_redis, &worker_cfg, &worker_metrics, 500)
        .await
        .expect("consume_once");
    assert_eq!(processed, 1);

    // 3. Verify PG16 final state: SUCCEEDED, sum=20.0, budget SETTLED, audit logged, PEL=0
    let exec_row = sqlx::query("SELECT status, result FROM tool_executions WHERE id = $1")
        .bind(exec_id)
        .fetch_one(&admin_pool)
        .await
        .unwrap();
    assert_eq!(exec_row.get::<String, _>("status"), "SUCCEEDED");
    let res_val: Value = exec_row.get("result");
    assert_eq!(res_val["sum"], "20.0");

    let task_row =
        sqlx::query("SELECT used_tool_calls, budget_reserved, budget_spent FROM tasks WHERE id = $1")
            .bind(task_id)
            .fetch_one(&admin_pool)
            .await
            .unwrap();
    assert_eq!(task_row.get::<i32, _>("used_tool_calls"), 1);
    assert_eq!(task_row.get::<Decimal, _>("budget_reserved"), Decimal::ZERO);
    assert_eq!(
        task_row.get::<Decimal, _>("budget_spent"),
        Decimal::new(5, 2)
    );

    let res_status: String =
        sqlx::query("SELECT status FROM budget_reservations WHERE execution_id = $1")
            .bind(exec_id)
            .fetch_one(&admin_pool)
            .await
            .unwrap()
            .get("status");
    assert_eq!(res_status, "SETTLED");

    let audit_cnt: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM security_audit WHERE tenant_id = $1 AND action = 'worker.succeeded'",
    )
    .bind(tenant_id)
    .fetch_one(&admin_pool)
    .await
    .unwrap()
    .get("c");
    assert_eq!(audit_cnt, 1);

    let pending = worker_redis
        .xpending_count(&stream_name, &group_name)
        .await
        .expect("xpending");
    assert_eq!(pending, 0);

    let rendered = worker_metrics.render();
    assert!(rendered.contains("agent_gateway_worker_jobs_total{outcome=\"succeeded\"} 1"));

    // 4. Live PG16 jsonb args_hash tamper check: tampered request_payload MUST be DENIED even when REQUIRE_ARGS_HASH=false.
    let exec_tampered = Uuid::new_v4();
    let original_payload = json!({ "arguments": { "left": "1", "right": "2" } });
    let tampered_payload = json!({ "arguments": { "left": "999", "right": "2" } });
    let tampered_ctx = encode(
        &header,
        &TaskContextClaims {
            v: "1.0".into(),
            iss: "agent-gateway".into(),
            aud: "agent-worker".into(),
            sub: "e2e-user".into(),
            jti: Uuid::new_v4().to_string(),
            iat: now,
            exp: now + 300,
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            task_id: task_id.to_string(),
            execution_id: exec_tampered.to_string(),
            policy_version: "v1".into(),
            permissions: vec!["tools:execute".into(), "tool:math.add".into()],
            allowed_tools: vec!["math.add".into()],
            args_hash: Some(canonical_args_hash(&original_payload)),
        },
        &EncodingKey::from_ed_pem(priv_pem.as_bytes()).unwrap(),
    )
    .expect("encode tampered jwt");
    sqlx::query(
        "INSERT INTO tool_executions \
         (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, \
          policy_version, signed_task_context, request_payload, estimated_cost) \
         VALUES ($1, $2, $3, 'math.add', $4, 'hash-tampered', 'PENDING', \
                 'v1', $5, $6, 0.05)",
    )
    .bind(exec_tampered)
    .bind(tenant_id)
    .bind(task_id)
    .bind(format!("idem-tampered-{}", Uuid::new_v4()))
    .bind(&tampered_ctx)
    .bind(&tampered_payload)
    .execute(&admin_pool)
    .await
    .expect("insert tampered execution");
    sqlx::query(
        "INSERT INTO outbox_events(tenant_id, task_id, event_type, payload, status) \
         VALUES ($1, $2, 'execution.ready', $3, 'pending')",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(json!({ "execution_id": exec_tampered.to_string() }))
    .execute(&admin_pool)
    .await
    .expect("insert tampered outbox");

    let pub_t = publish_once(&pub_pool, &mut pub_redis, &pub_cfg, &pub_metrics, Some(&[tenant_id]))
        .await
        .expect("publish tampered");
    assert_eq!(pub_t, 1);
    let proc_t = consume_once(&worker_pool, &mut worker_redis, &worker_cfg, &worker_metrics, 500)
        .await
        .expect("consume tampered");
    assert_eq!(proc_t, 1);

    let tampered_status: String =
        sqlx::query("SELECT status FROM tool_executions WHERE id = $1")
            .bind(exec_tampered)
            .fetch_one(&admin_pool)
            .await
            .unwrap()
            .get("status");
    assert_eq!(tampered_status, "DENIED");

    let invalid_audit: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM security_audit \
         WHERE tenant_id = $1 AND action = 'worker.context_denied' \
           AND metadata->>'execution_id' = $2",
    )
    .bind(tenant_id)
    .bind(exec_tampered.to_string())
    .fetch_one(&admin_pool)
    .await
    .unwrap()
    .get("c");
    assert_eq!(invalid_audit, 1);

    // 5. M1 E2E: Custom ToolHandler + CircuitOpen -> RETRY_WAIT (no side effect sent, budget stays RESERVED).
    struct OpenCircuitStubHandler;
    impl ToolHandler for OpenCircuitStubHandler {
        fn name(&self) -> &str {
            "muse.cb_test"
        }
        fn validate(
            &self,
            _request_payload: &Value,
        ) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
            Ok(Box::new(()))
        }
        fn execute<'a>(
            &'a self,
            _prepared: Box<dyn Any + Send + Sync>,
            ctx: &'a ToolContext,
        ) -> BoxFuture<'a, Result<Value, ToolError>> {
            Box::pin(async move {
                ctx.circuit_breaker
                    .allow_request("mcp.local.invalid")
                    .map_err(|rej| ToolError::CircuitOpen {
                        host: rej.host,
                        retry_after_secs: rej.retry_after_secs,
                    })?;
                Ok(json!({ "ok": true }))
            })
        }
    }

    sqlx::query(
        "INSERT INTO tenant_tool_policies(tenant_id, tool_name, enabled, policy_version) \
         VALUES ($1, 'muse.cb_test', true, 'v1')",
    )
    .bind(tenant_id)
    .execute(&admin_pool)
    .await
    .expect("insert muse.cb_test policy");

    let exec_cb = Uuid::new_v4();
    let cb_payload = json!({ "arguments": {} });
    let cb_ctx = encode(
        &header,
        &TaskContextClaims {
            v: "1.0".into(),
            iss: "agent-gateway".into(),
            aud: "agent-worker".into(),
            sub: "e2e-user".into(),
            jti: Uuid::new_v4().to_string(),
            iat: now,
            exp: now + 300,
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            task_id: task_id.to_string(),
            execution_id: exec_cb.to_string(),
            policy_version: "v1".into(),
            permissions: vec!["tools:execute".into(), "tool:muse.cb_test".into()],
            allowed_tools: vec!["muse.cb_test".into()],
            args_hash: Some(canonical_args_hash(&cb_payload)),
        },
        &EncodingKey::from_ed_pem(priv_pem.as_bytes()).unwrap(),
    )
    .expect("encode cb jwt");

    sqlx::query(
        "INSERT INTO tool_executions \
         (id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, \
          policy_version, signed_task_context, request_payload, estimated_cost) \
         VALUES ($1, $2, $3, 'muse.cb_test', $4, 'hash-cb', 'PENDING', \
                 'v1', $5, $6, 0.05)",
    )
    .bind(exec_cb)
    .bind(tenant_id)
    .bind(task_id)
    .bind(format!("idem-cb-{}", Uuid::new_v4()))
    .bind(&cb_ctx)
    .bind(&cb_payload)
    .execute(&admin_pool)
    .await
    .expect("insert cb execution");
    sqlx::query(
        "INSERT INTO outbox_events(tenant_id, task_id, event_type, payload, status) \
         VALUES ($1, $2, 'execution.ready', $3, 'pending')",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(json!({ "execution_id": exec_cb.to_string() }))
    .execute(&admin_pool)
    .await
    .expect("insert cb outbox");

    let mut runtime = WorkerRuntime::new(&CircuitBreakerConfig {
        failure_threshold: 1,
        cooldown_seconds: 60,
        max_hosts: 10,
    })
    .expect("worker runtime");
    runtime.registry.register(Arc::new(OpenCircuitStubHandler));
    runtime.circuit_breaker.record_failure("mcp.local.invalid");

    let pub_cb = publish_once(&pub_pool, &mut pub_redis, &pub_cfg, &pub_metrics, Some(&[tenant_id]))
        .await
        .expect("publish cb");
    assert_eq!(pub_cb, 1);
    let proc_cb = consume_once_with_runtime(
        &worker_pool,
        &mut worker_redis,
        &worker_cfg,
        &worker_metrics,
        &runtime,
        500,
    )
    .await
    .expect("consume cb");
    assert_eq!(proc_cb, 1);

    let cb_row = sqlx::query(
        "SELECT status, last_error, next_attempt_at IS NOT NULL AS has_next FROM tool_executions WHERE id = $1",
    )
    .bind(exec_cb)
    .fetch_one(&admin_pool)
    .await
    .unwrap();
    assert_eq!(cb_row.get::<String, _>("status"), "RETRY_WAIT");
    assert!(cb_row.get::<bool, _>("has_next"));
    assert_eq!(
        cb_row.get::<Option<String>, _>("last_error").as_deref(),
        Some("circuit_open:mcp.local.invalid")
    );

    let cb_res_status: String =
        sqlx::query("SELECT status FROM budget_reservations WHERE execution_id = $1")
            .bind(exec_cb)
            .fetch_one(&admin_pool)
            .await
            .unwrap()
            .get("status");
    assert_eq!(cb_res_status, "RESERVED");

    let cb_audit: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM security_audit \
         WHERE tenant_id = $1 AND action = 'worker.circuit_open_retry' \
           AND metadata->>'execution_id' = $2",
    )
    .bind(tenant_id)
    .bind(exec_cb.to_string())
    .fetch_one(&admin_pool)
    .await
    .unwrap()
    .get("c");
    assert_eq!(cb_audit, 1);

    let rendered_cb = worker_metrics.render();
    assert!(rendered_cb.contains("agent_gateway_worker_circuit_breaker_rejections_total 1"));
    assert!(rendered_cb.contains("agent_gateway_worker_jobs_total{outcome=\"circuit_open_retry\"} 1"));
}
