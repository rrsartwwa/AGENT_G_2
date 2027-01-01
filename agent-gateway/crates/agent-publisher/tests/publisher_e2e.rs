use agent_publisher::redis_resp::{RedisEndpoint, RedisStreamClient};
use agent_publisher::{PublisherConfig, PublisherMetrics, connect_pool, publish_once};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

#[tokio::test]
async fn publisher_live_pg16_and_redis_e2e() {
    let Ok(pub_dsn) = std::env::var("PUBLISHER_DATABASE_URL") else {
        eprintln!("skipping publisher_live_pg16_and_redis_e2e: PUBLISHER_DATABASE_URL not set");
        return;
    };
    let Ok(redis_url) = std::env::var("REDIS_URL") else {
        eprintln!("skipping publisher_live_pg16_and_redis_e2e: REDIS_URL not set");
        return;
    };
    let Ok(admin_dsn) = std::env::var("RLS_ADMIN_DSN") else {
        eprintln!("skipping publisher_live_pg16_and_redis_e2e: RLS_ADMIN_DSN not set");
        return;
    };

    let admin_pool = connect_pool(&admin_dsn).await.expect("connect admin PG");
    let pub_pool = connect_pool(&pub_dsn).await.expect("connect publisher PG");

    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let exec_id = Uuid::new_v4();
    let event_id = Uuid::new_v4();
    let stream_name = format!("gateway.tasks.rustpub.{}", Uuid::new_v4().simple());

    // Seed tenant, agent, task, execution, and pending outbox_events row
    sqlx::query("INSERT INTO tenants(id, name) VALUES ($1, $2)")
        .bind(tenant_id)
        .bind("rust-pub-tenant")
        .execute(&admin_pool)
        .await
        .expect("insert tenant");
    sqlx::query("INSERT INTO agents(id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(agent_id)
        .bind(tenant_id)
        .bind("rust-pub-agent")
        .execute(&admin_pool)
        .await
        .expect("insert agent");
    sqlx::query(
        "INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit) \
         VALUES ($1, $2, $3, $4, 'PENDING', 5, 1.00)",
    )
    .bind(task_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind("rust-pub-task")
    .execute(&admin_pool)
    .await
    .expect("insert task");
    sqlx::query(
        "INSERT INTO tool_executions(id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, \
         policy_version, signed_task_context, request_payload, estimated_cost) \
         VALUES ($1, $2, $3, 'math.add', $4, 'hash123', 'PENDING', 'v1', 'ctx', '{}'::jsonb, 0.01)",
    )
    .bind(exec_id)
    .bind(tenant_id)
    .bind(task_id)
    .bind(format!("idem-{}", Uuid::new_v4()))
    .execute(&admin_pool)
    .await
    .expect("insert execution");
    sqlx::query(
        "INSERT INTO outbox_events(id, tenant_id, task_id, event_type, payload, status) \
         VALUES ($1, $2, $3, 'tool.execute', $4, 'pending')",
    )
    .bind(event_id)
    .bind(tenant_id)
    .bind(task_id)
    .bind(json!({
        "execution_id": exec_id.to_string(),
        "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    }))
    .execute(&admin_pool)
    .await
    .expect("insert outbox");

    let redis_ep = RedisEndpoint::parse(&redis_url, None, false).expect("parse redis");
    let mut redis = RedisStreamClient::new(redis_ep.clone());
    let cfg = PublisherConfig {
        database_url: pub_dsn,
        redis: redis_ep,
        stream_name: stream_name.clone(),
        dlq_name: format!("{stream_name}.dlq"),
        publisher_id: format!("rust-pub-test:{}", Uuid::new_v4()),
        batch_size: 50,
        lease_seconds: 30,
        max_attempts: 3,
        retry_base_seconds: 1,
        retry_max_seconds: 10,
        metrics_bind_addr: "127.0.0.1".into(),
        metrics_port: 0,
    };
    let metrics = PublisherMetrics::new();

    // First pass: publishes exactly 1 event
    let count = publish_once(&pub_pool, &mut redis, &cfg, &metrics, Some(&[tenant_id]))
        .await
        .expect("publish_once");
    assert_eq!(count, 1);

    // Verify DB row transitioned to published with non-empty redis_message_id
    let row = sqlx::query(
        "SELECT status, redis_message_id, lease_owner FROM outbox_events WHERE id = $1",
    )
    .bind(event_id)
    .fetch_one(&admin_pool)
    .await
    .expect("fetch outbox row");
    assert_eq!(row.get::<String, _>("status"), "published");
    let msg_id: Option<String> = row.get("redis_message_id");
    assert!(msg_id.as_deref().unwrap_or("").contains('-'));
    assert!(row.get::<Option<String>, _>("lease_owner").is_none());

    // Verify Redis Stream received the entry
    let slen = redis.xlen(&stream_name).await.expect("xlen");
    assert_eq!(slen, 1);

    // Verify metrics recorded published=1
    let rendered = metrics.render();
    assert!(rendered.contains("agent_gateway_outbox_events_total{status=\"published\"} 1"));

    // Second pass: idempotent (0 events)
    let count2 = publish_once(&pub_pool, &mut redis, &cfg, &metrics, Some(&[tenant_id]))
        .await
        .expect("second publish_once");
    assert_eq!(count2, 0);
}
