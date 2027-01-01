use agent_reconciler::{ReconcilerConfig, ReconcilerMetrics, connect_pool, reconcile_once};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

#[tokio::test]
async fn reconciler_live_pg16_e2e_all_five_invariants() {
    let Ok(rec_dsn) = std::env::var("RECONCILER_DATABASE_URL") else {
        eprintln!("skipping reconciler_live_pg16_e2e: RECONCILER_DATABASE_URL not set");
        return;
    };
    let Ok(admin_dsn) = std::env::var("RLS_ADMIN_DSN") else {
        eprintln!("skipping reconciler_live_pg16_e2e: RLS_ADMIN_DSN not set");
        return;
    };

    let admin_pool = connect_pool(&admin_dsn).await.expect("connect admin PG");
    let rec_pool = connect_pool(&rec_dsn).await.expect("connect reconciler PG");

    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants(id, name) VALUES ($1, $2)")
        .bind(tenant_id)
        .bind("rust-rec-tenant")
        .execute(&admin_pool)
        .await
        .expect("insert tenant");
    sqlx::query("INSERT INTO agents(id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(agent_id)
        .bind(tenant_id)
        .bind("rust-rec-agent")
        .execute(&admin_pool)
        .await
        .expect("insert agent");
    sqlx::query(
        "INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit, budget_reserved) \
         VALUES ($1, $2, $3, 'rust-rec-task', 'RUNNING', 10, 10.00, 0.30)",
    )
    .bind(task_id)
    .bind(tenant_id)
    .bind(agent_id)
    .execute(&admin_pool)
    .await
    .expect("insert task");

    // 1. Dead outbox -> PENDING execution should become FAILED + release reservation
    let dead_exec = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tool_executions(id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, \
         policy_version, signed_task_context, request_payload, estimated_cost) \
         VALUES ($1, $2, $3, 'math.add', $4, 'h1', 'PENDING', 'v1', 'ctx', '{}'::jsonb, 0.10)",
    )
    .bind(dead_exec)
    .bind(tenant_id)
    .bind(task_id)
    .bind(format!("dead-{}", Uuid::new_v4()))
    .execute(&admin_pool)
    .await
    .expect("insert dead_exec");
    sqlx::query(
        "INSERT INTO budget_reservations(tenant_id, execution_id, amount, status) VALUES ($1, $2, 0.10, 'RESERVED')",
    )
    .bind(tenant_id)
    .bind(dead_exec)
    .execute(&admin_pool)
    .await
    .expect("insert dead_exec res");
    sqlx::query(
        "INSERT INTO outbox_events(tenant_id, task_id, event_type, payload, status) \
         VALUES ($1, $2, 'execution.ready', $3, 'dead')",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(json!({ "execution_id": dead_exec.to_string() }))
    .execute(&admin_pool)
    .await
    .expect("insert dead outbox");

    // 2. Expired RUNNING non-idempotent tool -> OUTCOME_UNKNOWN, reservation stays RESERVED
    let non_idem_exec = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tool_executions(id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, \
         policy_version, signed_task_context, request_payload, estimated_cost, lease_owner, lease_until, attempt_count) \
         VALUES ($1, $2, $3, 'external.webhook', $4, 'h2', 'RUNNING', 'v1', 'ctx', '{}'::jsonb, 0.10, 'w1', now() - interval '5 minutes', 1)",
    )
    .bind(non_idem_exec)
    .bind(tenant_id)
    .bind(task_id)
    .bind(format!("nonidem-{}", Uuid::new_v4()))
    .execute(&admin_pool)
    .await
    .expect("insert non_idem_exec");
    sqlx::query(
        "INSERT INTO budget_reservations(tenant_id, execution_id, amount, status) VALUES ($1, $2, 0.10, 'RESERVED')",
    )
    .bind(tenant_id)
    .bind(non_idem_exec)
    .execute(&admin_pool)
    .await
    .expect("insert non_idem_exec res");

    // 3. Expired RUNNING pure-idempotent tool -> requeued to PENDING + release reservation + new outbox
    let idem_exec = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tool_executions(id, tenant_id, task_id, tool_name, idempotency_key, request_hash, status, \
         policy_version, signed_task_context, request_payload, estimated_cost, lease_owner, lease_until, attempt_count) \
         VALUES ($1, $2, $3, 'math.add', $4, 'h3', 'RUNNING', 'v1', 'ctx', '{}'::jsonb, 0.10, 'w1', now() - interval '5 minutes', 1)",
    )
    .bind(idem_exec)
    .bind(tenant_id)
    .bind(task_id)
    .bind(format!("idem-{}", Uuid::new_v4()))
    .execute(&admin_pool)
    .await
    .expect("insert idem_exec");
    sqlx::query(
        "INSERT INTO budget_reservations(tenant_id, execution_id, amount, status) VALUES ($1, $2, 0.10, 'RESERVED')",
    )
    .bind(tenant_id)
    .bind(idem_exec)
    .execute(&admin_pool)
    .await
    .expect("insert idem_exec res");

    let cfg = ReconcilerConfig {
        database_url: rec_dsn,
        reconciler_id: format!("rust-rec-test:{}", Uuid::new_v4()),
        max_attempts: 3,
        batch_size: 50,
        interval_seconds: 10.0,
        metrics_bind_addr: "127.0.0.1".into(),
        metrics_port: 0,
    };
    let metrics = ReconcilerMetrics::new();

    let summary = reconcile_once(&rec_pool, &cfg, &metrics, Some(&[tenant_id]))
        .await
        .expect("reconcile_once");
    assert_eq!(summary.dead_outbox, 1);
    assert_eq!(summary.expired_running, 2);
    assert_eq!(summary.budget_drift, 0);
    assert_eq!(summary.outcome_unknown, 1);

    // Verify statuses
    let s_dead: String = sqlx::query("SELECT status FROM tool_executions WHERE id = $1")
        .bind(dead_exec)
        .fetch_one(&admin_pool)
        .await
        .unwrap()
        .get("status");
    assert_eq!(s_dead, "FAILED");

    let s_non_idem: String = sqlx::query("SELECT status FROM tool_executions WHERE id = $1")
        .bind(non_idem_exec)
        .fetch_one(&admin_pool)
        .await
        .unwrap()
        .get("status");
    assert_eq!(s_non_idem, "OUTCOME_UNKNOWN");

    let s_idem: String = sqlx::query("SELECT status FROM tool_executions WHERE id = $1")
        .bind(idem_exec)
        .fetch_one(&admin_pool)
        .await
        .unwrap()
        .get("status");
    assert_eq!(s_idem, "PENDING");

    // Second pass: audit_outcome_unknown must be deduplicated (0 new actions)
    let summary2 = reconcile_once(&rec_pool, &cfg, &metrics, Some(&[tenant_id]))
        .await
        .expect("second reconcile_once");
    assert!(!summary2.any());

    let rendered = metrics.render();
    assert!(rendered.contains("agent_gateway_reconciler_actions_total{action=\"dead_outbox\"} 1"));
    assert!(
        rendered.contains("agent_gateway_reconciler_actions_total{action=\"expired_running\"} 2")
    );
    assert!(
        rendered.contains("agent_gateway_reconciler_actions_total{action=\"outcome_unknown\"} 1")
    );
}
