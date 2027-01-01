use std::sync::{Arc, Mutex};

use agent_audit_exporter::s3_worm::S3WormClient;
use agent_audit_exporter::{
    connect_pool, export_tenant_once, export_tenant_to_worm, verify_against_worm_anchor,
    verify_audit_chain,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

async fn spawn_mock_s3_worm() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock s3");
    let addr = listener.local_addr().unwrap();
    let seen_requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = seen_requests.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let seen = seen_clone.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req_text.lines().next().unwrap_or("").to_string();
                seen.lock().unwrap().push(req_text.clone());

                let (status, body, extra_hdr) = if first_line.contains("?object-lock=") {
                    (
                        "200 OK",
                        r#"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>"#,
                        "",
                    )
                } else if first_line.contains("?versioning=") {
                    (
                        "200 OK",
                        r#"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"#,
                        "",
                    )
                } else if first_line.starts_with("PUT ") {
                    ("200 OK", "", "x-amz-version-id: v-rust-worm-1\r\n")
                } else {
                    ("404 Not Found", "not found", "")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra_hdr}Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), seen_requests)
}

#[tokio::test]
async fn audit_exporter_live_pg16_chain_jsonl_and_worm_e2e() {
    let Ok(exp_dsn) = std::env::var("AUDIT_EXPORTER_DATABASE_URL") else {
        eprintln!("skipping audit_exporter_live_pg16: AUDIT_EXPORTER_DATABASE_URL not set");
        return;
    };
    let Ok(admin_dsn) = std::env::var("RLS_ADMIN_DSN") else {
        eprintln!("skipping audit_exporter_live_pg16: RLS_ADMIN_DSN not set");
        return;
    };

    let admin_pool = connect_pool(&admin_dsn).await.expect("connect admin PG");
    let exp_pool = connect_pool(&exp_dsn).await.expect("connect exporter PG");

    let tenant_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();

    sqlx::query("INSERT INTO tenants(id, name) VALUES ($1, $2)")
        .bind(tenant_id)
        .bind("rust-audit-tenant")
        .execute(&admin_pool)
        .await
        .expect("insert tenant");
    sqlx::query("INSERT INTO agents(id, tenant_id, name) VALUES ($1, $2, $3)")
        .bind(agent_id)
        .bind(tenant_id)
        .bind("rust-audit-agent")
        .execute(&admin_pool)
        .await
        .expect("insert agent");
    sqlx::query(
        "INSERT INTO tasks(id, tenant_id, agent_id, name, status, max_tool_calls, budget_limit) \
         VALUES ($1, $2, $3, 'rust-audit-task', 'PENDING', 5, 1.00)",
    )
    .bind(task_id)
    .bind(tenant_id)
    .bind(agent_id)
    .execute(&admin_pool)
    .await
    .expect("insert task");

    for i in 1..=2 {
        sqlx::query(
            "INSERT INTO security_audit(tenant_id, task_id, action, metadata) VALUES ($1, $2, $3, $4)",
        )
        .bind(tenant_id)
        .bind(task_id)
        .bind(format!("test.audit.{i}"))
        .bind(json!({ "seq_hint": i }))
        .execute(&admin_pool)
        .await
        .expect("insert security_audit");
    }

    // 1. Verify SHA-256 hash chain as audit_exporter_runtime under RLS
    let verified_count = verify_audit_chain(&exp_pool, tenant_id)
        .await
        .expect("verify_audit_chain");
    assert_eq!(verified_count, 2);

    // 2. Incremental JSONL export + checkpoint idempotency
    let tmp = tempfile::tempdir().expect("tempdir");
    let n1 = export_tenant_once(&exp_pool, tenant_id, tmp.path())
        .await
        .expect("export_tenant_once");
    assert_eq!(n1, 2);
    let n2 = export_tenant_once(&exp_pool, tenant_id, tmp.path())
        .await
        .expect("export_tenant_once idempotent");
    assert_eq!(n2, 0);

    // 3. Add a 3rd audit event and export incrementally to mock S3 WORM with SigV4 + COMPLIANCE
    sqlx::query(
        "INSERT INTO security_audit(tenant_id, task_id, action, metadata) VALUES ($1, $2, 'test.audit.3', $3)",
    )
    .bind(tenant_id)
    .bind(task_id)
    .bind(json!({ "seq_hint": 3 }))
    .execute(&admin_pool)
    .await
    .expect("insert 3rd audit");

    let (endpoint, seen) = spawn_mock_s3_worm().await;
    let s3 = S3WormClient::new(&endpoint, "audit-worm", "test-ak", "test-sk", "us-east-1", true)
        .expect("s3 client");
    let info = s3
        .verify_worm_bucket(true, 30)
        .await
        .expect("verify_worm_bucket");
    assert!(info.object_lock_enabled && info.versioning_enabled);
    assert_eq!(info.default_retention_mode.as_deref(), Some("COMPLIANCE"));
    assert_eq!(info.default_retention_days, Some(30));

    let manifest = export_tenant_to_worm(&exp_pool, tenant_id, &s3, "COMPLIANCE", 30)
        .await
        .expect("export_tenant_to_worm")
        .expect("non-empty manifest");
    assert_eq!(manifest.first_seq, 3);
    assert_eq!(manifest.last_seq, 3);
    assert_eq!(manifest.row_count, 1);
    assert_eq!(manifest.batch_version_id.as_deref(), Some("v-rust-worm-1"));

    // Verify SigV4 + WORM headers were sent
    {
        let reqs = seen.lock().unwrap();
        let put_reqs: Vec<&String> = reqs.iter().filter(|r| r.starts_with("PUT ")).collect();
        assert_eq!(put_reqs.len(), 2); // batch .jsonl + anchor .manifest.json
        for r in put_reqs {
            let lower = r.to_ascii_lowercase();
            assert!(lower.contains("aws4-hmac-sha256"));
            assert!(lower.contains("x-amz-object-lock-mode: compliance"));
            assert!(lower.contains("content-md5:"));
        }
    }

    // Verify DB matches WORM anchor
    let max_seq = verify_against_worm_anchor(&exp_pool, tenant_id, &manifest)
        .await
        .expect("verify_against_worm_anchor");
    assert_eq!(max_seq, 3);
}
