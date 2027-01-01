pub mod s3_worm;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row, Transaction};
use thiserror::Error;
use uuid::Uuid;

use crate::s3_worm::{S3WormClient, WormError};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const DEFAULT_EXPORT_BATCH_SIZE: i64 = 1000;

#[derive(Debug, Error)]
pub enum ExporterError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("audit chain corrupted: {0}")]
    ChainCorrupted(String),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("WORM storage error: {0}")]
    Worm(#[from] WormError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WormAnchorManifest {
    pub tenant_id: String,
    pub first_seq: i64,
    pub last_seq: i64,
    pub row_count: usize,
    pub head_hash: String,
    pub batch_key: String,
    pub batch_sha256: String,
    pub batch_version_id: Option<String>,
    pub retention_mode: String,
    pub exported_at: String,
    pub manifest_key: Option<String>,
    pub manifest_version_id: Option<String>,
}

pub fn resolve_ensure_bucket(
    cli_value: Option<bool>,
    env_value: Option<&str>,
) -> Result<bool, ExporterError> {
    if let Some(v) = cli_value {
        return Ok(v);
    }
    let Some(raw) = env_value else {
        return Ok(false);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" => Ok(true),
        "0" | "false" | "" => Ok(false),
        other => Err(ExporterError::Config(format!(
            "Invalid AUDIT_WORM_ENSURE_BUCKET value: '{other}'"
        ))),
    }
}

pub fn compute_entry_hash(
    tenant_id: &str,
    seq_no: i64,
    task_id: Option<&str>,
    action: &str,
    metadata_text: &str,
    occurred_at_iso: &str,
    prev_hash: &str,
) -> String {
    let canonical = format!(
        "{tenant_id}|{seq_no}|{}|{action}|{metadata_text}|{occurred_at_iso}|{prev_hash}",
        task_id.unwrap_or("")
    );
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

pub async fn connect_pool(database_url: &str) -> Result<PgPool, ExporterError> {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(database_url)
        .await?;
    Ok(pool)
}

pub async fn list_tenants(pool: &PgPool) -> Result<Vec<Uuid>, ExporterError> {
    let rows = sqlx::query("SELECT id FROM app.list_tenant_ids()")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| r.get::<Uuid, _>("id")).collect())
}

async fn begin_tenant_tx(
    pool: &PgPool,
    tenant_id: Uuid,
) -> Result<Transaction<'_, Postgres>, ExporterError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub async fn verify_audit_chain(pool: &PgPool, tenant_id: Uuid) -> Result<usize, ExporterError> {
    let tenant_str = tenant_id.to_string();
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq: i64 = 1;
    let mut cursor_seq: i64 = 0;
    let mut total_rows: usize = 0;

    loop {
        let rows = sqlx::query(
            r#"
            SELECT seq_no, task_id, action, metadata::text AS metadata_text,
                   to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_iso,
                   prev_hash, entry_hash
            FROM security_audit
            WHERE tenant_id = $1 AND seq_no > $2
            ORDER BY seq_no ASC
            LIMIT $3
            "#,
        )
        .bind(tenant_id)
        .bind(cursor_seq)
        .bind(DEFAULT_EXPORT_BATCH_SIZE)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            break;
        }
        let batch_len = rows.len();

        for r in &rows {
            let seq_no: i64 = r.get("seq_no");
            let task_id: Option<Uuid> = r.get("task_id");
            let action: String = r.get("action");
            let metadata_text: String = r.get("metadata_text");
            let occurred_iso: String = r.get("occurred_iso");
            let prev_hash: String = r.get("prev_hash");
            let entry_hash: String = r.get("entry_hash");

            if seq_no != expected_seq {
                return Err(ExporterError::ChainCorrupted(format!(
                    "Gap or out-of-order seq_no={seq_no}, expected={expected_seq}"
                )));
            }
            if prev_hash != expected_prev {
                return Err(ExporterError::ChainCorrupted(format!(
                    "prev_hash mismatch at seq_no={seq_no}"
                )));
            }
            let task_str = task_id.map(|u| u.to_string());
            let computed = compute_entry_hash(
                &tenant_str,
                seq_no,
                task_str.as_deref(),
                &action,
                &metadata_text,
                &occurred_iso,
                &prev_hash,
            );
            if computed != entry_hash {
                return Err(ExporterError::ChainCorrupted(format!(
                    "entry_hash mismatch at seq_no={seq_no}"
                )));
            }
            expected_prev = entry_hash;
            cursor_seq = seq_no;
            expected_seq += 1;
            total_rows += 1;
        }

        if (batch_len as i64) < DEFAULT_EXPORT_BATCH_SIZE {
            break;
        }
    }

    tx.commit().await?;
    Ok(total_rows)
}

pub async fn export_tenant_once(
    pool: &PgPool,
    tenant_id: Uuid,
    output_dir: &Path,
) -> Result<usize, ExporterError> {
    let tenant_str = tenant_id.to_string();
    std::fs::create_dir_all(output_dir)?;
    let target_file = output_dir.join(format!("{tenant_str}.jsonl"));
    let mut total_exported: usize = 0;

    loop {
        let mut tx = begin_tenant_tx(pool, tenant_id).await?;
        let cp = sqlx::query(
            "SELECT last_exported_seq, last_exported_hash FROM audit_export_checkpoints WHERE tenant_id = $1 FOR UPDATE",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

        let last_seq: i64 = cp.as_ref().map(|r| r.get("last_exported_seq")).unwrap_or(0);
        let last_hash: String = cp
            .as_ref()
            .and_then(|r| r.get::<Option<String>, _>("last_exported_hash"))
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let rows = sqlx::query(
            r#"
            SELECT id, seq_no, task_id, action, metadata::text AS metadata_text,
                   to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_iso,
                   prev_hash, entry_hash
            FROM security_audit
            WHERE tenant_id = $1 AND seq_no > $2
            ORDER BY seq_no ASC
            LIMIT $3
            "#,
        )
        .bind(tenant_id)
        .bind(last_seq)
        .bind(DEFAULT_EXPORT_BATCH_SIZE)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            tx.commit().await?;
            break;
        }
        let batch_len = rows.len();

        let mut lines = Vec::with_capacity(batch_len);
        let mut expected_seq = last_seq + 1;
        let mut expected_prev = last_hash;
        for r in &rows {
            let audit_id: Uuid = r.get("id");
            let seq_no: i64 = r.get("seq_no");
            let task_id: Option<Uuid> = r.get("task_id");
            let action: String = r.get("action");
            let metadata_text: String = r.get("metadata_text");
            let occurred_iso: String = r.get("occurred_iso");
            let prev_hash: String = r.get("prev_hash");
            let entry_hash: String = r.get("entry_hash");

            if seq_no != expected_seq || prev_hash != expected_prev {
                return Err(ExporterError::ChainCorrupted(format!(
                    "Export chain broken at seq_no={seq_no}"
                )));
            }
            let task_str = task_id.map(|u| u.to_string());
            let computed = compute_entry_hash(
                &tenant_str,
                seq_no,
                task_str.as_deref(),
                &action,
                &metadata_text,
                &occurred_iso,
                &prev_hash,
            );
            if computed != entry_hash {
                return Err(ExporterError::ChainCorrupted(format!(
                    "Export hash mismatch at seq_no={seq_no}"
                )));
            }
            let meta_val: Value = serde_json::from_str(&metadata_text)?;
            lines.push(serde_json::to_string(&json!({
                "id": audit_id.to_string(),
                "tenant_id": tenant_str,
                "seq_no": seq_no,
                "task_id": task_str,
                "action": action,
                "metadata": meta_val,
                "occurred_at": occurred_iso,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }))?);
            expected_prev = entry_hash;
            expected_seq += 1;
        }

        let mut fh = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target_file)?;
        for line in &lines {
            writeln!(fh, "{line}")?;
        }
        fh.sync_all()?;

        let new_seq = expected_seq - 1;
        sqlx::query(
            r#"
            INSERT INTO audit_export_checkpoints(tenant_id, last_exported_seq, last_exported_hash, updated_at)
            VALUES ($1, $2, $3, now())
            ON CONFLICT (tenant_id) DO UPDATE
            SET last_exported_seq = EXCLUDED.last_exported_seq,
                last_exported_hash = EXCLUDED.last_exported_hash,
                updated_at = now()
            "#,
        )
        .bind(tenant_id)
        .bind(new_seq)
        .bind(&expected_prev)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        total_exported += lines.len();

        if (batch_len as i64) < DEFAULT_EXPORT_BATCH_SIZE {
            break;
        }
    }

    Ok(total_exported)
}

pub async fn export_tenant_to_worm(
    pool: &PgPool,
    tenant_id: Uuid,
    s3_client: &S3WormClient,
    retention_mode: &str,
    retention_days: i64,
) -> Result<Option<WormAnchorManifest>, ExporterError> {
    let tenant_str = tenant_id.to_string();
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let cp = sqlx::query(
        "SELECT last_exported_seq, last_exported_hash FROM audit_export_checkpoints WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await?;

    let last_seq: i64 = cp.as_ref().map(|r| r.get("last_exported_seq")).unwrap_or(0);
    let last_hash: String = cp
        .as_ref()
        .and_then(|r| r.get::<Option<String>, _>("last_exported_hash"))
        .unwrap_or_else(|| GENESIS_HASH.to_string());

    let rows = sqlx::query(
        r#"
        SELECT id, seq_no, task_id, action, metadata::text AS metadata_text,
               to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_iso,
               prev_hash, entry_hash
        FROM security_audit
        WHERE tenant_id = $1 AND seq_no > $2
        ORDER BY seq_no ASC
        LIMIT $3
        "#,
    )
    .bind(tenant_id)
    .bind(last_seq)
    .bind(DEFAULT_EXPORT_BATCH_SIZE)
    .fetch_all(&mut *tx)
    .await?;

    if rows.is_empty() {
        tx.commit().await?;
        return Ok(None);
    }

    let first_seq = last_seq + 1;
    let mut lines = Vec::with_capacity(rows.len());
    let mut expected_seq = first_seq;
    let mut expected_prev = last_hash;

    for r in &rows {
        let audit_id: Uuid = r.get("id");
        let seq_no: i64 = r.get("seq_no");
        let task_id: Option<Uuid> = r.get("task_id");
        let action: String = r.get("action");
        let metadata_text: String = r.get("metadata_text");
        let occurred_iso: String = r.get("occurred_iso");
        let prev_hash: String = r.get("prev_hash");
        let entry_hash: String = r.get("entry_hash");

        if seq_no != expected_seq || prev_hash != expected_prev {
            return Err(ExporterError::ChainCorrupted(format!(
                "WORM export chain broken at seq_no={seq_no}"
            )));
        }
        let task_str = task_id.map(|u| u.to_string());
        let computed = compute_entry_hash(
            &tenant_str,
            seq_no,
            task_str.as_deref(),
            &action,
            &metadata_text,
            &occurred_iso,
            &prev_hash,
        );
        if computed != entry_hash {
            return Err(ExporterError::ChainCorrupted(format!(
                "WORM export hash mismatch at seq_no={seq_no}"
            )));
        }
        let meta_val: Value = serde_json::from_str(&metadata_text)?;
        lines.push(serde_json::to_string(&json!({
            "id": audit_id.to_string(),
            "tenant_id": tenant_str,
            "seq_no": seq_no,
            "task_id": task_str,
            "action": action,
            "metadata": meta_val,
            "occurred_at": occurred_iso,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }))?);
        expected_prev = entry_hash;
        expected_seq += 1;
    }

    let new_seq = expected_seq - 1;
    let new_hash = expected_prev;
    let mut batch_bytes = lines.join("\n").into_bytes();
    batch_bytes.push(b'\n');
    let batch_sha256 = hex::encode(Sha256::digest(&batch_bytes));
    let batch_key = format!("audit/{tenant_str}/{first_seq:020}-{new_seq:020}.jsonl");
    let batch_version_id = s3_client
        .put_worm_object(
            &batch_key,
            &batch_bytes,
            "application/x-ndjson",
            retention_mode,
            retention_days,
        )
        .await?;

    let mut manifest = WormAnchorManifest {
        tenant_id: tenant_str.clone(),
        first_seq,
        last_seq: new_seq,
        row_count: lines.len(),
        head_hash: new_hash.clone(),
        batch_key,
        batch_sha256,
        batch_version_id,
        retention_mode: retention_mode.to_string(),
        exported_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        manifest_key: None,
        manifest_version_id: None,
    };
    let mut manifest_bytes = serde_json::to_vec(&manifest)?;
    manifest_bytes.push(b'\n');
    let manifest_key = format!("audit/{tenant_str}/anchors/{new_seq:020}.manifest.json");
    let manifest_version_id = s3_client
        .put_worm_object(
            &manifest_key,
            &manifest_bytes,
            "application/json",
            retention_mode,
            retention_days,
        )
        .await?;

    sqlx::query(
        r#"
        INSERT INTO audit_export_checkpoints(tenant_id, last_exported_seq, last_exported_hash, updated_at)
        VALUES ($1, $2, $3, now())
        ON CONFLICT (tenant_id) DO UPDATE
        SET last_exported_seq = EXCLUDED.last_exported_seq,
            last_exported_hash = EXCLUDED.last_exported_hash,
            updated_at = now()
        "#,
    )
    .bind(tenant_id)
    .bind(new_seq)
    .bind(&new_hash)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    manifest.manifest_key = Some(manifest_key);
    manifest.manifest_version_id = manifest_version_id;
    Ok(Some(manifest))
}

pub async fn verify_against_worm_anchor(
    pool: &PgPool,
    tenant_id: Uuid,
    anchor: &WormAnchorManifest,
) -> Result<i64, ExporterError> {
    verify_audit_chain(pool, tenant_id).await?;
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let max_seq: i64 = sqlx::query(
        "SELECT COALESCE(MAX(seq_no), 0) AS max_seq FROM security_audit WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await?
    .get("max_seq");
    if max_seq < anchor.last_seq {
        return Err(ExporterError::ChainCorrupted(format!(
            "Tail truncation detected: DB head seq_no={max_seq} is behind WORM anchor seq_no={}",
            anchor.last_seq
        )));
    }
    let anchor_row =
        sqlx::query("SELECT entry_hash FROM security_audit WHERE tenant_id = $1 AND seq_no = $2")
            .bind(tenant_id)
            .bind(anchor.last_seq)
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;

    let db_hash = anchor_row.map(|r| r.get::<String, _>("entry_hash"));
    if db_hash.as_deref() != Some(anchor.head_hash.as_str()) {
        return Err(ExporterError::ChainCorrupted(format!(
            "History rewrite detected: DB entry_hash diverges from WORM anchor at seq_no={}",
            anchor.last_seq
        )));
    }
    Ok(max_seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tri_state_ensure_bucket_precedence() {
        assert!(!resolve_ensure_bucket(None, None).unwrap());
        assert!(resolve_ensure_bucket(None, Some("1")).unwrap());
        assert!(resolve_ensure_bucket(None, Some("true")).unwrap());
        assert!(!resolve_ensure_bucket(Some(false), Some("1")).unwrap());
        assert!(resolve_ensure_bucket(Some(true), Some("0")).unwrap());
        assert!(resolve_ensure_bucket(None, Some("maybe")).is_err());
    }
}
