use std::path::PathBuf;

use agent_audit_exporter::s3_worm::S3WormClient;
use agent_audit_exporter::{
    connect_pool, export_tenant_once, export_tenant_to_worm, list_tenants, resolve_ensure_bucket,
};
use serde_json::json;
use tracing::error;

#[derive(Debug)]
struct CliArgs {
    output_dir: PathBuf,
    worm: bool,
    ensure_bucket: Option<bool>,
    require_default_retention: bool,
    retention_mode: String,
    retention_days: i64,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut output_dir = PathBuf::from(
        std::env::var("AUDIT_EXPORT_DIR").unwrap_or_else(|_| "/tmp/audit-export".into()),
    );
    let mut worm = false;
    let mut ensure_bucket: Option<bool> = None;
    let mut require_default_retention = false;
    let mut retention_mode =
        std::env::var("AUDIT_WORM_RETENTION_MODE").unwrap_or_else(|_| "COMPLIANCE".into());
    let mut retention_days: i64 = std::env::var("AUDIT_WORM_RETENTION_DAYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--once" => {}
            "--worm" => worm = true,
            "--ensure-bucket" => ensure_bucket = Some(true),
            "--no-ensure-bucket" => ensure_bucket = Some(false),
            "--require-default-retention" => require_default_retention = true,
            "--output-dir" => {
                output_dir = PathBuf::from(args.next().ok_or("--output-dir requires a value")?);
            }
            "--retention-mode" => {
                retention_mode = args.next().ok_or("--retention-mode requires a value")?;
            }
            "--retention-days" => {
                let raw = args.next().ok_or("--retention-days requires a value")?;
                retention_days = raw
                    .parse()
                    .map_err(|_| format!("invalid --retention-days: {raw}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok(CliArgs {
        output_dir,
        worm,
        ensure_bucket,
        require_default_retention,
        retention_mode,
        retention_days,
    })
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let cli = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "invalid CLI arguments");
            std::process::exit(2);
        }
    };

    let dsn = match std::env::var("AUDIT_EXPORTER_DATABASE_URL") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            error!("AUDIT_EXPORTER_DATABASE_URL is required");
            std::process::exit(2);
        }
    };

    let pool = match connect_pool(&dsn).await {
        Ok(p) => p,
        Err(e) => {
            error!(error = %e, "failed to connect to PostgreSQL");
            std::process::exit(1);
        }
    };

    let s3_client = if cli.worm {
        match S3WormClient::from_env() {
            Ok(client) => {
                let env_val = std::env::var("AUDIT_WORM_ENSURE_BUCKET").ok();
                let should_ensure =
                    match resolve_ensure_bucket(cli.ensure_bucket, env_val.as_deref()) {
                        Ok(v) => v,
                        Err(e) => {
                            error!(error = %e, "invalid ensure-bucket config");
                            std::process::exit(2);
                        }
                    };
                if should_ensure && let Err(e) = client.ensure_worm_bucket().await {
                    error!(error = %e, "ensure_worm_bucket failed");
                    std::process::exit(1);
                }
                if let Err(e) = client
                    .verify_worm_bucket(cli.require_default_retention, cli.retention_days)
                    .await
                {
                    error!(error = %e, "verify_worm_bucket failed");
                    std::process::exit(1);
                }
                Some(client)
            }
            Err(e) => {
                error!(error = %e, "WORM client configuration failed");
                std::process::exit(2);
            }
        }
    } else {
        None
    };

    let tenants = match list_tenants(&pool).await {
        Ok(t) => t,
        Err(e) => {
            error!(error = %e, "failed to list tenants");
            std::process::exit(1);
        }
    };

    let mut exported = 0usize;
    for tenant in tenants {
        if let Some(ref client) = s3_client {
            loop {
                match export_tenant_to_worm(
                    &pool,
                    tenant,
                    client,
                    &cli.retention_mode,
                    cli.retention_days,
                )
                .await
                {
                    Ok(Some(manifest)) => exported += manifest.row_count,
                    Ok(None) => break,
                    Err(e) => {
                        error!(tenant = %tenant, error = %e, "WORM export failed");
                        std::process::exit(1);
                    }
                }
            }
        } else {
            match export_tenant_once(&pool, tenant, &cli.output_dir).await {
                Ok(n) => exported += n,
                Err(e) => {
                    error!(tenant = %tenant, error = %e, "JSONL export failed");
                    std::process::exit(1);
                }
            }
        }
    }

    println!(
        "{}",
        json!({
            "exported_rows": exported,
            "mode": if cli.worm { "worm" } else { "jsonl" }
        })
    );
}
