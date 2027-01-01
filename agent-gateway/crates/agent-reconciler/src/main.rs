use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agent_reconciler::{
    ReconcilerConfig, ReconcilerMetrics, build_metrics_router, connect_pool, reconcile_once,
};
use tokio::net::TcpListener;
use tokio::signal;
use tracing::{error, info};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let cfg = match ReconcilerConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "agent-reconciler configuration failed");
            std::process::exit(2);
        }
    };

    let pool = match connect_pool(&cfg.database_url).await {
        Ok(p) => p,
        Err(e) => {
            error!(error = %e, "agent-reconciler failed to connect to PostgreSQL");
            std::process::exit(2);
        }
    };

    let metrics = Arc::new(ReconcilerMetrics::new());
    if cfg.metrics_port > 0 {
        let addr_str = format!("{}:{}", cfg.metrics_bind_addr, cfg.metrics_port);
        match addr_str.parse::<SocketAddr>() {
            Ok(addr) => {
                let router = build_metrics_router(metrics.clone());
                tokio::spawn(async move {
                    match TcpListener::bind(addr).await {
                        Ok(listener) => {
                            info!(%addr, "agent-reconciler metrics listener started");
                            if let Err(e) = axum::serve(listener, router).await {
                                error!(error = %e, "metrics server exited with error");
                            }
                        }
                        Err(e) => error!(error = %e, %addr, "failed to bind metrics port"),
                    }
                });
            }
            Err(e) => error!(error = %e, %addr_str, "invalid METRICS_BIND_ADDR:METRICS_PORT"),
        }
    }

    info!(
        reconciler_id = %cfg.reconciler_id,
        interval_seconds = cfg.interval_seconds,
        "agent-reconciler started"
    );

    let sleep_dur = Duration::from_secs_f64(cfg.interval_seconds);
    let mut shutdown = std::pin::pin!(shutdown_signal());
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("agent-reconciler received shutdown signal");
                break;
            }
            res = reconcile_once(&pool, &cfg, &metrics, None) => {
                match res {
                    Ok(summary) => {
                        if summary.any() {
                            info!(?summary, "reconciliation pass completed");
                        }
                    }
                    Err(e) => {
                        error!(error = %e, "reconciler loop failure");
                    }
                }
                tokio::select! {
                    _ = &mut shutdown => break,
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
