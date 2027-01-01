use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agent_worker::redis_streams::RedisStreamsClient;
use agent_worker::{
    WorkerConfig, WorkerMetrics, WorkerRuntime, build_metrics_router, connect_pool,
    consume_once_with_runtime, list_tenants, reschedule_due,
};
use tokio::net::TcpListener;
use tokio::signal;
use tracing::{error, info};

#[tokio::main]
async fn main() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let cfg = match WorkerConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "agent-worker configuration failed");
            std::process::exit(2);
        }
    };

    let pool = match connect_pool(&cfg.database_url).await {
        Ok(p) => p,
        Err(e) => {
            error!(error = %e, "agent-worker failed to connect to PostgreSQL");
            std::process::exit(2);
        }
    };

    let runtime = match WorkerRuntime::from_config(&cfg) {
        Ok(r) => r,
        Err(e) => {
            error!(error = %e, "agent-worker runtime initialization failed");
            std::process::exit(2);
        }
    };

    let metrics = Arc::new(WorkerMetrics::new());
    if cfg.metrics_port > 0 {
        let addr_str = format!("{}:{}", cfg.metrics_bind_addr, cfg.metrics_port);
        match addr_str.parse::<SocketAddr>() {
            Ok(addr) => {
                let router = build_metrics_router(metrics.clone());
                tokio::spawn(async move {
                    match TcpListener::bind(addr).await {
                        Ok(listener) => {
                            info!(%addr, "agent-worker metrics listener started");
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

    let mut redis = RedisStreamsClient::new(cfg.redis.clone());
    if let Err(e) = redis
        .xgroup_create_mkstream(&cfg.stream_name, &cfg.consumer_group)
        .await
    {
        error!(error = %e, "failed to initialize Redis Streams consumer group");
        std::process::exit(2);
    }

    info!(
        consumer = %cfg.consumer_name,
        stream = %cfg.stream_name,
        group = %cfg.consumer_group,
        "agent-worker started"
    );

    let mut shutdown = std::pin::pin!(shutdown_signal());
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("agent-worker received shutdown signal");
                break;
            }
            res = async {
                let tenants = list_tenants(&pool).await?;
                let _ = reschedule_due(&pool, &tenants).await?;
                consume_once_with_runtime(&pool, &mut redis, &cfg, &metrics, &runtime, 1000).await
            } => {
                if let Err(e) = res {
                    error!(error = %e, "worker loop failure");
                    tokio::select! {
                        _ = &mut shutdown => break,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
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
