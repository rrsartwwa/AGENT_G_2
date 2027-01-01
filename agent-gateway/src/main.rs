use agent_gateway::{
    config::GatewayConfig,
    http::{AppState, build_metrics_router, build_router},
};
use tracing_subscriber::{EnvFilter, fmt};

#[tokio::main]
async fn main() {
    fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .json()
        .init();

    let config = match GatewayConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "invalid runtime gateway configuration");
            std::process::exit(2);
        }
    };
    let bind_addr = config.bind_addr.clone();
    let metrics_bind_addr = config.metrics_bind_addr.clone();
    let state = match AppState::from_config(config).await {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize runtime gateway state");
            std::process::exit(2);
        }
    };

    let app = build_router(state.clone());
    let metrics_app = build_metrics_router(state);

    let api_listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("failed to bind runtime API socket");
    let metrics_listener = tokio::net::TcpListener::bind(&metrics_bind_addr)
        .await
        .expect("failed to bind runtime metrics socket");
    tracing::info!(
        addr = %bind_addr,
        metrics_addr = %metrics_bind_addr,
        "Rust Agent Gateway (runtime) listening"
    );

    let api_srv = axum::serve(api_listener, app).with_graceful_shutdown(shutdown_signal());
    let metrics_srv =
        axum::serve(metrics_listener, metrics_app).with_graceful_shutdown(shutdown_signal());

    let (api_res, metrics_res) = tokio::join!(api_srv, metrics_srv);
    if let Err(err) = api_res {
        tracing::error!(error = %err, "runtime API server error");
        std::process::exit(1);
    }
    if let Err(err) = metrics_res {
        tracing::error!(error = %err, "runtime metrics server error");
        std::process::exit(1);
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
