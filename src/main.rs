//! Binary entrypoint for the `simply_white_list` daemon.

#[cfg(all(target_os = "linux", not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::net::SocketAddr;
use std::process::ExitCode;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use simply_white_list::cleanup::spawn_cleanup_worker;
use simply_white_list::config::Config;
use simply_white_list::{create_app, setup_state};

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!("Failed to listen for Ctrl+C: {err}");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::error!("Failed to install SIGTERM handler: {err}");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("Received shutdown signal.");
}

#[tokio::main]
async fn main() -> ExitCode {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("simply_white_list=info,tower_http=info")),
        )
        .init();

    let config = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!("Configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let bind_addr = format!("{}:{}", config.host, config.port);
    let (state, bootstrapped) = match setup_state(config).await {
        Ok(ok) => ok,
        Err(err) => {
            tracing::error!("Startup error: {err}");
            return ExitCode::FAILURE;
        }
    };
    state.config.trusted_proxies.prime_with_grace();

    if let Some(master) = bootstrapped {
        println!();
        println!("==================================================================");
        println!(" BOOTSTRAPPED INITIAL MASTER API KEY (CANONICAL_V1) - SAVE NOW!");
        println!("==================================================================");
        println!(" Key ID         : {}", master.id);
        println!(" X-API-Key      : {}", master.raw_key);
        println!(" Signing Secret : {}", master.signing_secret);
        println!("==================================================================");
        println!();
    }

    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!("Failed to bind {bind_addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let cleanup_handle = spawn_cleanup_worker(state.clone(), shutdown_rx);

    tracing::info!("simply_white_list listening on http://{bind_addr}");
    let app = create_app(state);
    let serve_result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    let _ = shutdown_tx.send(true);
    let _ = cleanup_handle.await;

    if let Err(err) = serve_result {
        tracing::error!("HTTP server terminated with error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
