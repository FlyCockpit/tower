use std::env;
use std::process;
use tower_gateway::config::GatewayConfig;
use tower_gateway::start_gateway;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cfg = match GatewayConfig::from_env_and_args(env::args().skip(1)) {
        Ok(c) => c,
        Err(err) => {
            error!("{err}");
            process::exit(1);
        }
    };

    let running = match start_gateway(cfg.clone()).await {
        Ok(r) => r,
        Err(err) => {
            error!("Failed to start tower-gateway: {err}");
            process::exit(1);
        }
    };

    info!(
        upstream = %cfg.upstream_url,
        imap_tls = %running.imap_tls_addr,
        imap_starttls = %running.imap_starttls_addr,
        smtp_tls = %running.smtp_tls_addr,
        smtp_starttls = %running.smtp_starttls_addr,
        health = %running.health_addr,
        hmac_attested = cfg.gateway_hmac_secret.is_some(),
        "tower-gateway is ready"
    );

    if let Err(err) = tokio::signal::ctrl_c().await {
        error!("Failed to listen for shutdown signal: {err}");
    }
    info!("Shutting down tower-gateway");
    running.abort_all();
}
