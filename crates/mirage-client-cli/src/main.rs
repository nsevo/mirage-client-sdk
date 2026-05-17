use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use mirage_client_core::{ClientConfig, ClientManager, RemoteConfig, DEFAULT_SHUTDOWN_DRAIN};
use mirage_local_proxy::{LocalProxy, ProxyConfig};
use serde::Deserialize;
use tokio::fs;

#[derive(Debug, Parser)]
#[command(version, about = "Mirage desktop client")]
struct Args {
    #[arg(short, long, default_value = "client.toml")]
    config: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    local: LocalConfig,
    server: RemoteConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalConfig {
    socks5: Option<SocketAddr>,
    http: Option<SocketAddr>,
}

impl From<LocalConfig> for ProxyConfig {
    fn from(value: LocalConfig) -> Self {
        Self {
            socks5: value.socks5,
            http: value.http,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    let raw = fs::read_to_string(&args.config)
        .await
        .with_context(|| format!("read config {}", args.config.display()))?;
    let file_config: FileConfig = toml::from_str(&raw).context("parse config")?;

    let client_config = ClientConfig {
        server: file_config.server,
    };
    let manager = Arc::new(ClientManager::new());
    manager.start(client_config).await?;
    if let Err(err) = manager.warmup_current().await {
        tracing::warn!("prewarm failed; first request will retry: {err:#}");
    }

    let proxy = LocalProxy::start(file_config.local.into(), manager.clone()).await?;
    wait_for_shutdown_signal().await?;
    tracing::info!("shutdown signal received");

    proxy.shutdown().await?;
    manager.stop(DEFAULT_SHUTDOWN_DRAIN).await;
    tracing::info!("client stopped");
    Ok(())
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() -> Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut term = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result.context("install Ctrl-C handler"),
        _ = term.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() -> Result<()> {
    tokio::signal::ctrl_c()
        .await
        .context("install Ctrl-C handler")
}
