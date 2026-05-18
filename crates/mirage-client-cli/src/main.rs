//! Mirage desktop CLI. Drives the SDK in local-proxy or VPN mode.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use mirage_client_core::{ClientConfig, ClientManager, Mode, StatusBus, DEFAULT_SHUTDOWN_DRAIN};
use mirage_local_proxy::{LocalProxy, ProxyConfig};
use mirage_vpn_core::VpnRuntime;
use tokio::fs;

#[derive(Debug, Parser)]
#[command(version, about = "Mirage desktop client")]
struct Args {
    #[arg(short, long, default_value = "client.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    let raw = fs::read_to_string(&args.config)
        .await
        .with_context(|| format!("read config {}", args.config.display()))?;
    let client_config: ClientConfig = toml::from_str(&raw).context("parse config")?;
    client_config.validate().context("invalid config")?;

    match client_config.mode {
        Mode::LocalProxy => run_local_proxy(client_config).await,
        Mode::Vpn => run_vpn(client_config).await,
    }
}

async fn run_vpn(client_config: ClientConfig) -> Result<()> {
    let bus = StatusBus::new();
    let runtime = VpnRuntime::new(bus.clone());

    let mut status_rx = bus.subscribe();
    let log_task = tokio::spawn(async move {
        while let Ok(status) = status_rx.recv().await {
            tracing::info!(?status, "client status");
        }
    });

    runtime
        .start(client_config)
        .await
        .context("vpn runtime start")?;
    wait_for_shutdown_signal().await?;
    tracing::info!("shutdown signal received");
    runtime.stop().await.context("vpn runtime stop")?;
    runtime.wait_until_stopped().await;
    drop(runtime);
    drop(bus);
    let _ = log_task.await;
    tracing::info!("vpn runtime stopped");
    Ok(())
}

async fn run_local_proxy(client_config: ClientConfig) -> Result<()> {
    let proxy_config = build_proxy_config(&client_config)?;

    let manager = Arc::new(ClientManager::new());
    manager.start(client_config).await?;
    manager.warmup_current().await.context("warmup tunnel")?;

    let proxy = LocalProxy::start(proxy_config, manager.clone()).await?;
    wait_for_shutdown_signal().await?;
    tracing::info!("shutdown signal received");

    proxy.shutdown().await?;
    manager.stop(DEFAULT_SHUTDOWN_DRAIN).await;
    tracing::info!("client stopped");
    Ok(())
}

fn build_proxy_config(client: &ClientConfig) -> Result<ProxyConfig> {
    let local = client
        .local
        .as_ref()
        .ok_or_else(|| anyhow!("local-proxy mode requires the [local] section"))?;
    Ok(ProxyConfig {
        socks5: local.socks5,
        http: local.http,
    })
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
