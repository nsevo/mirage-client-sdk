//! Local proxy listeners for the Mirage client SDK.
//!
//! Two listeners share a single `ClientManager`:
//! - **SOCKS5** (RFC 1928): supports `CONNECT` and `UDP ASSOCIATE`.
//! - **HTTP CONNECT**: plain TCP tunneling for browsers / CLI tools.
//!
//! Both listeners translate Mirage tunnel rejections (`Open::Rejected`) into
//! their protocol's native error code so callers see real failures instead of
//! a silently dropped TCP socket.

mod http_proxy;
mod relay;
mod socks5;
mod socks5_udp;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use mirage_client_core::{ClientManager, Open};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::socks5::Request;

const LOCAL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PROXY_DRAIN: Duration = Duration::from_secs(5);

/// Local proxy configuration for desktop integrations.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProxyConfig {
    /// Optional SOCKS5 listen address.
    pub socks5: Option<SocketAddr>,
    /// Optional HTTP CONNECT listen address.
    pub http: Option<SocketAddr>,
}

impl ProxyConfig {
    /// Validate that at least one local proxy is configured.
    pub fn validate(&self) -> Result<(), ProxyConfigError> {
        if self.socks5.is_none() && self.http.is_none() {
            return Err(ProxyConfigError::NoLocalListener);
        }
        Ok(())
    }
}

/// Proxy configuration errors.
#[derive(Debug, Error)]
pub enum ProxyConfigError {
    /// Neither SOCKS5 nor HTTP CONNECT was configured.
    #[error("at least one of socks5 / http must be set")]
    NoLocalListener,
}

/// Running local proxy listeners with managed shutdown.
pub struct LocalProxy {
    socks5_addr: Option<SocketAddr>,
    http_addr: Option<SocketAddr>,
    shutdown: CancellationToken,
    tasks: TaskTracker,
}

impl LocalProxy {
    /// Bind configured listeners and start accepting local proxy sessions.
    pub async fn start(config: ProxyConfig, manager: Arc<ClientManager>) -> Result<Self> {
        config.validate()?;

        let shutdown = CancellationToken::new();
        let tasks = TaskTracker::new();
        let mut socks5_addr = None;
        let mut http_addr = None;

        if let Some(addr) = config.socks5 {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind socks5 {addr}"))?;
            let bound_addr = listener.local_addr().context("read socks5 local address")?;
            tracing::info!("Mirage SOCKS5 proxy listening on {bound_addr}");
            socks5_addr = Some(bound_addr);
            tasks.spawn(run_socks5(
                listener,
                manager.clone(),
                shutdown.child_token(),
                tasks.clone(),
            ));
        }

        if let Some(addr) = config.http {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind http {addr}"))?;
            let bound_addr = listener.local_addr().context("read http local address")?;
            tracing::info!("Mirage HTTP proxy listening on {bound_addr}");
            http_addr = Some(bound_addr);
            tasks.spawn(run_http_proxy(
                listener,
                manager,
                shutdown.child_token(),
                tasks.clone(),
            ));
        }

        Ok(Self {
            socks5_addr,
            http_addr,
            shutdown,
            tasks,
        })
    }

    /// Bound SOCKS5 address, if configured.
    pub fn socks5_addr(&self) -> Option<SocketAddr> {
        self.socks5_addr
    }

    /// Bound HTTP CONNECT address, if configured.
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    /// Cancel listeners and wait for tracked tasks to drain.
    pub async fn shutdown(self) -> Result<()> {
        self.shutdown.cancel();
        self.tasks.close();
        tokio::time::timeout(DEFAULT_PROXY_DRAIN, self.tasks.wait())
            .await
            .context("local proxy shutdown timed out")
    }
}

async fn run_socks5(
    listener: TcpListener,
    manager: Arc<ClientManager>,
    shutdown: CancellationToken,
    tasks: TaskTracker,
) {
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((sock, _)) => {
                    let manager = manager.clone();
                    let child_shutdown = shutdown.child_token();
                    tasks.spawn(async move {
                        tokio::select! {
                            () = child_shutdown.cancelled() => {}
                            result = handle_socks5(sock, manager) => {
                                if let Err(err) = result {
                                    tracing::debug!("SOCKS5 session ended: {err:#}");
                                }
                            }
                        }
                    });
                }
                Err(err) => {
                    tracing::warn!("SOCKS5 accept error: {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

async fn run_http_proxy(
    listener: TcpListener,
    manager: Arc<ClientManager>,
    shutdown: CancellationToken,
    tasks: TaskTracker,
) {
    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((sock, _)) => {
                    let manager = manager.clone();
                    let child_shutdown = shutdown.child_token();
                    tasks.spawn(async move {
                        tokio::select! {
                            () = child_shutdown.cancelled() => {}
                            result = handle_http(sock, manager) => {
                                if let Err(err) = result {
                                    tracing::debug!("HTTP proxy session ended: {err:#}");
                                }
                            }
                        }
                    });
                }
                Err(err) => {
                    tracing::warn!("HTTP accept error: {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

async fn handle_socks5(mut sock: TcpStream, manager: Arc<ClientManager>) -> Result<()> {
    let request = tokio::time::timeout(LOCAL_HANDSHAKE_TIMEOUT, socks5::handshake(&mut sock))
        .await
        .context("SOCKS5 handshake timeout")??;
    match request {
        Request::Connect(target) => match manager.open(&target).await {
            Ok(Open::Connected(stream)) => {
                socks5::reply_success(&mut sock).await?;
                relay::run(sock, stream).await;
            }
            Ok(Open::Rejected(status)) => {
                tracing::debug!("tunnel rejected {target}: status {status}");
                socks5::reply_error(&mut sock, socks5::rep_from_http_status(status)).await?;
            }
            Err(err) => {
                tracing::debug!("tunnel transport error to {target}: {err:#}");
                socks5::reply_error(&mut sock, socks5::REP_GENERAL_FAILURE).await?;
                return Err(err.into());
            }
        },
        Request::UdpAssociate => socks5_udp::run(sock, manager).await?,
    }
    Ok(())
}

async fn handle_http(mut sock: TcpStream, manager: Arc<ClientManager>) -> Result<()> {
    let target = tokio::time::timeout(LOCAL_HANDSHAKE_TIMEOUT, http_proxy::handshake(&mut sock))
        .await
        .context("HTTP proxy handshake timeout")??;
    match manager.open(&target).await {
        Ok(Open::Connected(stream)) => {
            http_proxy::reply_success(&mut sock).await?;
            relay::run(sock, stream).await;
            Ok(())
        }
        Ok(Open::Rejected(status)) => {
            tracing::debug!("tunnel rejected {target}: status {status}");
            http_proxy::reply_status(&mut sock, status).await?;
            Ok(())
        }
        Err(err) => {
            tracing::debug!("tunnel transport error to {target}: {err:#}");
            http_proxy::reply_status(&mut sock, http::StatusCode::BAD_GATEWAY).await?;
            Err(err.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{ProxyConfig, ProxyConfigError};

    #[test]
    fn rejects_empty_config() {
        assert!(matches!(
            ProxyConfig::default().validate(),
            Err(ProxyConfigError::NoLocalListener)
        ));
    }

    #[test]
    fn accepts_one_listener() {
        let config = ProxyConfig {
            socks5: Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 0).into()),
            http: None,
        };
        assert!(config.validate().is_ok());
    }
}
