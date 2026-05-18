//! Core Mirage client primitives.
//!
//! This crate owns protocol configuration, shared-secret authentication, and
//! the HTTP/3 CONNECT tunnel. Platform and UI layers should depend on this
//! crate instead of reimplementing protocol details.

mod auth;
mod config;
mod error;
mod manager;
mod secret;
mod status;
mod tunnel;
mod udp;

use std::sync::Arc;
use std::time::Duration;

pub use auth::make_bearer;
pub use config::{
    ClientConfig, ClientConfigError, LocalProxyConfig, Mode, RemoteConfig, VpnConfig,
};
pub use error::{ClientError, ClientErrorKind};
pub use manager::{ClientManager, ClientManagerError, NodeTestResult};
pub use secret::{Secret, SecretError};
pub use status::{ClientStatus, StatusBus};
pub use tunnel::{H3Stream, Open, Tunnel, UdpSession};
pub use udp::{
    encode_udp_frame, push_chunk, UdpFrameDecoder, UdpFrameError, MAX_UDP_PAYLOAD, NETWORK_HEADER,
    NETWORK_UDP,
};

/// Application Layer Protocol Negotiation identifier used on the wire.
pub const ALPN: &[u8] = b"h3";

/// Mirage client protocol version spoken by this SDK.
pub const PROTOCOL_VERSION: u16 = 1;

/// Default amount of time to wait for QUIC resources to drain during shutdown.
pub const DEFAULT_SHUTDOWN_DRAIN: Duration = Duration::from_secs(5);

/// A reusable SDK handle around one Mirage tunnel.
#[derive(Clone)]
pub struct MirageClient {
    tunnel: Arc<Tunnel>,
    server_address: String,
    server_name: String,
}

impl MirageClient {
    /// Build a client handle from validated configuration.
    pub fn new(config: &ClientConfig) -> Result<Self, ClientError> {
        config.validate()?;
        Ok(Self {
            tunnel: Arc::new(Tunnel::new(config).map_err(ClientError::Transport)?),
            server_address: config.server.address.clone(),
            server_name: config.server.server_name.clone(),
        })
    }

    /// Build a client handle around a caller-provided QUIC endpoint. The
    /// VPN-mode runtime uses this to attach a reentry-protected
    /// out-socket; local-proxy callers should use [`MirageClient::new`].
    pub fn with_endpoint(
        config: &ClientConfig,
        endpoint: quinn::Endpoint,
    ) -> Result<Self, ClientError> {
        config.validate()?;
        Ok(Self {
            tunnel: Arc::new(
                Tunnel::with_endpoint(config, endpoint).map_err(ClientError::Transport)?,
            ),
            server_address: config.server.address.clone(),
            server_name: config.server.server_name.clone(),
        })
    }

    /// Standard QUIC client config used by both default and VPN-mode
    /// endpoints. Useful for callers that need to construct a custom
    /// `quinn::Endpoint` via `quinn::Endpoint::new`.
    pub fn quic_client_config(config: &ClientConfig) -> Result<quinn::ClientConfig, ClientError> {
        Tunnel::client_config_from(config).map_err(ClientError::Transport)
    }

    /// Establish the underlying HTTP/3 connection before the first proxy flow.
    pub async fn warmup(&self) -> Result<(), ClientError> {
        self.tunnel.warmup().await.map_err(ClientError::Transport)
    }

    /// Open a tunneled TCP stream to `host:port`.
    ///
    /// Transport failures are returned as [`ClientError::Transport`]; a clean
    /// server rejection (non-2xx HTTP status) is returned as
    /// `Ok(Open::Rejected(status))` so callers can translate it into their
    /// local protocol's error code.
    pub async fn open(&self, target: &str) -> Result<Open<H3Stream>, ClientError> {
        self.tunnel
            .open(target)
            .await
            .map_err(ClientError::Transport)
    }

    /// Open a tunneled UDP session to `host:port`. Same semantics as [`open`].
    pub async fn open_udp(&self, target: &str) -> Result<Open<UdpSession>, ClientError> {
        self.tunnel
            .open_udp(target)
            .await
            .map_err(ClientError::Transport)
    }

    /// Return the shared tunnel handle for integration crates.
    pub fn tunnel(&self) -> Arc<Tunnel> {
        self.tunnel.clone()
    }

    /// Current remote server address.
    pub fn server_address(&self) -> &str {
        &self.server_address
    }

    /// Current SNI and certificate hostname.
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Close the underlying QUIC endpoint and wait briefly for idle state.
    pub async fn shutdown(&self, drain: Duration) {
        let endpoint = self.tunnel.endpoint();
        endpoint.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(drain, endpoint.wait_idle()).await;
    }
}
