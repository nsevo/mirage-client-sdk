//! Outbound dialer wiring the VPN stack into the Mirage protocol layer.

use std::sync::Arc;

use async_trait::async_trait;
use mirage_client_core::{ClientManager, ClientManagerError, H3Stream, Open, UdpSession};

/// Outbound dialer used by the VPN stack.
#[async_trait]
pub trait MirageDialer: Send + Sync {
    /// Open a tunneled TCP stream to `host:port`.
    async fn open_tcp(&self, target: &str) -> Result<Open<H3Stream>, ClientManagerError>;
    /// Open a tunneled UDP session to `host:port`.
    async fn open_udp(&self, target: &str) -> Result<Open<UdpSession>, ClientManagerError>;
}

#[async_trait]
impl MirageDialer for Arc<ClientManager> {
    async fn open_tcp(&self, target: &str) -> Result<Open<H3Stream>, ClientManagerError> {
        self.as_ref().open(target).await
    }

    async fn open_udp(&self, target: &str) -> Result<Open<UdpSession>, ClientManagerError> {
        self.as_ref().open_udp(target).await
    }
}
