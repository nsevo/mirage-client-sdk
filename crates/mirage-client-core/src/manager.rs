//! Active-node lifecycle manager.

use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::{broadcast, RwLock};

use crate::status::{ClientStatus, StatusBus};
use crate::{
    ClientConfig, ClientError, ClientErrorKind, H3Stream, MirageClient, Open, UdpSession,
    DEFAULT_SHUTDOWN_DRAIN,
};

/// Result of testing one node through a Mirage HTTP/3 warmup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeTestResult {
    /// Time spent creating the client and completing QUIC plus HTTP/3 warmup.
    pub latency: Duration,
}

/// Errors returned by the multi-node client manager.
#[derive(Debug, Error)]
pub enum ClientManagerError {
    /// The caller tried to open traffic without selecting a node first.
    #[error("no active node")]
    NoActiveNode,
    /// The caller tried to start a node while another node is active.
    #[error("a node is already active; use switch_node to replace it")]
    AlreadyRunning,
    /// The underlying client operation failed.
    #[error(transparent)]
    Client(#[from] ClientError),
}

impl ClientManagerError {
    /// Return a stable category for UI decision-making.
    pub fn kind(&self) -> ClientErrorKind {
        match self {
            Self::NoActiveNode => ClientErrorKind::NoActiveNode,
            Self::AlreadyRunning => ClientErrorKind::AlreadyRunning,
            Self::Client(err) => err.kind(),
        }
    }
}

/// Thread-safe manager for the currently selected Mirage node.
///
/// UI layers should own node lists and subscriptions. This manager only owns
/// the currently active node and provides lifecycle operations around it.
#[derive(Clone)]
pub struct ClientManager {
    current: Arc<RwLock<Option<MirageClient>>>,
    status: StatusBus,
}

impl ClientManager {
    /// Create an empty manager with no active node.
    pub fn new() -> Self {
        let status = StatusBus::new();
        status.publish(ClientStatus::Disconnected);
        Self {
            current: Arc::new(RwLock::new(None)),
            status,
        }
    }

    /// Build a manager publishing status to an externally-owned bus. The
    /// existing bus state is preserved.
    pub fn with_status_bus(status: StatusBus) -> Self {
        Self {
            current: Arc::new(RwLock::new(None)),
            status,
        }
    }

    /// Start a node lazily. Subsequent proxy traffic dials on demand; if
    /// callers want an eager handshake, follow this with `warmup_current`.
    pub async fn start(&self, config: ClientConfig) -> Result<(), ClientManagerError> {
        self.status.publish(ClientStatus::ConfigValidated);
        let client = MirageClient::new(&config)?;
        self.install(client, true).await
    }

    /// Start a node around a caller-provided QUIC endpoint. The status bus
    /// is not advanced past `ConfigValidated`; callers (typically
    /// `VpnRuntime`) drive `Connecting` → `Connected` themselves via
    /// `warmup_current`.
    pub async fn start_with_endpoint(
        &self,
        config: ClientConfig,
        endpoint: quinn::Endpoint,
    ) -> Result<(), ClientManagerError> {
        let client = MirageClient::with_endpoint(&config, endpoint)?;
        self.install(client, false).await
    }

    async fn install(
        &self,
        client: MirageClient,
        publish_connected: bool,
    ) -> Result<(), ClientManagerError> {
        let mut current = self.current.write().await;
        if current.is_some() {
            return Err(ClientManagerError::AlreadyRunning);
        }
        let status = connected_status(&client);
        *current = Some(client);
        if publish_connected {
            self.status.publish(status);
        }
        Ok(())
    }

    /// Stop the active node, if any. Publishes `Disconnecting` then
    /// `Disconnected` on the status bus.
    pub async fn stop(&self, drain: Duration) {
        self.status.publish(ClientStatus::Disconnecting);
        self.shutdown_quiet(drain).await;
        self.status.publish(ClientStatus::Disconnected);
    }

    /// Stop the active node without touching the status bus. Used by
    /// `VpnRuntime`, which drives the lifecycle externally.
    pub async fn shutdown_quiet(&self, drain: Duration) {
        let client = self.current.write().await.take();
        if let Some(client) = client {
            client.shutdown(drain).await;
        }
    }

    /// Replace the active node while keeping outer proxy listeners alive.
    pub async fn switch_node(
        &self,
        config: ClientConfig,
        drain: Duration,
    ) -> Result<(), ClientManagerError> {
        let next = MirageClient::new(&config)?;
        self.swap(next, drain).await
    }

    /// Replace the active node using a caller-provided QUIC endpoint.
    pub async fn switch_node_with_endpoint(
        &self,
        config: ClientConfig,
        endpoint: quinn::Endpoint,
        drain: Duration,
    ) -> Result<(), ClientManagerError> {
        let next = MirageClient::with_endpoint(&config, endpoint)?;
        self.swap(next, drain).await
    }

    async fn swap(&self, next: MirageClient, drain: Duration) -> Result<(), ClientManagerError> {
        let status = connected_status(&next);
        let previous = {
            let mut current = self.current.write().await;
            current.replace(next)
        };
        if let Some(previous) = previous {
            previous.shutdown(drain).await;
        }
        self.status.publish(status);
        Ok(())
    }

    /// Return the current status without opening a network connection.
    pub fn status(&self) -> ClientStatus {
        self.status.current()
    }

    /// Subscribe to status changes through the broadcast bus.
    pub fn subscribe_status(&self) -> broadcast::Receiver<ClientStatus> {
        self.status.subscribe()
    }

    /// Borrow the underlying status bus.
    pub fn status_bus(&self) -> &StatusBus {
        &self.status
    }

    /// Warm up the currently active node.
    pub async fn warmup_current(&self) -> Result<(), ClientManagerError> {
        let client = self.current_client().await?;
        let connecting = ClientStatus::Connecting {
            server_address: client.server_address().to_owned(),
            server_name: client.server_name().to_owned(),
        };
        self.status.publish(connecting);
        match client.warmup().await {
            Ok(()) => {
                self.status.publish(connected_status(&client));
                Ok(())
            }
            Err(err) => {
                let failure = ClientStatus::Failed {
                    kind: err.kind(),
                    message: err.to_string(),
                };
                self.status.publish(failure);
                Err(err.into())
            }
        }
    }

    /// Open a tunneled TCP stream through the currently active node.
    pub async fn open(&self, target: &str) -> Result<Open<H3Stream>, ClientManagerError> {
        Ok(self.current_client().await?.open(target).await?)
    }

    /// Open a tunneled UDP session through the currently active node.
    pub async fn open_udp(&self, target: &str) -> Result<Open<UdpSession>, ClientManagerError> {
        Ok(self.current_client().await?.open_udp(target).await?)
    }

    /// Test a node without making it the active node.
    pub async fn test_node(config: ClientConfig) -> Result<NodeTestResult, ClientManagerError> {
        let started = Instant::now();
        let client = MirageClient::new(&config)?;
        client.warmup().await?;
        let latency = started.elapsed();
        client.shutdown(DEFAULT_SHUTDOWN_DRAIN).await;
        Ok(NodeTestResult { latency })
    }

    async fn current_client(&self) -> Result<MirageClient, ClientManagerError> {
        self.current
            .read()
            .await
            .clone()
            .ok_or(ClientManagerError::NoActiveNode)
    }
}

impl Default for ClientManager {
    fn default() -> Self {
        Self::new()
    }
}

fn connected_status(client: &MirageClient) -> ClientStatus {
    ClientStatus::Connected {
        server_address: client.server_address().to_owned(),
        server_name: client.server_name().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use super::{ClientManager, ClientManagerError, ClientStatus};
    use crate::{ClientConfig, LocalProxyConfig, Mode, RemoteConfig, Secret};

    fn client_config(address: &str) -> ClientConfig {
        ClientConfig {
            mode: Mode::LocalProxy,
            server: RemoteConfig {
                address: address.to_owned(),
                server_name: "example.com".to_owned(),
                ca_cert: None,
                secret: Secret::from_bytes(vec![7_u8; 32]).expect("test secret is long enough"),
                bind_interface: None,
            },
            local: Some(LocalProxyConfig {
                socks5: Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 1080).into()),
                http: None,
            }),
            vpn: None,
        }
    }

    #[tokio::test]
    async fn reports_disconnected_by_default() {
        let manager = ClientManager::new();
        assert_eq!(manager.status(), ClientStatus::Disconnected);
    }

    #[tokio::test]
    async fn starts_and_reports_connected_node() {
        let manager = ClientManager::new();
        manager
            .start(client_config("example.com:443"))
            .await
            .expect("valid lazy node");

        assert_eq!(
            manager.status(),
            ClientStatus::Connected {
                server_address: "example.com:443".to_owned(),
                server_name: "example.com".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn stops_active_node() {
        let manager = ClientManager::new();
        manager
            .start(client_config("example.com:443"))
            .await
            .expect("valid lazy node");
        manager.stop(Duration::ZERO).await;

        assert_eq!(manager.status(), ClientStatus::Disconnected);
    }

    #[tokio::test]
    async fn start_rejects_existing_node() {
        let manager = ClientManager::new();
        manager
            .start(client_config("example.com:443"))
            .await
            .expect("first node starts");

        assert!(matches!(
            manager.start(client_config("example.net:443")).await,
            Err(ClientManagerError::AlreadyRunning)
        ));
    }

    #[tokio::test]
    async fn rejects_open_without_node() {
        let manager = ClientManager::new();
        match manager.open("example.com:443").await {
            Err(ClientManagerError::NoActiveNode) => {}
            Err(err) => panic!("unexpected error: {err}"),
            Ok(_) => panic!("open should fail without an active node"),
        }
    }

    #[tokio::test]
    async fn broadcasts_status_changes() {
        let manager = ClientManager::new();
        let mut receiver = manager.subscribe_status();
        manager
            .start(client_config("example.com:443"))
            .await
            .expect("node starts");

        // Two transitions: ConfigValidated, Connected
        let first = receiver.recv().await.expect("first event");
        assert_eq!(first, ClientStatus::ConfigValidated);
        let second = receiver.recv().await.expect("second event");
        assert!(matches!(second, ClientStatus::Connected { .. }));
    }
}
