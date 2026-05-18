use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::{watch, RwLock};

use crate::{
    ClientConfig, ClientError, ClientErrorKind, H3Stream, MirageClient, DEFAULT_SHUTDOWN_DRAIN,
};

/// Current manager state exposed to UI and platform layers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientStatus {
    /// No node is active.
    Stopped,
    /// One node is active and ready for proxy traffic.
    Running {
        /// Remote `host:port`.
        server_address: String,
        /// SNI and certificate hostname.
        server_name: String,
    },
    /// The selected node is being warmed up.
    Connecting {
        /// Remote `host:port`.
        server_address: String,
        /// SNI and certificate hostname.
        server_name: String,
    },
    /// The last connection attempt failed.
    Failed {
        /// Remote `host:port`.
        server_address: String,
        /// SNI and certificate hostname.
        server_name: String,
        /// Stable error category.
        kind: ClientErrorKind,
        /// Human-readable error text for logs and UI details.
        message: String,
    },
}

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
    status_tx: watch::Sender<ClientStatus>,
}

impl ClientManager {
    /// Create an empty manager with no active node.
    pub fn new() -> Self {
        let (status_tx, _) = watch::channel(ClientStatus::Stopped);
        Self {
            current: Arc::new(RwLock::new(None)),
            status_tx,
        }
    }

    /// Start a node lazily. The first proxy flow will dial if warmup is not run.
    pub async fn start(&self, config: ClientConfig) -> Result<(), ClientManagerError> {
        let client = MirageClient::new(&config)?;
        let mut current = self.current.write().await;
        if current.is_some() {
            return Err(ClientManagerError::AlreadyRunning);
        }
        let status = status_for_client(&client);
        *current = Some(client);
        self.set_status(status);
        Ok(())
    }

    /// Stop the active node, if any.
    pub async fn stop(&self, drain: Duration) {
        let client = self.current.write().await.take();
        if let Some(client) = client {
            client.shutdown(drain).await;
        }
        self.set_status(ClientStatus::Stopped);
    }

    /// Replace the active node while keeping outer proxy listeners alive.
    pub async fn switch_node(
        &self,
        config: ClientConfig,
        drain: Duration,
    ) -> Result<(), ClientManagerError> {
        let next = MirageClient::new(&config)?;
        let status = status_for_client(&next);
        let previous = {
            let mut current = self.current.write().await;
            current.replace(next)
        };
        if let Some(previous) = previous {
            previous.shutdown(drain).await;
        }
        self.set_status(status);
        Ok(())
    }

    /// Return the current status without opening a network connection.
    pub fn status(&self) -> ClientStatus {
        self.status_tx.borrow().clone()
    }

    /// Subscribe to status changes.
    pub fn subscribe_status(&self) -> watch::Receiver<ClientStatus> {
        self.status_tx.subscribe()
    }

    /// Warm up the currently active node.
    pub async fn warmup_current(&self) -> Result<(), ClientManagerError> {
        let client = self.current_client().await?;
        self.set_status(ClientStatus::Connecting {
            server_address: client.server_address().to_owned(),
            server_name: client.server_name().to_owned(),
        });
        match client.warmup().await {
            Ok(()) => {
                self.set_status(status_for_client(&client));
                Ok(())
            }
            Err(err) => {
                self.set_status(ClientStatus::Failed {
                    server_address: client.server_address().to_owned(),
                    server_name: client.server_name().to_owned(),
                    kind: err.kind(),
                    message: err.to_string(),
                });
                Err(err.into())
            }
        }
    }

    /// Open a tunneled stream through the currently active node.
    pub async fn open(&self, target: &str) -> Result<H3Stream, ClientManagerError> {
        Ok(self.current_client().await?.open(target).await?)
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

    fn set_status(&self, status: ClientStatus) {
        self.status_tx.send_replace(status);
    }
}

impl Default for ClientManager {
    fn default() -> Self {
        Self::new()
    }
}

fn status_for_client(client: &MirageClient) -> ClientStatus {
    ClientStatus::Running {
        server_address: client.server_address().to_owned(),
        server_name: client.server_name().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{ClientManager, ClientManagerError, ClientStatus};
    use crate::{ClientConfig, RemoteConfig, Secret};

    fn client_config(address: &str) -> ClientConfig {
        ClientConfig {
            server: RemoteConfig {
                address: address.to_owned(),
                server_name: "example.com".to_owned(),
                ca_cert: None,
                secret: Secret::from_bytes(vec![7_u8; 32]).expect("test secret is long enough"),
            },
        }
    }

    #[tokio::test]
    async fn reports_stopped_by_default() {
        let manager = ClientManager::new();
        assert_eq!(manager.status(), ClientStatus::Stopped);
    }

    #[tokio::test]
    async fn starts_and_reports_running_node() {
        let manager = ClientManager::new();
        manager
            .start(client_config("example.com:443"))
            .await
            .expect("valid lazy node");

        assert_eq!(
            manager.status(),
            ClientStatus::Running {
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

        assert_eq!(manager.status(), ClientStatus::Stopped);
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
    async fn publishes_status_changes() {
        let manager = ClientManager::new();
        let receiver = manager.subscribe_status();
        manager
            .start(client_config("example.com:443"))
            .await
            .expect("node starts");

        assert_eq!(*receiver.borrow(), manager.status());
    }
}
