//! Client lifecycle status and the broadcast bus publishing it.

use std::sync::Arc;
use std::sync::Mutex;

use tokio::sync::broadcast;

use crate::ClientErrorKind;

const DEFAULT_BUS_CAPACITY: usize = 32;

/// SDK lifecycle status published as a stable enum across all runtimes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientStatus {
    /// No runtime is active.
    Idle,
    /// Configuration has been validated; the runtime is about to start.
    ConfigValidated,
    /// Resolving the configured server address.
    ResolvingServer,
    /// (VPN mode) creating or opening the TUN/Wintun adapter.
    AdapterCreating,
    /// (VPN mode) TUN adapter is open and ready to receive packets.
    AdapterCreated,
    /// (VPN mode) installing system routes and DNS.
    RoutingInstalling,
    /// Establishing the QUIC + HTTP/3 control connection to the server.
    Connecting {
        /// `host:port` being dialed.
        server_address: String,
        /// SNI / certificate hostname used.
        server_name: String,
    },
    /// One node is active and ready for traffic.
    Connected {
        /// `host:port` of the active node.
        server_address: String,
        /// SNI / certificate hostname used.
        server_name: String,
    },
    /// Re-establishing the QUIC connection after a transient failure.
    Reconnecting {
        /// `host:port` being re-dialed.
        server_address: String,
        /// SNI / certificate hostname used.
        server_name: String,
    },
    /// (VPN mode) tearing down routes / DNS / adapter.
    Disconnecting,
    /// Runtime is fully stopped; safe to start again.
    Disconnected,
    /// Last lifecycle attempt failed.
    Failed {
        /// Stable error category.
        kind: ClientErrorKind,
        /// Human-readable detail for logs and UI text.
        message: String,
    },
}

impl ClientStatus {
    /// Short stable identifier suitable for JSON status payloads. The
    /// identifier never changes once shipped through the FFI.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::ConfigValidated => "config-validated",
            Self::ResolvingServer => "resolving-server",
            Self::AdapterCreating => "adapter-creating",
            Self::AdapterCreated => "adapter-created",
            Self::RoutingInstalling => "routing-installing",
            Self::Connecting { .. } => "connecting",
            Self::Connected { .. } => "connected",
            Self::Reconnecting { .. } => "reconnecting",
            Self::Disconnecting => "disconnecting",
            Self::Disconnected => "disconnected",
            Self::Failed { .. } => "failed",
        }
    }
}

/// Broadcast bus for [`ClientStatus`] events with a cached "latest" value.
#[derive(Clone)]
pub struct StatusBus {
    inner: Arc<Inner>,
}

struct Inner {
    tx: broadcast::Sender<ClientStatus>,
    current: Mutex<ClientStatus>,
}

impl StatusBus {
    /// Create a bus with the default broadcast capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_BUS_CAPACITY)
    }

    /// Create a bus with a custom broadcast capacity (must be at least 1).
    pub fn with_capacity(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(1));
        Self {
            inner: Arc::new(Inner {
                tx,
                current: Mutex::new(ClientStatus::Idle),
            }),
        }
    }

    /// Publish a new status. Idempotent transitions (same status as the cache)
    /// are still broadcast so subscribers can observe re-entry.
    pub fn publish(&self, status: ClientStatus) {
        {
            let mut guard = self
                .inner
                .current
                .lock()
                .expect("status bus mutex poisoned");
            *guard = status.clone();
        }
        let _ = self.inner.tx.send(status);
    }

    /// Return the latest published status.
    pub fn current(&self) -> ClientStatus {
        self.inner
            .current
            .lock()
            .expect("status bus mutex poisoned")
            .clone()
    }

    /// Subscribe to all future transitions. The receiver does not replay past
    /// transitions; pair with [`Self::current`] to seed the initial state.
    pub fn subscribe(&self) -> broadcast::Receiver<ClientStatus> {
        self.inner.tx.subscribe()
    }
}

impl Default for StatusBus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientErrorKind, ClientStatus, StatusBus};

    #[tokio::test]
    async fn publishes_and_broadcasts_transitions() {
        let bus = StatusBus::new();
        let mut rx = bus.subscribe();
        bus.publish(ClientStatus::Connecting {
            server_address: "a:1".into(),
            server_name: "a".into(),
        });
        bus.publish(ClientStatus::Connected {
            server_address: "a:1".into(),
            server_name: "a".into(),
        });

        let first = rx.recv().await.expect("first event");
        let second = rx.recv().await.expect("second event");
        assert_eq!(first.as_str(), "connecting");
        assert_eq!(second.as_str(), "connected");
        assert_eq!(bus.current(), second);
    }

    #[test]
    fn idle_is_initial_status() {
        let bus = StatusBus::new();
        assert_eq!(bus.current(), ClientStatus::Idle);
    }

    #[test]
    fn failed_status_carries_kind_and_message() {
        let status = ClientStatus::Failed {
            kind: ClientErrorKind::AdapterCreateFailed,
            message: "wintun.dll missing".into(),
        };
        assert_eq!(status.as_str(), "failed");
    }
}
