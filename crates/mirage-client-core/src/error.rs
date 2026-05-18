use thiserror::Error;

use crate::ClientConfigError;

/// Stable error categories for UI and platform integrations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientErrorKind {
    /// Invalid or incomplete caller-provided configuration.
    Configuration,
    /// No active node is selected.
    NoActiveNode,
    /// A node is already active.
    AlreadyRunning,
    /// Transport, TLS, DNS, HTTP/3, or tunnel setup failure.
    Transport,
}

/// Core client error.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Invalid configuration.
    #[error(transparent)]
    Configuration(#[from] ClientConfigError),
    /// Network or tunnel failure.
    #[error(transparent)]
    Transport(#[from] anyhow::Error),
}

impl ClientError {
    /// Return a stable category for UI decision-making.
    pub fn kind(&self) -> ClientErrorKind {
        match self {
            Self::Configuration(_) => ClientErrorKind::Configuration,
            Self::Transport(_) => ClientErrorKind::Transport,
        }
    }
}
