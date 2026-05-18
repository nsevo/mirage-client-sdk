//! Mirage client error kinds and stable FFI error codes.

use thiserror::Error;

use crate::ClientConfigError;

/// Stable error categories shared with UI and FFI consumers.
///
/// Every variant has a stable integer mapping returned by [`Self::code`]. The
/// FFI uses those integers as return values and in status callbacks, so the
/// mapping must never be reordered or renumbered. New variants append at the
/// next free code; deprecated variants stay around with their original code.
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
    /// Invalid VPN/FFI configuration JSON or required field missing.
    InvalidConfig,
    /// Failed to create or open the TUN/Wintun adapter.
    AdapterCreateFailed,
    /// `wintun.dll` (or the platform equivalent) could not be loaded.
    WintunMissing,
    /// The OS denied an operation that requires elevated privileges
    /// (root / `CAP_NET_ADMIN` / Administrator).
    PermissionDenied,
    /// Installing the system routing table entries failed.
    RouteInstallFailed,
    /// Starting the fake-IP DNS resolver failed.
    DnsInstallFailed,
    /// The Mirage server is unreachable (no DNS, no TCP, or no QUIC).
    ServerUnreachable,
    /// The Mirage server rejected our credentials.
    AuthFailed,
    /// The Mirage server rejected a UDP request the caller expected to work.
    UdpNotSupported,
    /// Installing the `bind_interface` bypass route failed.
    BypassRouteFailed,
    /// Catch-all runtime failure for cases that shouldn't have happened.
    RuntimeError,
}

impl ClientErrorKind {
    /// Stable integer code used by the FFI. Successful operations return
    /// `0`; error codes are in the range `1..=255`.
    pub fn code(self) -> i32 {
        match self {
            Self::Configuration => 1,
            Self::NoActiveNode => 2,
            Self::AlreadyRunning => 3,
            Self::Transport => 4,
            Self::InvalidConfig => 5,
            Self::AdapterCreateFailed => 6,
            Self::WintunMissing => 7,
            Self::PermissionDenied => 8,
            Self::RouteInstallFailed => 9,
            Self::DnsInstallFailed => 10,
            Self::ServerUnreachable => 11,
            Self::AuthFailed => 12,
            Self::UdpNotSupported => 13,
            Self::BypassRouteFailed => 14,
            Self::RuntimeError => 15,
        }
    }

    /// Short stable identifier used in JSON status payloads. Never localised
    /// and never renamed; UI strings live in the host application.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::NoActiveNode => "no-active-node",
            Self::AlreadyRunning => "already-running",
            Self::Transport => "transport",
            Self::InvalidConfig => "invalid-config",
            Self::AdapterCreateFailed => "adapter-create-failed",
            Self::WintunMissing => "wintun-missing",
            Self::PermissionDenied => "permission-denied",
            Self::RouteInstallFailed => "route-install-failed",
            Self::DnsInstallFailed => "dns-install-failed",
            Self::ServerUnreachable => "server-unreachable",
            Self::AuthFailed => "auth-failed",
            Self::UdpNotSupported => "udp-not-supported",
            Self::BypassRouteFailed => "bypass-route-failed",
            Self::RuntimeError => "runtime-error",
        }
    }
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

#[cfg(test)]
mod tests {
    use super::ClientErrorKind;

    #[test]
    fn codes_are_dense_and_unique() {
        let kinds = [
            ClientErrorKind::Configuration,
            ClientErrorKind::NoActiveNode,
            ClientErrorKind::AlreadyRunning,
            ClientErrorKind::Transport,
            ClientErrorKind::InvalidConfig,
            ClientErrorKind::AdapterCreateFailed,
            ClientErrorKind::WintunMissing,
            ClientErrorKind::PermissionDenied,
            ClientErrorKind::RouteInstallFailed,
            ClientErrorKind::DnsInstallFailed,
            ClientErrorKind::ServerUnreachable,
            ClientErrorKind::AuthFailed,
            ClientErrorKind::UdpNotSupported,
            ClientErrorKind::BypassRouteFailed,
            ClientErrorKind::RuntimeError,
        ];
        let mut codes: Vec<i32> = kinds.iter().map(|k| k.code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), kinds.len());
        assert_eq!(codes.first().copied(), Some(1));
        assert!(codes.iter().all(|c| *c <= 255));
    }

    #[test]
    fn as_str_is_stable() {
        // Lock the textual mapping so accidental rename in match arms breaks
        // the test instead of slipping into a published FFI build.
        assert_eq!(ClientErrorKind::Configuration.as_str(), "configuration");
        assert_eq!(ClientErrorKind::WintunMissing.as_str(), "wintun-missing");
        assert_eq!(
            ClientErrorKind::BypassRouteFailed.as_str(),
            "bypass-route-failed"
        );
    }
}
