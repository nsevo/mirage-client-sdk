//! VPN runtime errors mapped onto stable `ClientErrorKind` codes.

use mirage_client_core::ClientErrorKind;
use thiserror::Error;

/// Result alias used throughout `mirage-vpn-core`.
pub type VpnResult<T> = Result<T, VpnError>;

/// VPN runtime error. Each variant maps to a stable [`ClientErrorKind`] code
/// suitable for the FFI status callback.
#[derive(Debug, Error)]
pub enum VpnError {
    /// Validation of the SDK or VPN configuration failed.
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    /// Underlying TUN/Wintun adapter could not be created.
    #[error("adapter create failed: {0}")]
    AdapterCreate(#[source] anyhow::Error),
    /// Platform reported that the `WinTun` driver is missing or unloadable.
    #[error("wintun missing or not loadable: {0}")]
    WintunMissing(#[source] anyhow::Error),
    /// OS denied an operation that requires elevated privileges.
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    /// Installing system routing failed.
    #[error("route install failed: {0}")]
    RouteInstall(#[source] anyhow::Error),
    /// Starting the fake-IP DNS resolver failed.
    #[error("dns install failed: {0}")]
    DnsInstall(#[source] anyhow::Error),
    /// Configured Mirage server could not be reached.
    #[error("server unreachable: {0}")]
    ServerUnreachable(#[source] anyhow::Error),
    /// Mirage server rejected our credentials (401/403).
    #[error("auth failed")]
    AuthFailed,
    /// Mirage server rejected a UDP request the caller expected to work.
    #[error("udp not supported")]
    UdpNotSupported,
    /// Installing the `bind_interface` bypass route or socket binding failed.
    #[error("bypass route failed: {0}")]
    BypassRoute(#[source] anyhow::Error),
    /// Catch-all runtime failure.
    #[error("runtime error: {0}")]
    Runtime(#[source] anyhow::Error),
}

impl VpnError {
    /// Map onto the stable error kind for the FFI surface.
    pub fn kind(&self) -> ClientErrorKind {
        match self {
            Self::InvalidConfig(_) => ClientErrorKind::InvalidConfig,
            Self::AdapterCreate(_) => ClientErrorKind::AdapterCreateFailed,
            Self::WintunMissing(_) => ClientErrorKind::WintunMissing,
            Self::PermissionDenied(_) => ClientErrorKind::PermissionDenied,
            Self::RouteInstall(_) => ClientErrorKind::RouteInstallFailed,
            Self::DnsInstall(_) => ClientErrorKind::DnsInstallFailed,
            Self::ServerUnreachable(_) => ClientErrorKind::ServerUnreachable,
            Self::AuthFailed => ClientErrorKind::AuthFailed,
            Self::UdpNotSupported => ClientErrorKind::UdpNotSupported,
            Self::BypassRoute(_) => ClientErrorKind::BypassRouteFailed,
            Self::Runtime(_) => ClientErrorKind::RuntimeError,
        }
    }
}
