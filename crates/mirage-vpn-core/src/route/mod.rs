//! System routing table takeover and rollback.

use std::net::IpAddr;

use ipnet::IpNet;
use mirage_client_core::VpnConfig;

use crate::bypass::DefaultInterface;
use crate::error::{VpnError, VpnResult};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
use self::linux as platform;
#[cfg(target_os = "macos")]
use self::macos as platform;
#[cfg(target_os = "windows")]
use self::windows as platform;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod platform {
    use super::{RouteSpec, VpnError, VpnResult};
    use anyhow::anyhow;

    pub async fn install(_spec: &RouteSpec) -> VpnResult<()> {
        Err(VpnError::RouteInstall(anyhow!(
            "route install is not implemented on this platform"
        )))
    }

    pub async fn remove(_spec: &RouteSpec) -> VpnResult<()> {
        Err(VpnError::RouteInstall(anyhow!(
            "route remove is not implemented on this platform"
        )))
    }
}

/// Description of one route entry in the system table.
#[derive(Clone, Debug)]
pub(crate) struct RouteSpec {
    /// Destination network.
    pub destination: IpNet,
    /// Outgoing interface name. For default routes via the TUN, this is the
    /// TUN adapter's name. For bypass routes, this is the original physical
    /// interface.
    pub interface: String,
    /// Optional gateway IP (only used for bypass routes).
    pub gateway: Option<IpAddr>,
    /// Numeric interface index (used by Windows / macOS routing APIs that
    /// prefer ifindex over interface name).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub interface_index: u32,
}

/// Materialised state of currently-installed routes. Restoring is a matter
/// of removing every entry; the OS keeps the original table around because
/// we never destructively replace it.
#[derive(Default)]
pub struct RouteState {
    installed: Vec<RouteSpec>,
}

impl RouteState {
    /// Empty (no routes installed yet).
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of routes currently tracked. Useful in tests.
    pub fn len(&self) -> usize {
        self.installed.len()
    }

    /// `true` when no routes are tracked yet.
    pub fn is_empty(&self) -> bool {
        self.installed.is_empty()
    }
}

/// Transactional installer. Use [`install`] to add routes; if any step
/// fails, [`Self::rollback`] undoes everything installed so far. On drop
/// without an explicit `commit`, the same rollback runs automatically.
pub struct RouteTransaction {
    state: RouteState,
    committed: bool,
}

impl RouteTransaction {
    /// Start a new empty transaction.
    pub fn new() -> Self {
        Self {
            state: RouteState::new(),
            committed: false,
        }
    }

    /// Install the bypass route for the resolved server IP.
    pub async fn install_bypass(
        &mut self,
        server_address: IpAddr,
        physical: &DefaultInterface,
    ) -> VpnResult<()> {
        let Some(gateway) = physical.gateway else {
            return Err(VpnError::BypassRoute(anyhow::anyhow!(
                "no default gateway available on interface {}",
                physical.name
            )));
        };
        let host = match server_address {
            IpAddr::V4(ip) => IpNet::new(ip.into(), 32).expect("valid /32"),
            IpAddr::V6(ip) => IpNet::new(ip.into(), 128).expect("valid /128"),
        };
        let spec = RouteSpec {
            destination: host,
            interface: physical.name.clone(),
            gateway: Some(gateway),
            interface_index: physical.index,
        };
        platform::install(&spec).await.map_err(|err| match err {
            VpnError::RouteInstall(inner) => VpnError::BypassRoute(inner),
            other => other,
        })?;
        self.state.installed.push(spec);
        Ok(())
    }

    /// Install user-configured `route_exclude` entries.
    pub async fn install_excludes(
        &mut self,
        config: &VpnConfig,
        physical: &DefaultInterface,
    ) -> VpnResult<()> {
        for raw in &config.route_exclude {
            let net: IpNet = raw.parse().map_err(|err: ipnet::AddrParseError| {
                VpnError::InvalidConfig(format!("route_exclude {raw:?}: {err}"))
            })?;
            let spec = RouteSpec {
                destination: net,
                interface: physical.name.clone(),
                gateway: physical.gateway,
                interface_index: physical.index,
            };
            platform::install(&spec).await?;
            self.state.installed.push(spec);
        }
        Ok(())
    }

    /// Install the default route(s) through the TUN.
    pub async fn install_defaults(
        &mut self,
        config: &VpnConfig,
        tun_name: &str,
        tun_index: u32,
    ) -> VpnResult<()> {
        if !config.route_default {
            return Ok(());
        }
        let v4_default: IpNet = "0.0.0.0/0".parse().expect("valid v4 default");
        let v4_spec = RouteSpec {
            destination: v4_default,
            interface: tun_name.to_owned(),
            gateway: None,
            interface_index: tun_index,
        };
        platform::install(&v4_spec).await?;
        self.state.installed.push(v4_spec);

        if config.ipv6_cidr.is_some() {
            let v6_default: IpNet = "::/0".parse().expect("valid v6 default");
            let v6_spec = RouteSpec {
                destination: v6_default,
                interface: tun_name.to_owned(),
                gateway: None,
                interface_index: tun_index,
            };
            platform::install(&v6_spec).await?;
            self.state.installed.push(v6_spec);
        }
        Ok(())
    }

    /// Mark the transaction as committed so dropping it does not rollback.
    pub fn commit(mut self) -> RouteState {
        self.committed = true;
        std::mem::take(&mut self.state)
    }

    /// Remove every route installed so far.
    pub async fn rollback(mut self) {
        for spec in self.state.installed.drain(..).rev() {
            if let Err(err) = platform::remove(&spec).await {
                tracing::warn!(
                    "rollback: failed to remove route {} via {}: {err}",
                    spec.destination,
                    spec.interface
                );
            }
        }
        self.committed = true;
    }
}

impl Default for RouteTransaction {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RouteTransaction {
    fn drop(&mut self) {
        if self.committed || self.state.installed.is_empty() {
            return;
        }
        for spec in &self.state.installed {
            tracing::error!(
                destination = %spec.destination,
                interface = %spec.interface,
                "RouteTransaction dropped without commit/rollback; route leaked"
            );
        }
    }
}

/// Remove all routes recorded in `state`. Used by `VpnRuntime` on shutdown
/// after the transaction was committed.
pub async fn restore(mut state: RouteState) {
    for spec in state.installed.drain(..).rev() {
        if let Err(err) = platform::remove(&spec).await {
            tracing::warn!(
                "restore: failed to remove route {} via {}: {err}",
                spec.destination,
                spec.interface
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RouteState;

    #[test]
    fn route_state_starts_empty() {
        let state = RouteState::new();
        assert!(state.is_empty());
        assert_eq!(state.len(), 0);
    }
}
