//! Mirage client configuration: parsed from TOML, validated up-front.

use std::net::SocketAddr;

use ipnet::IpNet;
use serde::Deserialize;
use thiserror::Error;

use crate::secret::{deserialize_secret, Secret};

const DEFAULT_VPN_MTU: u16 = 1500;
const DEFAULT_FAKE_IP_CIDR: &str = "198.18.0.0/16";

/// Configuration errors detected before the client starts.
#[derive(Debug, Error)]
pub enum ClientConfigError {
    /// `server.address` is empty.
    #[error("server.address is empty")]
    EmptyServerAddress,
    /// `server.server_name` is empty.
    #[error("server.server_name is empty")]
    EmptyServerName,
    /// `server.address` does not end in a valid port.
    #[error("server.address must contain a port (host:port)")]
    ServerAddressMissingPort,
    /// `mode = local-proxy` without at least one listener configured.
    #[error("mode = local-proxy requires local.socks5 or local.http")]
    LocalProxyMissingListener,
    /// `mode = local-proxy` cannot be combined with `vpn.*` settings.
    #[error("mode = local-proxy must not set the [vpn] section")]
    LocalProxyHasVpnConfig,
    /// `mode = vpn` cannot be combined with `local.*` settings.
    #[error("mode = vpn must not set the [local] section")]
    VpnHasLocalConfig,
    /// `mode = vpn` was selected but no `[vpn]` section was provided.
    #[error("mode = vpn requires the [vpn] section")]
    VpnSectionMissing,
    /// `vpn.adapter_name` is empty.
    #[error("vpn.adapter_name is empty")]
    VpnAdapterNameEmpty,
    /// `vpn.ipv4_cidr` failed to parse as `IPv4/prefix`.
    #[error("vpn.ipv4_cidr is invalid: {0}")]
    VpnIpv4CidrInvalid(String),
    /// `vpn.ipv6_cidr` failed to parse as `IPv6/prefix`.
    #[error("vpn.ipv6_cidr is invalid: {0}")]
    VpnIpv6CidrInvalid(String),
    /// `vpn.fake_ip_cidr` failed to parse.
    #[error("vpn.fake_ip_cidr is invalid: {0}")]
    VpnFakeIpCidrInvalid(String),
    /// `vpn.mtu` is below the minimum supported by TCP/IP.
    #[error("vpn.mtu must be at least 576")]
    VpnMtuTooSmall,
    /// `vpn.route_exclude` failed to parse.
    #[error("vpn.route_exclude[{index}] is invalid: {message}")]
    VpnRouteExcludeInvalid {
        /// Index of the invalid entry.
        index: usize,
        /// Human-readable parse error.
        message: String,
    },
}

/// Top-level SDK client configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// Selected runtime mode.
    pub mode: Mode,
    /// Remote Mirage endpoint configuration.
    pub server: RemoteConfig,
    /// Local proxy listener configuration. Required when `mode = local-proxy`,
    /// forbidden otherwise.
    #[serde(default)]
    pub local: Option<LocalProxyConfig>,
    /// VPN runtime configuration. Required when `mode = vpn`, forbidden
    /// otherwise.
    #[serde(default)]
    pub vpn: Option<VpnConfig>,
}

impl ClientConfig {
    /// Validate configuration before opening sockets or spawning tasks.
    pub fn validate(&self) -> Result<(), ClientConfigError> {
        self.server.validate()?;
        match self.mode {
            Mode::LocalProxy => {
                if self.vpn.is_some() {
                    return Err(ClientConfigError::LocalProxyHasVpnConfig);
                }
                let local = self
                    .local
                    .as_ref()
                    .ok_or(ClientConfigError::LocalProxyMissingListener)?;
                local.validate()?;
            }
            Mode::Vpn => {
                if self.local.is_some() {
                    return Err(ClientConfigError::VpnHasLocalConfig);
                }
                let vpn = self
                    .vpn
                    .as_ref()
                    .ok_or(ClientConfigError::VpnSectionMissing)?;
                vpn.validate()?;
            }
        }
        Ok(())
    }
}

/// SDK runtime mode. See module docs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Local SOCKS5 / HTTP CONNECT listeners.
    LocalProxy,
    /// TUN adapter + fake-ip DNS + system route takeover.
    Vpn,
}

/// Remote Mirage endpoint settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    /// `host:port` of the QUIC server. `host` may be an IP address or domain.
    pub address: String,
    /// SNI and certificate hostname.
    pub server_name: String,
    /// Optional PEM CA bundle for private deployments.
    pub ca_cert: Option<String>,
    /// Shared secret also configured on the Mirage server.
    #[serde(deserialize_with = "deserialize_secret")]
    pub secret: Secret,
    /// Reentry-protection binding for VPN mode. When set, the QUIC endpoint
    /// must be created via `mirage-vpn-core::bypass` so it bypasses the TUN
    /// interface and reaches the server over the named physical NIC instead.
    /// Local-proxy mode leaves this `None`.
    #[serde(default)]
    pub bind_interface: Option<String>,
}

impl RemoteConfig {
    /// Validate remote endpoint settings.
    pub fn validate(&self) -> Result<(), ClientConfigError> {
        if self.address.is_empty() {
            return Err(ClientConfigError::EmptyServerAddress);
        }
        if self.server_name.is_empty() {
            return Err(ClientConfigError::EmptyServerName);
        }
        if self
            .address
            .rsplit(':')
            .next()
            .is_none_or(|port| port.parse::<u16>().is_err())
        {
            return Err(ClientConfigError::ServerAddressMissingPort);
        }
        Ok(())
    }
}

/// Local SOCKS5 / HTTP CONNECT listener configuration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LocalProxyConfig {
    /// Optional SOCKS5 listen address (e.g. `127.0.0.1:1080`).
    #[serde(default)]
    pub socks5: Option<SocketAddr>,
    /// Optional HTTP CONNECT listen address (e.g. `127.0.0.1:8080`).
    #[serde(default)]
    pub http: Option<SocketAddr>,
}

impl LocalProxyConfig {
    fn validate(&self) -> Result<(), ClientConfigError> {
        if self.socks5.is_none() && self.http.is_none() {
            return Err(ClientConfigError::LocalProxyMissingListener);
        }
        Ok(())
    }
}

/// VPN runtime configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnConfig {
    /// TUN interface name (e.g. `mirage0`).
    pub adapter_name: String,
    /// IPv4 address and prefix assigned to the TUN interface.
    pub ipv4_cidr: String,
    /// Optional IPv6 address and prefix assigned to the TUN interface.
    #[serde(default)]
    pub ipv6_cidr: Option<String>,
    /// MTU of the TUN interface. Defaults to 1500.
    #[serde(default = "default_vpn_mtu")]
    pub mtu: u16,
    /// CIDR block used by the fake-IP DNS resolver. Defaults to
    /// `198.18.0.0/16` (IETF Network Interconnect Device Benchmark Testing,
    /// guaranteed not to appear as a real internet destination).
    #[serde(default = "default_fake_ip_cidr")]
    pub fake_ip_cidr: String,
    /// Fallback resolver used for record types the fake-IP server cannot
    /// answer locally (TXT/MX/SRV/etc.). Queries are sent through the Mirage
    /// tunnel as private UDP sessions, so no DNS traffic ever leaves the
    /// physical NIC.
    pub dns_fallback_remote: SocketAddr,
    /// Install a default route through the TUN. When `false`, the caller is
    /// expected to manage routing externally.
    #[serde(default = "default_true")]
    pub route_default: bool,
    /// CIDRs that should bypass the TUN (always-on routes via the original
    /// gateway). The server's resolved IP is automatically appended at
    /// runtime; user-provided entries are merged on top.
    #[serde(default)]
    pub route_exclude: Vec<String>,
}

impl VpnConfig {
    fn validate(&self) -> Result<(), ClientConfigError> {
        if self.adapter_name.is_empty() {
            return Err(ClientConfigError::VpnAdapterNameEmpty);
        }
        let v4: IpNet = self
            .ipv4_cidr
            .parse()
            .map_err(|err: ipnet::AddrParseError| {
                ClientConfigError::VpnIpv4CidrInvalid(err.to_string())
            })?;
        if !matches!(v4, IpNet::V4(_)) {
            return Err(ClientConfigError::VpnIpv4CidrInvalid(format!(
                "{v4} is not an IPv4 CIDR"
            )));
        }
        if let Some(v6_raw) = &self.ipv6_cidr {
            let v6: IpNet = v6_raw.parse().map_err(|err: ipnet::AddrParseError| {
                ClientConfigError::VpnIpv6CidrInvalid(err.to_string())
            })?;
            if !matches!(v6, IpNet::V6(_)) {
                return Err(ClientConfigError::VpnIpv6CidrInvalid(format!(
                    "{v6} is not an IPv6 CIDR"
                )));
            }
        }
        let _fake_ip: IpNet = self
            .fake_ip_cidr
            .parse()
            .map_err(|err: ipnet::AddrParseError| {
                ClientConfigError::VpnFakeIpCidrInvalid(err.to_string())
            })?;
        if self.mtu < 576 {
            return Err(ClientConfigError::VpnMtuTooSmall);
        }
        for (index, raw) in self.route_exclude.iter().enumerate() {
            raw.parse::<IpNet>().map_err(|err: ipnet::AddrParseError| {
                ClientConfigError::VpnRouteExcludeInvalid {
                    index,
                    message: err.to_string(),
                }
            })?;
        }
        Ok(())
    }
}

fn default_vpn_mtu() -> u16 {
    DEFAULT_VPN_MTU
}

fn default_fake_ip_cidr() -> String {
    DEFAULT_FAKE_IP_CIDR.to_owned()
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::{ClientConfig, ClientConfigError, LocalProxyConfig, Mode, RemoteConfig, VpnConfig};
    use crate::Secret;

    fn remote_config(address: &str) -> RemoteConfig {
        RemoteConfig {
            address: address.to_owned(),
            server_name: "example.com".to_owned(),
            ca_cert: None,
            secret: Secret::from_bytes(vec![7_u8; 32]).expect("test secret is long enough"),
            bind_interface: None,
        }
    }

    fn local_proxy_config() -> LocalProxyConfig {
        LocalProxyConfig {
            socks5: Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 1080).into()),
            http: None,
        }
    }

    fn vpn_config() -> VpnConfig {
        VpnConfig {
            adapter_name: "mirage0".to_owned(),
            ipv4_cidr: "198.19.0.1/30".to_owned(),
            ipv6_cidr: None,
            mtu: 1500,
            fake_ip_cidr: "198.18.0.0/16".to_owned(),
            dns_fallback_remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            route_default: true,
            route_exclude: Vec::new(),
        }
    }

    #[test]
    fn validates_local_proxy_mode() {
        let config = ClientConfig {
            mode: Mode::LocalProxy,
            server: remote_config("example.com:443"),
            local: Some(local_proxy_config()),
            vpn: None,
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn local_proxy_rejects_missing_listener() {
        let config = ClientConfig {
            mode: Mode::LocalProxy,
            server: remote_config("example.com:443"),
            local: Some(LocalProxyConfig {
                socks5: None,
                http: None,
            }),
            vpn: None,
        };
        assert!(matches!(
            config.validate(),
            Err(ClientConfigError::LocalProxyMissingListener)
        ));
    }

    #[test]
    fn local_proxy_rejects_vpn_section() {
        let config = ClientConfig {
            mode: Mode::LocalProxy,
            server: remote_config("example.com:443"),
            local: Some(local_proxy_config()),
            vpn: Some(vpn_config()),
        };
        assert!(matches!(
            config.validate(),
            Err(ClientConfigError::LocalProxyHasVpnConfig)
        ));
    }

    #[test]
    fn validates_vpn_mode() {
        let config = ClientConfig {
            mode: Mode::Vpn,
            server: remote_config("example.com:443"),
            local: None,
            vpn: Some(vpn_config()),
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn vpn_rejects_local_section() {
        let config = ClientConfig {
            mode: Mode::Vpn,
            server: remote_config("example.com:443"),
            local: Some(local_proxy_config()),
            vpn: Some(vpn_config()),
        };
        assert!(matches!(
            config.validate(),
            Err(ClientConfigError::VpnHasLocalConfig)
        ));
    }

    #[test]
    fn vpn_requires_vpn_section() {
        let config = ClientConfig {
            mode: Mode::Vpn,
            server: remote_config("example.com:443"),
            local: None,
            vpn: None,
        };
        assert!(matches!(
            config.validate(),
            Err(ClientConfigError::VpnSectionMissing)
        ));
    }

    #[test]
    fn vpn_rejects_invalid_ipv4_cidr() {
        let mut vpn = vpn_config();
        vpn.ipv4_cidr = "::1/128".to_owned();
        let config = ClientConfig {
            mode: Mode::Vpn,
            server: remote_config("example.com:443"),
            local: None,
            vpn: Some(vpn),
        };
        assert!(matches!(
            config.validate(),
            Err(ClientConfigError::VpnIpv4CidrInvalid(_))
        ));
    }

    #[test]
    fn rejects_missing_port() {
        let config = ClientConfig {
            mode: Mode::LocalProxy,
            server: remote_config("example.com"),
            local: Some(local_proxy_config()),
            vpn: None,
        };
        assert!(matches!(
            config.validate(),
            Err(ClientConfigError::ServerAddressMissingPort)
        ));
    }
}
