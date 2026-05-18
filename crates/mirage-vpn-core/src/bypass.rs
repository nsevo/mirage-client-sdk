//! Reentry protection for the QUIC out-socket.

use std::net::{IpAddr, SocketAddr, UdpSocket};
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
use std::num::NonZeroU32;

use anyhow::{anyhow, Context};
use socket2::{Domain, Protocol, Socket, Type};

use crate::error::{VpnError, VpnResult};

/// Resolved Mirage server endpoint used for bypass-route installation.
#[derive(Clone, Copy, Debug)]
pub struct ServerEndpoint {
    /// IP address used for the bypass route.
    pub address: IpAddr,
    /// UDP port (carried for symmetry with the QUIC dial target).
    pub port: u16,
}

/// Information about the default physical interface used to bypass the TUN.
#[derive(Clone, Debug)]
pub struct DefaultInterface {
    /// Stable OS name (e.g. `eth0`, `en0`, `Ethernet 2`).
    pub name: String,
    /// Numeric interface index used by macOS / Windows binding APIs.
    pub index: u32,
    /// Default gateway address used to install bypass routes.
    pub gateway: Option<IpAddr>,
}

/// Discover the default outbound interface, returning `None` when this host
/// has no default route at all.
pub fn detect_default_interface() -> VpnResult<Option<DefaultInterface>> {
    let Ok(interface) = netdev::get_default_interface() else {
        return Ok(None);
    };
    let gateway = interface.gateway.as_ref().and_then(|gw| {
        gw.ipv4
            .first()
            .map(|ip| IpAddr::V4(*ip))
            .or_else(|| gw.ipv6.first().map(|ip| IpAddr::V6(*ip)))
    });
    Ok(Some(DefaultInterface {
        name: interface.name,
        index: interface.index,
        gateway,
    }))
}

/// Configuration for [`build_quinn_socket`].
#[derive(Clone, Debug)]
pub struct BypassConfig {
    /// Default outbound interface to bind to. When `None`, no binding is
    /// applied (suitable for tests and platforms without a default route).
    pub interface: Option<DefaultInterface>,
    /// Address family of the server endpoint.
    pub server: ServerEndpoint,
}

/// Build a QUIC out-socket with reentry protection applied. The returned
/// socket is ready to be handed to `quinn::Endpoint::new` via
/// `quinn::EndpointConfig`.
pub fn build_quinn_socket(config: &BypassConfig) -> VpnResult<UdpSocket> {
    let domain = match config.server.address {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|err| VpnError::BypassRoute(anyhow!(err)))?;
    socket
        .set_nonblocking(true)
        .context("set quic socket non-blocking")
        .map_err(VpnError::BypassRoute)?;

    if let Some(interface) = config.interface.as_ref() {
        bind_to_interface(&socket, interface, domain).map_err(|err| {
            VpnError::BypassRoute(anyhow!(
                "bind quic socket to interface {}: {err}",
                interface.name
            ))
        })?;
    }

    let bind: SocketAddr = match domain {
        Domain::IPV4 => "0.0.0.0:0".parse().expect("valid v4 bind"),
        Domain::IPV6 => "[::]:0".parse().expect("valid v6 bind"),
        _ => unreachable!("only v4/v6 quic sockets are supported"),
    };
    socket
        .bind(&bind.into())
        .context("bind quic out-socket")
        .map_err(VpnError::BypassRoute)?;

    Ok(socket.into())
}

#[cfg(target_os = "linux")]
fn bind_to_interface(
    socket: &Socket,
    interface: &DefaultInterface,
    _domain: Domain,
) -> std::io::Result<()> {
    socket.bind_device(Some(interface.name.as_bytes()))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn bind_to_interface(
    socket: &Socket,
    interface: &DefaultInterface,
    domain: Domain,
) -> std::io::Result<()> {
    let index = NonZeroU32::new(interface.index)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "ifindex is zero"))?;
    if domain == Domain::IPV4 {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    }
}

#[cfg(target_os = "windows")]
fn bind_to_interface(
    socket: &Socket,
    interface: &DefaultInterface,
    domain: Domain,
) -> std::io::Result<()> {
    let index = NonZeroU32::new(interface.index)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "ifindex is zero"))?;
    if domain == Domain::IPV4 {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
)))]
fn bind_to_interface(
    _socket: &Socket,
    _interface: &DefaultInterface,
    _domain: Domain,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "bind_interface is not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{build_quinn_socket, BypassConfig, ServerEndpoint};

    #[test]
    fn builds_unbound_socket_for_loopback_v4() {
        let config = BypassConfig {
            interface: None,
            server: ServerEndpoint {
                address: Ipv4Addr::LOCALHOST.into(),
                port: 4433,
            },
        };
        let socket = build_quinn_socket(&config).expect("build quinn socket");
        let local = socket.local_addr().expect("local_addr available");
        assert!(local.ip().is_ipv4());
    }
}
