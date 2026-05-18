//! Minimal SOCKS5 server support (RFC 1928).
//!
//! Supports the two request commands relevant to a proxy client:
//! - `CONNECT` (TCP), used by browsers and CLI tools.
//! - `UDP ASSOCIATE`, used by SOCKS5-aware UDP clients.
//!
//! Reply codes follow §6 and let the proxy surface tunnel rejections (such as
//! a `502 Bad Gateway` from the Mirage server) as standard SOCKS5 errors
//! instead of dropping the local TCP connection.

use anyhow::{anyhow, bail, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const VER: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_V4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_V6: u8 = 0x04;

/// RFC 1928 §6 reply codes.
pub const REP_GENERAL_FAILURE: u8 = 0x01;
/// Connection not allowed by ruleset.
pub const REP_NOT_ALLOWED: u8 = 0x02;
/// Host unreachable.
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// SOCKS5 request after greeting + command parsing.
pub enum Request {
    /// CONNECT target.
    Connect(String),
    /// UDP ASSOCIATE control connection.
    UdpAssociate,
}

/// One SOCKS5 UDP datagram with its target authority and inner payload.
pub struct UdpPacket {
    /// `host:port` authority of the datagram's destination.
    pub target: String,
    /// Inner UDP payload (DNS query, QUIC datagram, etc.).
    pub payload: Vec<u8>,
}

/// Complete the SOCKS5 greeting and request parsing.
pub async fn handshake(sock: &mut TcpStream) -> Result<Request> {
    let mut head = [0_u8; 2];
    sock.read_exact(&mut head).await?;
    if head[0] != VER {
        bail!("unsupported SOCKS version {}", head[0]);
    }

    let n_methods = usize::from(head[1]);
    let mut methods = vec![0_u8; n_methods];
    sock.read_exact(&mut methods).await?;
    if !methods.contains(&AUTH_NONE) {
        sock.write_all(&[VER, 0xff]).await?;
        bail!("no acceptable SOCKS5 method");
    }
    sock.write_all(&[VER, AUTH_NONE]).await?;

    let mut req = [0_u8; 4];
    sock.read_exact(&mut req).await?;
    if req[0] != VER {
        bail!("bad SOCKS5 request version");
    }
    let command = req[1];

    let host = match req[3] {
        ATYP_V4 => {
            let mut addr = [0_u8; 4];
            sock.read_exact(&mut addr).await?;
            Ipv4Addr::from(addr).to_string()
        }
        ATYP_V6 => {
            let mut addr = [0_u8; 16];
            sock.read_exact(&mut addr).await?;
            Ipv6Addr::from(addr).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0_u8; 1];
            sock.read_exact(&mut len).await?;
            let mut name = vec![0_u8; usize::from(len[0])];
            sock.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| anyhow!("invalid domain name"))?
        }
        other => {
            reply(sock, REP_ADDRESS_TYPE_NOT_SUPPORTED).await?;
            bail!("unsupported SOCKS5 address type {other}");
        }
    };

    let mut port_buf = [0_u8; 2];
    sock.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    match command {
        CMD_CONNECT => Ok(Request::Connect(format_target(&host, port))),
        CMD_UDP_ASSOCIATE => Ok(Request::UdpAssociate),
        other => {
            reply(sock, REP_COMMAND_NOT_SUPPORTED).await?;
            bail!("unsupported SOCKS5 command {other}");
        }
    }
}

/// Send a SOCKS5 success reply (`REP=0x00`) with a null bound address.
pub async fn reply_success(sock: &mut TcpStream) -> Result<()> {
    sock.write_all(&[VER, 0x00, 0x00, ATYP_V4, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}

/// Send a SOCKS5 reply carrying a non-zero REP code so the upstream client
/// surfaces the failure instead of seeing a bare TCP drop.
pub async fn reply_error(sock: &mut TcpStream, code: u8) -> Result<()> {
    reply(sock, code).await
}

/// Send a SOCKS5 success reply for `UDP ASSOCIATE`, advertising the bound
/// relay address (`BND.ADDR`, `BND.PORT`) the client should send datagrams to.
pub async fn reply_udp_associate(sock: &mut TcpStream, bound: SocketAddr) -> Result<()> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[VER, 0x00, 0x00]);
    write_addr(&mut reply, bound.ip(), bound.port());
    sock.write_all(&reply).await?;
    Ok(())
}

/// Map a tunnel-side HTTP rejection status onto the closest SOCKS5 REP code.
/// `502`/`504` (origin dial timeout or refused) is the common case during
/// congestion, so we report it as host-unreachable; auth or policy rejections
/// become `connection not allowed`; everything else falls back to general
/// failure.
pub fn rep_from_http_status(status: http::StatusCode) -> u8 {
    use http::StatusCode;
    match status {
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT => REP_HOST_UNREACHABLE,
        StatusCode::UNAUTHORIZED
        | StatusCode::FORBIDDEN
        | StatusCode::PROXY_AUTHENTICATION_REQUIRED => REP_NOT_ALLOWED,
        _ => REP_GENERAL_FAILURE,
    }
}

/// Parse one client-to-relay SOCKS5 UDP datagram (RFC 1928 §7).
pub fn parse_udp_packet(packet: &[u8]) -> Result<UdpPacket> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        bail!("unsupported SOCKS5 UDP header");
    }
    let (host, port, offset) = read_addr(packet, 3)?;
    Ok(UdpPacket {
        target: format_target(&host, port),
        payload: packet[offset..].to_vec(),
    })
}

/// Build a relay-to-client SOCKS5 UDP datagram for `target`.
pub fn build_udp_packet(target: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let (host, port) = split_target(target)?;
    let mut out = Vec::with_capacity(3 + target.len() + 2 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    if let Ok(ip) = host.parse::<IpAddr>() {
        write_addr(&mut out, ip, port);
    } else {
        let name = host.as_bytes();
        let len = u8::try_from(name.len()).map_err(|_| anyhow!("domain name too long"))?;
        out.push(ATYP_DOMAIN);
        out.push(len);
        out.extend_from_slice(name);
        out.extend_from_slice(&port.to_be_bytes());
    }
    out.extend_from_slice(payload);
    Ok(out)
}

async fn reply(sock: &mut TcpStream, code: u8) -> Result<()> {
    sock.write_all(&[VER, code, 0x00, ATYP_V4, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}

fn read_addr(packet: &[u8], offset: usize) -> Result<(String, u16, usize)> {
    let Some(&atyp) = packet.get(offset) else {
        bail!("missing SOCKS5 address type");
    };
    let mut cursor = offset + 1;
    let host = match atyp {
        ATYP_V4 => {
            let end = cursor + 4;
            let bytes = packet
                .get(cursor..end)
                .ok_or_else(|| anyhow!("truncated IPv4 address"))?;
            cursor = end;
            Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
        }
        ATYP_V6 => {
            let end = cursor + 16;
            let bytes = packet
                .get(cursor..end)
                .ok_or_else(|| anyhow!("truncated IPv6 address"))?;
            let mut addr = [0_u8; 16];
            addr.copy_from_slice(bytes);
            cursor = end;
            Ipv6Addr::from(addr).to_string()
        }
        ATYP_DOMAIN => {
            let len = *packet
                .get(cursor)
                .ok_or_else(|| anyhow!("missing domain length"))? as usize;
            cursor += 1;
            let end = cursor + len;
            let bytes = packet
                .get(cursor..end)
                .ok_or_else(|| anyhow!("truncated domain"))?;
            cursor = end;
            String::from_utf8(bytes.to_vec()).map_err(|_| anyhow!("invalid domain name"))?
        }
        other => bail!("unsupported SOCKS5 UDP atyp {other}"),
    };
    let port_end = cursor + 2;
    let port = packet
        .get(cursor..port_end)
        .ok_or_else(|| anyhow!("missing UDP port"))
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))?;
    Ok((host, port, port_end))
}

fn write_addr(out: &mut Vec<u8>, ip: IpAddr, port: u16) {
    match ip {
        IpAddr::V4(addr) => {
            out.push(ATYP_V4);
            out.extend_from_slice(&addr.octets());
        }
        IpAddr::V6(addr) => {
            out.push(ATYP_V6);
            out.extend_from_slice(&addr.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
}

fn format_target(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn split_target(target: &str) -> Result<(String, u16)> {
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("target missing port"))?;
    let port = port.parse()?;
    Ok((host.trim_matches(['[', ']']).to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::{
        build_udp_packet, parse_udp_packet, rep_from_http_status, REP_GENERAL_FAILURE,
        REP_HOST_UNREACHABLE, REP_NOT_ALLOWED,
    };

    #[test]
    fn udp_packet_round_trips_domain_target() {
        let packet = build_udp_packet("example.com:53", b"query").unwrap();
        let parsed = parse_udp_packet(&packet).unwrap();
        assert_eq!(parsed.target, "example.com:53");
        assert_eq!(parsed.payload, b"query");
    }

    #[test]
    fn udp_packet_round_trips_ipv4_target() {
        let packet = build_udp_packet("1.1.1.1:53", b"hi").unwrap();
        let parsed = parse_udp_packet(&packet).unwrap();
        assert_eq!(parsed.target, "1.1.1.1:53");
        assert_eq!(parsed.payload, b"hi");
    }

    #[test]
    fn rejects_malformed_udp_header() {
        // Non-zero RSV/FRAG bytes are not supported.
        let packet = [0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        assert!(parse_udp_packet(&packet).is_err());
    }

    #[test]
    fn maps_http_status_to_socks5_rep() {
        assert_eq!(
            rep_from_http_status(http::StatusCode::BAD_GATEWAY),
            REP_HOST_UNREACHABLE
        );
        assert_eq!(
            rep_from_http_status(http::StatusCode::UNAUTHORIZED),
            REP_NOT_ALLOWED
        );
        assert_eq!(
            rep_from_http_status(http::StatusCode::IM_A_TEAPOT),
            REP_GENERAL_FAILURE
        );
    }
}
