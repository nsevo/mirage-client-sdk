//! Minimal SOCKS5 server support.

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const VER: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const ATYP_V4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_V6: u8 = 0x04;

pub async fn handshake(sock: &mut TcpStream) -> Result<String> {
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
    if req[1] != CMD_CONNECT {
        reply(sock, 0x07).await?;
        bail!("unsupported SOCKS5 command {}", req[1]);
    }

    let host = match req[3] {
        ATYP_V4 => {
            let mut addr = [0_u8; 4];
            sock.read_exact(&mut addr).await?;
            std::net::Ipv4Addr::from(addr).to_string()
        }
        ATYP_V6 => {
            let mut addr = [0_u8; 16];
            sock.read_exact(&mut addr).await?;
            std::net::Ipv6Addr::from(addr).to_string()
        }
        ATYP_DOMAIN => {
            let mut len = [0_u8; 1];
            sock.read_exact(&mut len).await?;
            let mut name = vec![0_u8; usize::from(len[0])];
            sock.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| anyhow!("invalid domain name"))?
        }
        other => {
            reply(sock, 0x08).await?;
            bail!("unsupported SOCKS5 address type {other}");
        }
    };

    let mut port_buf = [0_u8; 2];
    sock.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    if host.contains(':') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

pub async fn reply_success(sock: &mut TcpStream) -> Result<()> {
    sock.write_all(&[VER, 0x00, 0x00, ATYP_V4, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}

async fn reply(sock: &mut TcpStream, code: u8) -> Result<()> {
    sock.write_all(&[VER, code, 0x00, ATYP_V4, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}
