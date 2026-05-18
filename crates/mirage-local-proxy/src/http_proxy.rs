//! Minimal HTTP proxy support for CONNECT requests.

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_REQUEST: usize = 8 * 1024;

pub async fn handshake(sock: &mut TcpStream) -> Result<String> {
    let mut buf = vec![0_u8; MAX_REQUEST];
    let mut len = 0;
    loop {
        let n = sock.read(&mut buf[len..]).await?;
        if n == 0 {
            bail!("client closed before HTTP request");
        }
        len += n;
        if buf[..len].windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if len == buf.len() {
            bail!("http header too large");
        }
    }

    let text = std::str::from_utf8(&buf[..len]).map_err(|_| anyhow!("non-utf8 http request"))?;
    let first = text
        .lines()
        .next()
        .ok_or_else(|| anyhow!("empty request"))?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or_else(|| anyhow!("no method"))?;
    let target = parts.next().ok_or_else(|| anyhow!("no target"))?.to_owned();

    if !method.eq_ignore_ascii_case("CONNECT") {
        sock.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await?;
        bail!("only CONNECT supported, got {method}");
    }

    Ok(target)
}

pub async fn reply_success(sock: &mut TcpStream) -> Result<()> {
    sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    Ok(())
}

/// Mirror an upstream rejection status back to the local HTTP proxy client.
/// Falls back to `502 Bad Gateway`'s reason phrase for codes that lack a
/// canonical reason string in the `http` crate.
pub async fn reply_status(sock: &mut TcpStream, status: http::StatusCode) -> Result<()> {
    let reason = status.canonical_reason().unwrap_or("Bad Gateway");
    let code = status.as_u16();
    let line =
        format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    sock.write_all(line.as_bytes()).await?;
    Ok(())
}
