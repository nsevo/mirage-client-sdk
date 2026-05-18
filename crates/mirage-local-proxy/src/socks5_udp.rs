//! Server side of a SOCKS5 UDP ASSOCIATE association.
//!
//! Each control TCP connection owns a single UDP relay socket. Incoming
//! datagrams are forwarded to the Mirage tunnel as private UDP sessions
//! (one per target authority); responses are sent back to the most recent
//! source port observed for the same SOCKS5 peer IP.
//!
//! Lifetime rules (RFC 1928 §6, §7):
//! - The UDP relay lives exactly as long as its control TCP connection.
//!   Closing the TCP socket tears down all per-target UDP sessions.
//! - Datagrams from a peer IP other than the control connection's peer IP
//!   are dropped silently (defence in depth on top of OS routing).
//! - Per-target sessions are dropped automatically when their inner tunnel
//!   stream ends, so the next datagram opens a fresh one.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result};
use mirage_client_core::{ClientManager, Open, UdpSession};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;

use crate::socks5;

const UDP_RECV_BUF: usize = 65_535;

type SessionMap = Arc<Mutex<HashMap<String, Arc<UdpSession>>>>;
type PeerState = Arc<Mutex<Option<SocketAddr>>>;

/// Run one SOCKS5 UDP ASSOCIATE session until the control TCP closes.
pub async fn run(mut control: TcpStream, manager: Arc<ClientManager>) -> Result<()> {
    let control_peer_ip = control.peer_addr()?.ip();
    let local_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(local_ip, 0))
            .await
            .context("bind SOCKS5 UDP relay")?,
    );
    socks5::reply_udp_associate(&mut control, udp.local_addr()?).await?;

    let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
    let peer_state: PeerState = Arc::new(Mutex::new(None));
    let mut buf = vec![0_u8; UDP_RECV_BUF];

    loop {
        tokio::select! {
            result = control.readable() => {
                result?;
                let mut byte = [0_u8; 1];
                match control.try_read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(err) => return Err(err.into()),
                }
            }
            received = udp.recv_from(&mut buf) => {
                let (n, peer) = match received {
                    Ok(r) => r,
                    Err(err) => {
                        // Transient errors (e.g. ECONNREFUSED from ICMP) must
                        // not tear down the whole UDP association.
                        tracing::debug!("SOCKS5 UDP recv error: {err}");
                        continue;
                    }
                };
                if peer.ip() != control_peer_ip {
                    tracing::debug!(
                        "SOCKS5 UDP datagram from unauthorized peer {peer} (expected ip={control_peer_ip})"
                    );
                    continue;
                }
                let packet = match socks5::parse_udp_packet(&buf[..n]) {
                    Ok(packet) => packet,
                    Err(err) => {
                        tracing::debug!("SOCKS5 UDP packet rejected: {err}");
                        continue;
                    }
                };
                *peer_state.lock().await = Some(peer);
                let session = match udp_session(
                    &manager,
                    &sessions,
                    &packet.target,
                    udp.clone(),
                    peer_state.clone(),
                )
                .await
                {
                    Ok(session) => session,
                    Err(err) => {
                        tracing::debug!(
                            "open UDP session to {} failed: {err:#}",
                            packet.target
                        );
                        continue;
                    }
                };
                if let Err(err) = session.send_datagram(&packet.payload).await {
                    tracing::debug!("UDP tunnel send to {} failed: {err:#}", packet.target);
                    // The underlying H3 stream is gone; drop the cached
                    // session so the next datagram opens a fresh one.
                    sessions.lock().await.remove(&packet.target);
                }
            }
        }
    }
    Ok(())
}

async fn udp_session(
    manager: &Arc<ClientManager>,
    sessions: &SessionMap,
    target: &str,
    udp: Arc<UdpSocket>,
    peer_state: PeerState,
) -> Result<Arc<UdpSession>> {
    {
        let guard = sessions.lock().await;
        if let Some(session) = guard.get(target) {
            return Ok(session.clone());
        }
    }

    let session = match manager.open_udp(target).await? {
        Open::Connected(session) => Arc::new(session),
        Open::Rejected(status) => {
            anyhow::bail!("UDP tunnel rejected for {target}: status {status}")
        }
    };
    sessions
        .lock()
        .await
        .insert(target.to_owned(), session.clone());
    spawn_udp_responses(
        target.to_owned(),
        session.clone(),
        udp,
        peer_state,
        sessions.clone(),
    );
    Ok(session)
}

fn spawn_udp_responses(
    target: String,
    session: Arc<UdpSession>,
    udp: Arc<UdpSocket>,
    peer_state: PeerState,
    sessions: SessionMap,
) {
    tokio::spawn(async move {
        loop {
            let packet = match session.recv_datagram().await {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                Err(err) => {
                    tracing::debug!("UDP tunnel recv from {target} failed: {err:#}");
                    break;
                }
            };
            let response = match socks5::build_udp_packet(&target, &packet) {
                Ok(response) => response,
                Err(err) => {
                    tracing::debug!("SOCKS5 UDP response encode failed: {err}");
                    break;
                }
            };
            // Always send to the latest known SOCKS5 peer so clients that
            // move their source port between datagrams still receive replies.
            let current_peer = *peer_state.lock().await;
            let Some(peer) = current_peer else { continue };
            if udp.send_to(&response, peer).await.is_err() {
                break;
            }
        }
        // Stream finished or errored; drop the cached session so the next
        // datagram to this target re-opens a fresh tunnel instead of writing
        // into a half-closed stream.
        sessions.lock().await.remove(&target);
    });
}
