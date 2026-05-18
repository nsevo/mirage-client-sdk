//! Tunnel management for Mirage HTTP/3 CONNECT and CONNECT-UDP streams.

use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use h3::quic::BidiStream;
use http::{Method, Request, StatusCode};
use tokio::net::lookup_host;
use tokio::sync::Mutex;
use tokio::time::{sleep_until, timeout, Instant as TokioInstant};

use crate::udp::{encode_udp_frame, push_chunk, UdpFrameDecoder, NETWORK_HEADER, NETWORK_UDP};
use crate::{make_bearer, ClientConfig, Secret, ALPN};

// QUIC flow-control windows are *upper caps*, not pre-allocations: quinn only
// buffers in-flight (unread) data, so the actual memory usage tracks the
// runtime BDP. Sized per RFC 9000 §4.1 (`window ≥ BDP`) to cover the worst
// commercial BDP we expect (1 Gbps × 500 ms ≈ 62 MiB).
const STREAM_RECV_WINDOW: u32 = 64 * 1024 * 1024;
const CONN_RECV_WINDOW: u32 = 256 * 1024 * 1024;
const CONN_SEND_WINDOW: u64 = 256 * 1024 * 1024;
const KEEPALIVE: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_mins(1);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT: Duration = Duration::from_secs(8);
const H3_BUILD_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(8);
const BACKOFF_INITIAL: Duration = Duration::from_millis(100);
const BACKOFF_MAX: Duration = Duration::from_secs(5);
const BACKOFF_JITTER_DIVISOR: u32 = 5;

type H3SendRequest = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// HTTP/3 bidirectional stream carrying one tunneled TCP flow.
pub type H3Stream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

type H3SendStream = h3::client::RequestStream<
    <h3_quinn::BidiStream<Bytes> as BidiStream<Bytes>>::SendStream,
    Bytes,
>;
type H3RecvStream = h3::client::RequestStream<
    <h3_quinn::BidiStream<Bytes> as BidiStream<Bytes>>::RecvStream,
    Bytes,
>;

/// Result of opening a tunnel to a target. Transport failures are returned as
/// `Err`; a clean server rejection (non-2xx HTTP status) is returned as
/// `Ok(Open::Rejected(status))` so the caller can translate it into its local
/// protocol's error code instead of dropping the local connection.
pub enum Open<T> {
    /// Tunnel is established and ready for data.
    Connected(T),
    /// Server rejected the CONNECT request with this status code.
    Rejected(StatusCode),
}

/// One UDP target carried over a private authenticated HTTP/3 CONNECT stream.
pub struct UdpSession {
    send: Mutex<H3SendStream>,
    recv: Mutex<UdpRecv>,
}

struct UdpRecv {
    stream: H3RecvStream,
    decoder: UdpFrameDecoder,
}

impl UdpSession {
    fn new(stream: H3Stream) -> Self {
        let (send, recv) = stream.split();
        Self {
            send: Mutex::new(send),
            recv: Mutex::new(UdpRecv {
                stream: recv,
                decoder: UdpFrameDecoder::default(),
            }),
        }
    }

    /// Send one UDP datagram to this session's target.
    pub async fn send_datagram(&self, payload: &[u8]) -> Result<()> {
        let frame = encode_udp_frame(payload)?;
        self.send.lock().await.send_data(frame).await?;
        Ok(())
    }

    /// Receive the next UDP datagram from this session's target. Returns
    /// `Ok(None)` when the server closed the send half cleanly.
    pub async fn recv_datagram(&self) -> Result<Option<Bytes>> {
        let mut recv = self.recv.lock().await;
        loop {
            if let Some(packet) = recv.decoder.next_frame()? {
                return Ok(Some(packet));
            }
            let Some(chunk) = recv.stream.recv_data().await? else {
                return Ok(None);
            };
            push_chunk(&mut recv.decoder, chunk);
        }
    }
}

#[derive(Clone)]
struct CachedH3 {
    id: u64,
    conn: quinn::Connection,
    send: H3SendRequest,
}

#[derive(Default)]
struct Backoff {
    failures: u32,
    next_attempt: Option<Instant>,
}

/// Lazy, auto-reconnecting QUIC and HTTP/3 tunnel.
pub struct Tunnel {
    endpoint: quinn::Endpoint,
    server_addr_text: String,
    server_name: String,
    secret: Arc<Secret>,
    cached: Arc<Mutex<Option<CachedH3>>>,
    dial_lock: Mutex<()>,
    backoff: Mutex<Backoff>,
    next_conn_id: AtomicU64,
}

impl Tunnel {
    /// Build a tunnel using the SDK's default QUIC endpoint bound to
    /// `0.0.0.0:0`. Rejects `config.server.bind_interface`; VPN-mode
    /// callers must use [`Tunnel::with_endpoint`].
    pub fn new(config: &ClientConfig) -> Result<Self> {
        if let Some(name) = config.server.bind_interface.as_deref() {
            return Err(anyhow!(
                "bind_interface={name:?} requires Tunnel::with_endpoint (use mirage-vpn-core)",
            ));
        }
        let endpoint = build_default_endpoint(quic_client_config(config)?)?;
        Ok(Self::with_parts(config, endpoint))
    }

    /// Build a tunnel around a caller-provided QUIC endpoint. The endpoint
    /// must already have a client config installed.
    pub fn with_endpoint(config: &ClientConfig, endpoint: quinn::Endpoint) -> Result<Self> {
        Ok(Self::with_parts(config, endpoint))
    }

    /// Build the protocol-layer client config shared between default and
    /// caller-provided endpoints.
    pub fn client_config_from(config: &ClientConfig) -> Result<quinn::ClientConfig> {
        quic_client_config(config)
    }

    fn with_parts(config: &ClientConfig, endpoint: quinn::Endpoint) -> Self {
        Self {
            endpoint,
            server_addr_text: config.server.address.clone(),
            server_name: config.server.server_name.clone(),
            secret: Arc::new(config.server.secret.clone()),
            cached: Arc::new(Mutex::new(None)),
            dial_lock: Mutex::new(()),
            backoff: Mutex::new(Backoff::default()),
            next_conn_id: AtomicU64::new(1),
        }
    }

    /// Establish the underlying QUIC and HTTP/3 connection.
    pub async fn warmup(&self) -> Result<()> {
        self.get_or_dial().await?;
        Ok(())
    }

    /// Return the inner endpoint so owners can drive shutdown.
    pub fn endpoint(&self) -> quinn::Endpoint {
        self.endpoint.clone()
    }

    /// Issue an HTTP/3 CONNECT request to `target`, formatted as `host:port`.
    pub async fn open(&self, target: &str) -> Result<Open<H3Stream>> {
        self.open_with_network(target, None).await
    }

    /// Open a private UDP packet stream to `target` (`host:port`).
    ///
    /// The session multiplexes length-prefixed datagrams over an authenticated
    /// HTTP/3 CONNECT stream tagged with `x-mirage-network: udp`. The wire
    /// format is identical to the reality-next server's `udp_relay` framing.
    pub async fn open_udp(&self, target: &str) -> Result<Open<UdpSession>> {
        Ok(
            match self.open_with_network(target, Some(NETWORK_UDP)).await? {
                Open::Connected(stream) => Open::Connected(UdpSession::new(stream)),
                Open::Rejected(status) => Open::Rejected(status),
            },
        )
    }

    async fn open_with_network(
        &self,
        target: &str,
        network: Option<&str>,
    ) -> Result<Open<H3Stream>> {
        for attempt in 0..2 {
            let cached = self.get_or_dial().await?;
            let mut send = cached.send;
            let req = self.connect_request(target, network)?;
            let mut stream = match timeout(CONNECT_SEND_TIMEOUT, send.send_request(req)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    self.invalidate(cached.id).await;
                    if attempt == 0 {
                        tracing::debug!(conn_id = cached.id, "send_request failed: {err}");
                        continue;
                    }
                    return Err(anyhow!("send_request after redial: {err}"));
                }
                Err(_) => {
                    self.invalidate(cached.id).await;
                    if attempt == 0 {
                        tracing::debug!(conn_id = cached.id, "send_request timed out");
                        continue;
                    }
                    return Err(anyhow!("send_request timed out after redial"));
                }
            };

            let resp = match timeout(CONNECT_RESPONSE_TIMEOUT, stream.recv_response()).await {
                Ok(Ok(resp)) => resp,
                Ok(Err(err)) => {
                    self.invalidate(cached.id).await;
                    if attempt == 0 {
                        tracing::debug!(conn_id = cached.id, "recv_response failed: {err}");
                        continue;
                    }
                    return Err(anyhow!("recv_response after redial: {err}"));
                }
                Err(_) => {
                    self.invalidate(cached.id).await;
                    if attempt == 0 {
                        tracing::debug!(conn_id = cached.id, "recv_response timed out");
                        continue;
                    }
                    return Err(anyhow!("recv_response timed out after redial"));
                }
            };
            if !resp.status().is_success() {
                return Ok(Open::Rejected(resp.status()));
            }
            return Ok(Open::Connected(stream));
        }

        unreachable!("CONNECT retry loop always returns");
    }

    fn connect_request(&self, target: &str, network: Option<&str>) -> Result<Request<()>> {
        let token = make_bearer(&self.secret, now_secs());
        let mut builder = Request::builder()
            .method(Method::CONNECT)
            .uri(target)
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(network) = network {
            builder = builder.header(NETWORK_HEADER, network);
        }
        builder.body(()).context("build CONNECT request")
    }

    async fn get_or_dial(&self) -> Result<CachedH3> {
        if let Some(cached) = self.cached.lock().await.as_ref() {
            return Ok(cached.clone());
        }

        let _dial_guard = self.dial_lock.lock().await;
        if let Some(cached) = self.cached.lock().await.as_ref() {
            return Ok(cached.clone());
        }

        self.wait_for_backoff().await;

        let addr = match resolve(&self.server_addr_text).await {
            Ok(addr) => addr,
            Err(err) => {
                self.record_dial_failure().await;
                return Err(err);
            }
        };
        let conn = match self.dial(addr).await {
            Ok(conn) => conn,
            Err(err) => {
                self.record_dial_failure().await;
                return Err(err);
            }
        };
        tracing::info!("QUIC tunnel established to {addr}");

        let (mut h3_conn, send_request) = match timeout(
            H3_BUILD_TIMEOUT,
            h3::client::builder()
                .send_grease(true)
                .build(h3_quinn::Connection::new(conn.clone())),
        )
        .await
        {
            Ok(Ok(value)) => value,
            Ok(Err(err)) => {
                self.record_dial_failure().await;
                return Err(err).context("h3 client new");
            }
            Err(_) => {
                self.record_dial_failure().await;
                return Err(anyhow!("h3 client build timeout"));
            }
        };
        self.record_dial_success().await;

        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let cached = self.cached.clone();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
            let mut guard = cached.lock().await;
            if guard.as_ref().is_some_and(|current| current.id == id) {
                *guard = None;
                tracing::debug!(conn_id = id, "h3 connection closed; cache invalidated");
            } else {
                tracing::debug!(conn_id = id, "stale h3 connection closed");
            }
        });

        let cached_h3 = CachedH3 {
            id,
            conn,
            send: send_request.clone(),
        };
        *self.cached.lock().await = Some(cached_h3.clone());
        Ok(cached_h3)
    }

    async fn dial(&self, addr: SocketAddr) -> Result<quinn::Connection> {
        timeout(
            DIAL_TIMEOUT,
            self.endpoint
                .connect(addr, &self.server_name)
                .context("quinn endpoint connect")?,
        )
        .await
        .context("quic handshake timeout")?
        .context("quic handshake")
    }

    async fn invalidate(&self, id: u64) {
        let mut guard = self.cached.lock().await;
        let stale = guard
            .as_ref()
            .filter(|current| current.id == id)
            .map(|current| current.conn.clone());
        if stale.is_some() {
            *guard = None;
        }
        drop(guard);
        if let Some(conn) = stale {
            conn.close(0_u32.into(), b"redial");
        }
    }

    async fn wait_for_backoff(&self) {
        let next_attempt = self.backoff.lock().await.next_attempt;
        if let Some(next_attempt) = next_attempt {
            let now = Instant::now();
            if next_attempt > now {
                sleep_until(TokioInstant::from_std(next_attempt)).await;
            }
        }
    }

    async fn record_dial_success(&self) {
        *self.backoff.lock().await = Backoff::default();
    }

    async fn record_dial_failure(&self) {
        let mut backoff = self.backoff.lock().await;
        backoff.failures = backoff.failures.saturating_add(1);
        let base = scaled_backoff(backoff.failures);
        let jitter = jitter(base, self.next_conn_id.load(Ordering::Relaxed));
        backoff.next_attempt = Some(Instant::now() + jitter);
        tracing::debug!(
            failures = backoff.failures,
            backoff_ms = jitter.as_millis(),
            "dial failed; backing off"
        );
    }
}

/// Build the SDK's standard QUIC client config (transport tuning + crypto).
fn quic_client_config(config: &ClientConfig) -> Result<quinn::ClientConfig> {
    let mut tls = rustls_client_config(default_roots(config.server.ca_cert.as_deref())?)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .context("build quic client crypto")?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(0_u32.into())
        .stream_receive_window(STREAM_RECV_WINDOW.into())
        .receive_window(CONN_RECV_WINDOW.into())
        .send_window(CONN_SEND_WINDOW)
        .keep_alive_interval(Some(KEEPALIVE))
        .max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("idle timeout fits")))
        .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    client_config.transport_config(Arc::new(transport));
    Ok(client_config)
}

fn build_default_endpoint(client_config: quinn::ClientConfig) -> Result<quinn::Endpoint> {
    let mut endpoint =
        quinn::Endpoint::client("0.0.0.0:0".parse().expect("valid client bind address"))
            .context("bind quic client")?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

async fn resolve(host_port: &str) -> Result<SocketAddr> {
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        return Ok(addr);
    }
    timeout(RESOLVE_TIMEOUT, lookup_host(host_port))
        .await
        .with_context(|| format!("resolve {host_port} timeout"))?
        .with_context(|| format!("resolve {host_port}"))?
        .next()
        .ok_or_else(|| anyhow!("no addresses for {host_port}"))
}

fn rustls_client_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configure rustls protocol versions")
        .map(|builder| builder.with_root_certificates(roots).with_no_client_auth())
}

fn default_roots(extra_ca: Option<&str>) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in webpki_roots::TLS_SERVER_ROOTS {
        roots.roots.push(cert.clone());
    }
    if let Some(path) = extra_ca {
        let pem = std::fs::read(path).with_context(|| format!("read ca_cert {path}"))?;
        let mut reader = Cursor::new(pem);
        for cert in rustls_pemfile::certs(&mut reader) {
            roots
                .add(cert.context("parse ca_cert")?)
                .context("add ca_cert")?;
        }
    }
    Ok(roots)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before UNIX_EPOCH")
        .as_secs()
}

fn scaled_backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(8);
    BACKOFF_INITIAL.saturating_mul(1 << shift).min(BACKOFF_MAX)
}

fn jitter(base: Duration, seed: u64) -> Duration {
    let spread = base / BACKOFF_JITTER_DIVISOR;
    if spread.is_zero() {
        return base;
    }
    let spread_ms = u64::try_from(spread.as_millis()).unwrap_or(u64::MAX);
    // Deterministic splitmix-style spread keyed by connection id.
    let offset_ms = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) % (spread_ms + 1);
    if seed & 1 == 0 {
        base.saturating_add(Duration::from_millis(offset_ms))
    } else {
        base.saturating_sub(Duration::from_millis(offset_ms))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{jitter, scaled_backoff, BACKOFF_INITIAL, BACKOFF_MAX};

    #[test]
    fn scales_backoff_until_cap() {
        assert_eq!(scaled_backoff(1), BACKOFF_INITIAL);
        assert_eq!(scaled_backoff(100), BACKOFF_MAX);
    }

    #[test]
    fn jitter_stays_near_base() {
        let base = Duration::from_secs(1);
        let value = jitter(base, 1);
        assert!(value >= Duration::from_millis(800));
        assert!(value <= Duration::from_millis(1_200));
    }
}
