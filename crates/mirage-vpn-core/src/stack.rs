//! IP-stack driver bridging the TUN device to the Mirage dialer.

use std::sync::Arc;
use std::time::Duration;

use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream};
use mirage_client_core::{Open, VpnConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tun::AsyncDevice;

use crate::dialer::MirageDialer;
use crate::dns::FakeIpResolver;
use crate::error::{VpnError, VpnResult};

const DNS_PORT: u16 = 53;
const UDP_IDLE: Duration = Duration::from_mins(1);
const UDP_BUFFER: usize = 65_535;
const TCP_BUFFER: usize = 64 * 1024;
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Running stack. Drop to cancel; `shutdown().await` to drain.
pub struct StackDriver {
    cancel: CancellationToken,
    handle: Option<JoinHandle<()>>,
}

impl StackDriver {
    pub fn start<D: MirageDialer + Clone + 'static>(
        device: AsyncDevice,
        dialer: D,
        resolver: Arc<FakeIpResolver<D>>,
        config: &VpnConfig,
    ) -> VpnResult<Self> {
        let mut stack_config = IpStackConfig::default();
        stack_config
            .mtu(config.mtu)
            .map_err(|err| VpnError::Runtime(anyhow::anyhow!(err)))?;
        stack_config.udp_timeout(UDP_IDLE);
        let stack = IpStack::new(stack_config, device);

        let cancel = CancellationToken::new();
        let handle = tokio::spawn(run(stack, dialer, resolver, cancel.clone()));

        Ok(Self {
            cancel,
            handle: Some(handle),
        })
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(handle) = self.handle.take() {
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, handle).await;
        }
    }
}

impl Drop for StackDriver {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn run<D: MirageDialer + Clone + 'static>(
    mut stack: IpStack,
    dialer: D,
    resolver: Arc<FakeIpResolver<D>>,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            accepted = stack.accept() => match accepted {
                Ok(IpStackStream::Tcp(tcp)) => {
                    tracing::debug!("tcp flow {} -> {}", tcp.local_addr(), tcp.peer_addr());
                    spawn_tcp(tcp, dialer.clone(), resolver.clone(), cancel.clone());
                }
                Ok(IpStackStream::Udp(udp)) => {
                    tracing::debug!("udp flow {} -> {}", udp.local_addr(), udp.peer_addr());
                    if udp.peer_addr().port() == DNS_PORT {
                        spawn_dns(udp, resolver.clone(), cancel.clone());
                    } else {
                        spawn_udp(udp, dialer.clone(), resolver.clone(), cancel.clone());
                    }
                }
                Ok(IpStackStream::UnknownTransport(_) | IpStackStream::UnknownNetwork(_)) => {}
                Err(err) => {
                    tracing::warn!("ipstack accept error: {err}");
                    return;
                }
            }
        }
    }
}

fn spawn_tcp<D: MirageDialer + Clone + 'static>(
    mut tcp: IpStackTcpStream,
    dialer: D,
    resolver: Arc<FakeIpResolver<D>>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let dst = tcp.peer_addr();
        let target = resolver.resolve_target(dst);
        let open = tokio::select! {
            () = cancel.cancelled() => {
                let _ = tcp.shutdown().await;
                return;
            }
            result = dialer.open_tcp(&target) => result,
        };
        let stream = match open {
            Ok(Open::Connected(stream)) => stream,
            Ok(Open::Rejected(status)) => {
                tracing::debug!("tcp tunnel rejected {target}: {status}");
                let _ = tcp.shutdown().await;
                return;
            }
            Err(err) => {
                tracing::debug!("tcp tunnel dial error {target}: {err:#}");
                let _ = tcp.shutdown().await;
                return;
            }
        };
        tokio::select! {
            () = cancel.cancelled() => {}
            () = bridge_tcp(tcp, stream) => {}
        }
    });
}

async fn bridge_tcp(mut tun: IpStackTcpStream, h3: mirage_client_core::H3Stream) {
    let (mut h3_send, mut h3_recv) = h3.split();
    let (mut tun_read, mut tun_write) = tokio::io::split(&mut tun);

    let upstream = async {
        let mut buf = vec![0u8; TCP_BUFFER];
        while let Ok(n) = tun_read.read(&mut buf).await {
            if n == 0 {
                break;
            }
            let bytes = bytes::Bytes::copy_from_slice(&buf[..n]);
            if h3_send.send_data(bytes).await.is_err() {
                break;
            }
        }
        let _ = h3_send.finish().await;
    };

    let downstream = async {
        while let Ok(Some(mut chunk)) = h3_recv.recv_data().await {
            use bytes::Buf;
            while chunk.has_remaining() {
                let part = chunk.chunk();
                if tun_write.write_all(part).await.is_err() {
                    return;
                }
                let advanced = part.len();
                chunk.advance(advanced);
            }
        }
    };

    tokio::join!(upstream, downstream);
    let _ = tun.shutdown().await;
}

fn spawn_udp<D: MirageDialer + Clone + 'static>(
    udp: IpStackUdpStream,
    dialer: D,
    resolver: Arc<FakeIpResolver<D>>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let dst = udp.peer_addr();
        let target = resolver.resolve_target(dst);
        let open = tokio::select! {
            () = cancel.cancelled() => return,
            result = dialer.open_udp(&target) => result,
        };
        let session = match open {
            Ok(Open::Connected(session)) => Arc::new(session),
            Ok(Open::Rejected(status)) => {
                tracing::debug!("udp tunnel rejected {target}: {status}");
                return;
            }
            Err(err) => {
                tracing::debug!("udp tunnel dial error {target}: {err:#}");
                return;
            }
        };
        tokio::select! {
            () = cancel.cancelled() => {}
            () = bridge_udp(udp, session) => {}
        }
    });
}

async fn bridge_udp(mut udp: IpStackUdpStream, session: Arc<mirage_client_core::UdpSession>) {
    let (mut udp_read, mut udp_write) = tokio::io::split(&mut udp);
    let send_session = session.clone();

    let upstream = async move {
        let mut buf = vec![0u8; UDP_BUFFER];
        while let Ok(n) = udp_read.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if send_session.send_datagram(&buf[..n]).await.is_err() {
                break;
            }
        }
    };

    let recv_session = session;
    let downstream = async move {
        while let Ok(Some(bytes)) = recv_session.recv_datagram().await {
            if udp_write.write_all(&bytes).await.is_err() {
                return;
            }
        }
    };

    tokio::join!(upstream, downstream);
    let _ = udp.shutdown().await;
}

fn spawn_dns<D: MirageDialer + Clone + 'static>(
    udp: IpStackUdpStream,
    resolver: Arc<FakeIpResolver<D>>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(udp);
        let mut buf = vec![0u8; UDP_BUFFER];
        loop {
            let n = tokio::select! {
                () = cancel.cancelled() => return,
                result = read.read(&mut buf) => match result {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                },
            };
            let response = tokio::select! {
                () = cancel.cancelled() => return,
                result = resolver.handle_query(&buf[..n]) => match result {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        tracing::debug!("dns handle error: {err}");
                        continue;
                    }
                },
            };
            if write.write_all(&response).await.is_err() {
                return;
            }
        }
    });
}
