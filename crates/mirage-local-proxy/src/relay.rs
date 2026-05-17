//! Bidirectional relay between a local TCP socket and an HTTP/3 stream.

use bytes::{Buf, BytesMut};
use mirage_client_core::H3Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const RELAY_BUF: usize = 64 * 1024;

pub async fn run(tcp: TcpStream, stream: H3Stream) {
    if let Err(err) = tcp.set_nodelay(true) {
        tracing::debug!("set TCP_NODELAY failed: {err}");
    }

    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let (mut send_h3, mut recv_h3) = stream.split();

    let up = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(RELAY_BUF);
        loop {
            buf.reserve(RELAY_BUF);
            match tcp_read.read_buf(&mut buf).await {
                Ok(0) => break,
                Ok(_) => {
                    let chunk = buf.split().freeze();
                    if send_h3.send_data(chunk).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    tracing::debug!("read from local TCP failed: {err}");
                    break;
                }
            }
        }
        if let Err(err) = send_h3.finish().await {
            tracing::debug!("finish H3 send stream failed: {err}");
        }
    });

    let down = tokio::spawn(async move {
        loop {
            match recv_h3.recv_data().await {
                Ok(Some(mut buf)) => {
                    while buf.has_remaining() {
                        let chunk = buf.chunk();
                        if let Err(err) = tcp_write.write_all(chunk).await {
                            tracing::debug!("write to local TCP failed: {err}");
                            return;
                        }
                        let len = chunk.len();
                        buf.advance(len);
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    tracing::debug!("receive H3 data failed: {err}");
                    break;
                }
            }
        }
        if let Err(err) = tcp_write.shutdown().await {
            tracing::debug!("shutdown local TCP write half failed: {err}");
        }
    });

    let _ = tokio::join!(up, down);
}
