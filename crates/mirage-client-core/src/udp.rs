//! Private UDP packet framing carried inside authenticated Mirage streams.
//!
//! Each H3 CONNECT stream that opted into UDP mode (via the
//! [`NETWORK_HEADER`] header) carries length-prefixed datagrams. The exact
//! framing is shared with `reality-next`'s `mirage-core::udp` so server and
//! SDK speak the same wire format byte for byte.

use bytes::{Buf, Bytes, BytesMut};
use thiserror::Error;

/// HTTP header that selects Mirage's private UDP stream mode on a CONNECT.
pub const NETWORK_HEADER: &str = "x-mirage-network";

/// Value carried by [`NETWORK_HEADER`] for UDP packet streams.
pub const NETWORK_UDP: &str = "udp";

/// Largest UDP payload that can be carried by one IPv4 datagram.
pub const MAX_UDP_PAYLOAD: usize = 65_507;

const LEN_SIZE: usize = 2;

/// Errors returned while encoding or decoding private UDP frames.
#[derive(Debug, Error)]
pub enum UdpFrameError {
    /// The datagram is too large for Mirage's length-prefixed UDP frame.
    #[error("udp payload too large: {actual} > {max}")]
    PayloadTooLarge {
        /// Payload size supplied by the caller.
        actual: usize,
        /// Maximum accepted payload size.
        max: usize,
    },
    /// The peer advertised a frame length larger than Mirage accepts.
    #[error("udp frame too large: {actual} > {max}")]
    FrameTooLarge {
        /// Frame size advertised by the peer.
        actual: usize,
        /// Maximum accepted frame size.
        max: usize,
    },
}

/// Encode one UDP datagram as `[u16 payload_len][payload]`.
pub fn encode_udp_frame(payload: &[u8]) -> Result<Bytes, UdpFrameError> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(UdpFrameError::PayloadTooLarge {
            actual: payload.len(),
            max: MAX_UDP_PAYLOAD,
        });
    }

    let len = u16::try_from(payload.len()).expect("MAX_UDP_PAYLOAD fits in u16");
    let mut out = Vec::with_capacity(LEN_SIZE + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(Bytes::from(out))
}

/// Incremental decoder for UDP frames carried over an ordered H3 stream.
#[derive(Default)]
pub struct UdpFrameDecoder {
    buf: BytesMut,
}

impl UdpFrameDecoder {
    /// Append bytes from an H3 data chunk.
    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Return the next complete datagram, if one is buffered.
    pub fn next_frame(&mut self) -> Result<Option<Bytes>, UdpFrameError> {
        if self.buf.len() < LEN_SIZE {
            return Ok(None);
        }

        let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if len > MAX_UDP_PAYLOAD {
            return Err(UdpFrameError::FrameTooLarge {
                actual: len,
                max: MAX_UDP_PAYLOAD,
            });
        }
        if self.buf.len() < LEN_SIZE + len {
            return Ok(None);
        }

        self.buf.advance(LEN_SIZE);
        Ok(Some(self.buf.split_to(len).freeze()))
    }
}

/// Forward an H3 data chunk into a [`UdpFrameDecoder`] without an
/// intermediate copy. `h3_quinn` already delivers contiguous `Bytes`, so in
/// practice this loop runs once per chunk.
pub fn push_chunk(decoder: &mut UdpFrameDecoder, mut chunk: impl Buf) {
    while chunk.has_remaining() {
        let part = chunk.chunk();
        decoder.push(part);
        let n = part.len();
        chunk.advance(n);
    }
}

#[cfg(test)]
mod tests {
    use super::{encode_udp_frame, UdpFrameDecoder, UdpFrameError, MAX_UDP_PAYLOAD};

    #[test]
    fn round_trips_split_frames() {
        let frame = encode_udp_frame(b"hello").expect("valid frame");
        let mut decoder = UdpFrameDecoder::default();
        decoder.push(&frame[..3]);
        assert!(decoder
            .next_frame()
            .expect("partial frame is valid")
            .is_none());
        decoder.push(&frame[3..]);
        assert_eq!(
            decoder
                .next_frame()
                .expect("complete frame is valid")
                .expect("frame is ready"),
            &b"hello"[..]
        );
    }

    #[test]
    fn rejects_oversized_payloads() {
        let payload = vec![0u8; MAX_UDP_PAYLOAD + 1];
        assert!(matches!(
            encode_udp_frame(&payload),
            Err(UdpFrameError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_oversized_advertised_lengths() {
        // u16::MAX (65535) is strictly greater than MAX_UDP_PAYLOAD (65507),
        // so the decoder must reject without waiting for more bytes.
        let mut decoder = UdpFrameDecoder::default();
        decoder.push(&[0xffu8, 0xffu8]);
        assert!(matches!(
            decoder.next_frame(),
            Err(UdpFrameError::FrameTooLarge { .. })
        ));
    }
}
