//! Minimal RFC 6455 WebSocket framing for the control channel
//! (server-side / test role).
//!
//! Production clients no longer use this module: the connection
//! loop's client handshake and framing are tungstenite
//! (`conn::tungstenite`, over plain TCP for `ws://` or the
//! `tokio-rustls` stream from `proxy_dial::WssControlDialer` for
//! `wss://`). This hand-rolled implementation is retained because
//! loopback test fakes use it as the panel (server) side, and the
//! interop tests also drive its client handshake against a
//! tungstenite server — it is not dead code, but it is not on any
//! production client path. It implements the subset the control
//! channel uses, over tokio `AsyncRead`/`AsyncWrite` directly:
//! - HTTP Upgrade handshake (client and server forms) with
//!   `Sec-WebSocket-Accept` verification (SHA-1, RFC 6455 §1.3);
//! - binary messages only (control envelopes are never text),
//!   client frames masked, server frames unmasked;
//! - fragmentation reassembly, ping → pong, close → disconnect;
//! - bounded header/message sizes (fail closed, no unbounded
//!   allocation from wire lengths).
//!
//! Correctness anchors: SHA-1 test vectors and the RFC 6455 §1.3
//! accept-key vector are asserted in `conn_test.rs`; frame
//! encode/decode round-trips against golden bytes there too.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::proxy_dial::{BoxedControlStream, Endpoint, base64_encode};

use super::ConnError;

pub use super::sha1::sha1_digest;
/// Cap on handshake header blocks (either direction).
pub const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

/// A framed WebSocket connection over a dialed stream.
pub struct WsConnection {
    stream: BoxedControlStream,
    role: Role,
    inbox: Vec<u8>,
    fragment: Vec<u8>,
    max_message: usize,
}

impl WsConnection {
    fn new(stream: BoxedControlStream, role: Role, inbox: Vec<u8>, max_message: usize) -> Self {
        Self {
            stream,
            role,
            inbox,
            fragment: Vec::new(),
            max_message,
        }
    }

    /// Client handshake: send the upgrade request for `endpoint`
    /// and verify the server's `Sec-WebSocket-Accept`.
    pub async fn client_handshake(
        stream: BoxedControlStream,
        endpoint: &Endpoint,
        max_message: usize,
    ) -> Result<Self, ConnError> {
        let key_bytes: [u8; 16] = *Uuid::new_v4().as_bytes();
        let key = base64_encode(&key_bytes);
        let authority = if endpoint.host.contains(':') {
            format!("[{}]:{}", endpoint.host, endpoint.port)
        } else {
            format!("{}:{}", endpoint.host, endpoint.port)
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            endpoint.path
        );
        let mut stream = stream;
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|_| ConnError::Transport)?;
        let (headers, leftover) = read_header_block(&mut stream).await?;
        let expected = accept_key_for(&key);
        let status_line = headers.lines().next().unwrap_or_default();
        if !status_line.contains(" 101 ")
            || header_value(&headers, "sec-websocket-accept").as_deref() != Some(expected.as_str())
        {
            return Err(ConnError::Transport);
        }
        Ok(Self::new(stream, Role::Client, leftover, max_message))
    }

    /// Server handshake (loopback fakes/tests): read the upgrade
    /// request, answer `101` with the matching accept key.
    pub async fn server_handshake(
        stream: BoxedControlStream,
        max_message: usize,
    ) -> Result<Self, ConnError> {
        let mut stream = stream;
        let (headers, leftover) = read_header_block(&mut stream).await?;
        let key = header_value(&headers, "sec-websocket-key").ok_or(ConnError::Transport)?;
        let accept = accept_key_for(key.trim());
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream
            .write_all(response.as_bytes())
            .await
            .map_err(|_| ConnError::Transport)?;
        Ok(Self::new(stream, Role::Server, leftover, max_message))
    }

    /// Send one binary message (single FIN frame).
    pub async fn send_message(&mut self, payload: &[u8]) -> Result<(), ConnError> {
        if payload.len() > self.max_message {
            return Err(ConnError::Transport);
        }
        let frame = encode_frame(0x2, payload, self.role == Role::Client);
        self.stream
            .write_all(&frame)
            .await
            .map_err(|_| ConnError::Transport)
    }

    /// Receive the next complete binary message, reassembling
    /// fragments and answering pings. `Err` on close/EOF/protocol
    /// violation (the caller reconnects).
    pub async fn recv_message(&mut self) -> Result<Vec<u8>, ConnError> {
        loop {
            let (fin, opcode, payload) = self.read_frame().await?;
            match opcode {
                0x0 | 0x2 => {
                    if opcode == 0x2 && !self.fragment.is_empty() {
                        return Err(ConnError::Transport);
                    }
                    if self.fragment.len() + payload.len() > self.max_message {
                        return Err(ConnError::Transport);
                    }
                    self.fragment.extend_from_slice(&payload);
                    if fin {
                        return Ok(std::mem::take(&mut self.fragment));
                    }
                }
                0x9 => {
                    let pong = encode_frame(0xA, &payload, self.role == Role::Client);
                    self.stream
                        .write_all(&pong)
                        .await
                        .map_err(|_| ConnError::Transport)?;
                }
                0xA => {}
                _ => return Err(ConnError::Transport),
            }
        }
    }

    async fn read_frame(&mut self) -> Result<(bool, u8, Vec<u8>), ConnError> {
        let head = self.read_exact_vec(2).await?;
        let fin = head[0] & 0x80 != 0;
        let opcode = head[0] & 0x0f;
        let masked = head[1] & 0x80 != 0;
        let len7 = u64::from(head[1] & 0x7f);
        let payload_len = match len7 {
            126 => u64::from(u16::from_be_bytes(
                self.read_exact_vec(2)
                    .await?
                    .as_slice()
                    .try_into()
                    .map_err(|_| ConnError::Transport)?,
            )),
            127 => u64::from_be_bytes(
                self.read_exact_vec(8)
                    .await?
                    .as_slice()
                    .try_into()
                    .map_err(|_| ConnError::Transport)?,
            ),
            n => n,
        };
        if payload_len > self.max_message as u64 {
            return Err(ConnError::Transport);
        }
        // RFC 6455 §5.1/§5.3: servers MUST NOT mask, clients MUST
        // mask — enforced per role in both directions (finding 7).
        let mask_ok = matches!(
            (self.role, masked),
            (Role::Client, false) | (Role::Server, true)
        );
        if !mask_ok {
            return Err(ConnError::Transport);
        }
        // RFC 6455 §5.5: control frames MUST NOT be fragmented and
        // MUST NOT carry more than 125 bytes of payload.
        if opcode >= 0x8 && (!fin || payload_len > 125) {
            return Err(ConnError::Transport);
        }
        let mask_key: Option<[u8; 4]> = if masked {
            let raw = self.read_exact_vec(4).await?;
            Some(
                raw.as_slice()
                    .try_into()
                    .map_err(|_| ConnError::Transport)?,
            )
        } else {
            None
        };
        let payload_len_usize = usize::try_from(payload_len).map_err(|_| ConnError::Transport)?;
        let mut payload = self.read_exact_vec(payload_len_usize).await?;
        if let Some(mask) = mask_key {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i % 4];
            }
        }
        Ok((fin, opcode, payload))
    }

    async fn read_exact_vec(&mut self, count: usize) -> Result<Vec<u8>, ConnError> {
        while self.inbox.len() < count {
            let mut chunk = [0_u8; 8192];
            let read = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|_| ConnError::Transport)?;
            if read == 0 {
                return Err(ConnError::Transport);
            }
            self.inbox.extend_from_slice(&chunk[..read]);
        }
        Ok(self.inbox.drain(..count).collect())
    }
}

/// Encode one FIN frame. Clients mask with a fresh random mask.
#[must_use]
pub fn encode_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mask_key = mask.then(|| {
        let bytes = *Uuid::new_v4().as_bytes();
        [bytes[0], bytes[1], bytes[2], bytes[3]]
    });
    encode_frame_masked(opcode, payload, mask_key)
}

/// [`encode_frame`] with an explicit mask (golden-vector tests).
#[must_use]
pub fn encode_frame_masked(opcode: u8, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0 };
    let len = payload.len();
    if let Ok(short) = u8::try_from(len)
        && short < 0x7e
    {
        out.push(mask_bit | short);
    } else if let Ok(medium) = u16::try_from(len) {
        out.push(mask_bit | 0x7e);
        out.extend_from_slice(&medium.to_be_bytes());
    } else {
        out.push(mask_bit | 0x7f);
        out.extend_from_slice(&u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes());
    }
    if let Some(mask) = mask_key {
        out.extend_from_slice(&mask);
        for (i, byte) in payload.iter().enumerate() {
            out.push(byte ^ mask[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

async fn read_header_block(
    stream: &mut BoxedControlStream,
) -> Result<(String, Vec<u8>), ConnError> {
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        if let Some(end) = find_subsequence(&buffer, b"\r\n\r\n") {
            let header_len = end + 4;
            let leftover = buffer.split_off(header_len);
            let text = String::from_utf8_lossy(&buffer).into_owned();
            return Ok((text, leftover));
        }
        if buffer.len() > MAX_HANDSHAKE_BYTES {
            return Err(ConnError::Transport);
        }
        let mut chunk = [0_u8; 4096];
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| ConnError::Transport)?;
        if read == 0 {
            return Err(ConnError::Transport);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn header_value(headers: &str, lower_name: &str) -> Option<String> {
    for line in headers.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case(lower_name)
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

/// `Sec-WebSocket-Accept` for a client key (RFC 6455 §1.3).
#[must_use]
pub fn accept_key_for(key: &str) -> String {
    let mut input = String::with_capacity(key.len() + 36);
    input.push_str(key);
    input.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1_digest(input.as_bytes()))
}
