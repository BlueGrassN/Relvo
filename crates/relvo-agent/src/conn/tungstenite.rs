//! Production WebSocket client framing over `tokio-tungstenite`.
//!
//! The connection loop calls `client_async_with_config` on a stream
//! supplied by the caller (plain TCP for `ws://` or `tokio-rustls` for
//! `wss://`). Binary messages carry prost-encoded `ControlEnvelope`
//! values. Tungstenite reassembles fragments and handles ping, pong,
//! and close frames. This adapter exposes the same `send_message` and
//! `recv_message` interface as `conn::ws::WsConnection` so the two
//! implementations can share session handling.
//! Message sizes are bounded by `max_message` on both directions
//! (tungstenite config + explicit send/recv checks).
//!
//! The hand-rolled `conn::ws` framing remains for server-side
//! loopback fakes in tests; production clients never use it.

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::client_async_with_config;
use tokio_tungstenite::tungstenite::{Message, protocol::WebSocketConfig};

use crate::proxy_dial::{BoxedControlStream, Endpoint};

use super::ConnError;

/// A tungstenite-backed client WebSocket connection over a dialed
/// (plain or TLS) byte stream.
pub struct TungsteniteConnection {
    inner: WebSocketStream<BoxedControlStream>,
    max_message: usize,
}

impl TungsteniteConnection {
    /// Client handshake against `endpoint`'s URL over `stream`:
    /// sends the HTTP Upgrade request and verifies the server's
    /// `Sec-WebSocket-Accept`, bounded by `max_message`.
    pub async fn client_handshake(
        stream: BoxedControlStream,
        endpoint: &Endpoint,
        max_message: usize,
    ) -> Result<Self, ConnError> {
        let config = WebSocketConfig::default()
            .read_buffer_size(8 * 1024)
            .write_buffer_size(0)
            .max_message_size(Some(max_message))
            .max_frame_size(Some(max_message));
        let (inner, _response) =
            client_async_with_config(endpoint.url.as_str(), stream, Some(config))
                .await
                .map_err(|_| ConnError::Transport)?;
        Ok(Self { inner, max_message })
    }

    /// Send one binary message (one tungstenite `Binary` frame set).
    pub async fn send_message(&mut self, payload: &[u8]) -> Result<(), ConnError> {
        if payload.len() > self.max_message {
            return Err(ConnError::Transport);
        }
        self.inner
            .send(Message::Binary(payload.to_vec().into()))
            .await
            .map_err(|_| ConnError::Transport)
    }

    /// Receive the next binary message. Pings are answered with
    /// pongs (tungstenite also auto-pongs internally; an explicit
    /// pong is protocol-harmless), pongs are skipped, and
    /// text/close/EOF/errors end the session so the caller
    /// reconnects.
    pub async fn recv_message(&mut self) -> Result<Vec<u8>, ConnError> {
        loop {
            match self.inner.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    if bytes.len() > self.max_message {
                        return Err(ConnError::Transport);
                    }
                    return Ok(bytes.to_vec());
                }
                Some(Ok(Message::Ping(payload))) => {
                    self.inner
                        .send(Message::Pong(payload))
                        .await
                        .map_err(|_| ConnError::Transport)?;
                }
                Some(Ok(Message::Pong(_))) => {}
                _ => return Err(ConnError::Transport),
            }
        }
    }
}
