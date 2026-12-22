//! Axum WebSocket adapter for the agent control plane.
//!
//! The caller selects the WebSocket path and mounts the handler as
//! [`agent_ws_router`] (standalone `Router` carrying
//! `Extension<Arc<Hub>>`) or directly in an `AppState` router with
//! an `Extension(hub)` layer.
//!
//! Transport seam: the socket is split into a reader task feeding
//! the bounded inbound channel and the session core's outbound
//! channel drained by a writer task. Session logic itself lives in
//! `session.rs` and never touches axum types.
//!
//! Resource bounds: message/frame sizes are capped at
//! `HubLimits.max_message_size` (default 8 MiB, the agent's
//! `DEFAULT_MAX_FRAME_BYTES`), and a [`ConnPermit`] enforces
//! global + pre-auth connection caps before upgrade. The reader
//! task is aborted when the writer/session ends, so a
//! non-cooperative pre-auth peer cannot pin a task forever.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Extension;
use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use relvo_proto::v1::ControlEnvelope;
use tokio::sync::mpsc;

mod traffic;

use super::Hub;
use crate::services::ca::control::ControlPeer;

/// One private listener serves IPv4 literals, IPv6 and dual-stack DNS.
pub fn bind_dual_control_listener(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    use relvo_core::sockopt::{SocketOptions, bind_tcp_listener};
    let address = std::net::SocketAddr::from(([0_u16; 8], port));
    let options = SocketOptions {
        ipv6_only: false,
        ..SocketOptions::default()
    };
    tokio::net::TcpListener::from_std(bind_tcp_listener(address, &options)?)
}

pub fn bind_control_listener(
    addr: std::net::SocketAddr,
) -> std::io::Result<tokio::net::TcpListener> {
    use relvo_core::sockopt::{SocketOptions, bind_tcp_listener};
    tokio::net::TcpListener::from_std(bind_tcp_listener(addr, &SocketOptions::default())?)
}
use crate::error::{ApiError, ErrorCode};

/// RAII WS connection permit: holds one global slot and (until
/// authentication) one pre-auth slot. Checked before upgrade;
/// released on drop (socket end, abort, or early exit).
/// A `0` cap means unlimited for that tier.
pub(crate) struct ConnPermit {
    hub: Arc<Hub>,
    authenticated: AtomicBool,
    released: AtomicBool,
}

impl ConnPermit {
    pub(crate) fn try_new(hub: &Arc<Hub>) -> Option<Arc<Self>> {
        let global_cap = hub.limits.max_connections_global;
        if global_cap > 0 {
            let live = hub.live_connections.fetch_add(1, Ordering::SeqCst) + 1;
            if live > global_cap {
                hub.live_connections.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
        } else {
            hub.live_connections.fetch_add(1, Ordering::SeqCst);
        }
        let pre_cap = hub.limits.max_connections_pre_auth;
        if pre_cap > 0 {
            let pre = hub.pre_auth_connections.fetch_add(1, Ordering::SeqCst) + 1;
            if pre > pre_cap {
                hub.pre_auth_connections.fetch_sub(1, Ordering::SeqCst);
                hub.live_connections.fetch_sub(1, Ordering::SeqCst);
                return None;
            }
        } else {
            hub.pre_auth_connections.fetch_add(1, Ordering::SeqCst);
        }
        Some(Arc::new(Self {
            hub: hub.clone(),
            authenticated: AtomicBool::new(false),
            released: AtomicBool::new(false),
        }))
    }

    pub(crate) fn mark_authenticated(&self) {
        if !self.authenticated.swap(true, Ordering::SeqCst) {
            self.hub.pre_auth_connections.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        self.hub.live_connections.fetch_sub(1, Ordering::SeqCst);
        if !self.authenticated.load(Ordering::SeqCst) {
            self.hub.pre_auth_connections.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Agent WS upgrade handler. Requires `Extension<Arc<Hub>>` on the
/// router (see [`agent_ws_router`]). Over-cap connections are
/// rejected with 429 before upgrade.
pub async fn agent_ws_handler(
    Extension(hub): Extension<Arc<Hub>>,
    ws: WebSocketUpgrade,
) -> Response {
    upgrade(hub, ws, None)
}

/// Private listeners must supply the verified mTLS peer to the challenge.
pub fn private_agent_upgrade(hub: Arc<Hub>, ws: WebSocketUpgrade, peer: ControlPeer) -> Response {
    upgrade(hub, ws, Some(peer))
}

fn upgrade(hub: Arc<Hub>, ws: WebSocketUpgrade, peer: Option<ControlPeer>) -> Response {
    let Some(permit) = ConnPermit::try_new(&hub) else {
        tracing::warn!("agent WS connection cap reached; rejecting upgrade");
        return ApiError::new(ErrorCode::RateLimited, "too many agent connections").into_response();
    };
    let cap = hub.limits.max_message_size;
    ws.max_message_size(cap)
        .max_frame_size(cap)
        .on_upgrade(move |socket| handle_socket(hub, socket, permit, peer))
}

/// Standalone mountable router for the agent endpoint at `path`.
pub fn agent_ws_router(hub: Arc<Hub>, path: &str) -> Router {
    Router::new()
        .route(path, get(agent_ws_handler))
        .layer(Extension(hub))
}

async fn handle_socket(
    hub: Arc<Hub>,
    socket: WebSocket,
    permit: Arc<ConnPermit>,
    peer: Option<ControlPeer>,
) {
    let inbound_cap = hub.limits.inbound_per_node.max(1);
    let (in_tx, in_rx) = mpsc::channel(inbound_cap);
    let mut outbound_rx = hub.spawn_bound_session(in_rx, peer);
    let (mut sender, mut receiver) = socket.split();

    // Writer: session outbound queue -> binary WS frames. Marks
    // the permit authenticated when the session accepts auth.
    let writer_permit = permit.clone();
    let writer = tokio::spawn(async move {
        while let Some(envelope) = outbound_rx.recv().await {
            let accepted = matches!(
                &envelope.payload,
                Some(relvo_proto::v1::control_envelope::Payload::AuthResult(r)) if r.accepted
            );
            if accepted {
                writer_permit.mark_authenticated();
            }
            let mut buf = Vec::with_capacity(envelope.encoded_len());
            if envelope.encode(&mut buf).is_err() {
                break;
            }
            if sender.send(Message::Binary(buf.into())).await.is_err() {
                break;
            }
        }
        let _ = sender.send(Message::Close(None)).await;
    });

    // Reader: binary frames -> session inbound queue. Text/ping/
    // pong frames are ignored. Reserve before reading so the per-node
    // limit also bounds decoded frames. When persistence lags, TCP flow
    // control paces just this peer. Session teardown cancels the wait.
    let reader = tokio::spawn(async move {
        while let Ok(permit) = in_tx.reserve().await {
            match receiver.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    if !traffic::bounded(bytes.as_ref()) {
                        tracing::warn!("agent sent malformed or oversized traffic frame; closing");
                        break;
                    }
                    let Ok(envelope) = ControlEnvelope::decode(bytes.as_ref()) else {
                        tracing::warn!("agent sent non-protobuf WS frame; closing");
                        break;
                    };
                    permit.send(envelope);
                }
                Some(Ok(Message::Close(_))) | None => break,
                Some(Ok(_)) => {}
                Some(Err(err)) => {
                    tracing::debug!(error = %err, "agent WS read error");
                    break;
                }
            }
        }
    });

    // Session/writer end drives teardown: abort the reader so a
    // silent peer cannot pin the task (and its permit) forever.
    let _ = writer.await;
    reader.abort();
}
