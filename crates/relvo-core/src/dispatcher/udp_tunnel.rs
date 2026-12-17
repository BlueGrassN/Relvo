//! UDP-over-tunnel ingress associations and their framed pumps.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant as StdInstant};

use arc_swap::ArcSwap;
use relvo_proto::v1::Protocol;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::{Id, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};

mod mux;
mod queue;
mod session;
use super::{Handler, record};
use crate::peek::{PeekDecision, inspect_udp_first_packet};
use crate::udp::{is_transient_udp_error, touch};
use crate::{BoxedStream, ConnPermit, ConnectionContext, TunnelSession};
pub(super) use mux::serve_mux;
use queue::{Counter, Losses, Queued, Quota};

struct Activity {
    last_ms: AtomicU64,
    established: AtomicBool,
    generation: Weak<Handler>,
}

impl Activity {
    fn stale(&self, listener: &Listener) -> bool {
        !self.established.load(Ordering::Acquire)
            && !std::ptr::eq(self.generation.as_ptr(), Arc::as_ptr(&listener.slot.load()))
    }
}

struct Entry {
    task: Id,
    tx: mpsc::Sender<Queued>,
    quota: Arc<Quota>,
    activity: Arc<Activity>,
    // Retirement cancels a pending handshake and bounds the drain of
    // an established association, including when the peer never closes.
    _retire: DropGuard,
}

impl Entry {
    /// Return false only when the caller must re-admit this source.
    fn forward(&self, listener: &Listener, bytes: &[u8], idle: Duration, losses: &Losses) -> bool {
        if self.remaining(listener.started.elapsed(), idle).is_zero()
            || self.activity.stale(listener)
            || self.tx.is_closed()
        {
            return false;
        }
        let Some(packet) = self.quota.packet(bytes, idle) else {
            losses.note(&listener.slot.load(), "UDP tunnel queue quota reached");
            return true;
        };
        match self.tx.try_send(packet) {
            Ok(()) => touch(&self.activity.last_ms, listener.now_ms()),
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
            Err(mpsc::error::TrySendError::Full(_)) => {
                losses.note(&listener.slot.load(), "UDP tunnel pump queue full");
            }
        }
        true
    }

    fn remaining(&self, elapsed: Duration, idle: Duration) -> Duration {
        let last = Duration::from_millis(self.activity.last_ms.load(Ordering::Relaxed));
        idle.saturating_sub(elapsed.saturating_sub(last))
    }
}

struct OpenedUdpTunnel {
    permit: Box<dyn ConnPermit>,
    stream: BoxedStream,
    tunnel_session: Arc<dyn TunnelSession>,
}

struct Listener {
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    slot: Arc<ArcSwap<Handler>>,
    hard_stop: CancellationToken,
    usage: Arc<Counter>,
    started: StdInstant,
    default_idle: Duration,
    capacity: usize,
}

impl Listener {
    fn idle(&self) -> Duration {
        self.slot
            .load()
            .udp_idle_override
            .unwrap_or(self.default_idle)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Each association owns its entire admission, handshake and transfer.
/// The shared listener never waits on a particular route, writer or pacer.
pub(super) async fn serve_udp_tunnel(
    socket: Arc<UdpSocket>,
    slot: Arc<ArcSwap<Handler>>,
    stop: CancellationToken,
    hard_stop: CancellationToken,
    default_idle: Duration,
    capacity: usize,
) {
    let local = match socket.local_addr() {
        Ok(addr) => addr,
        Err(error) => {
            tracing::warn!(%error, "UDP tunnel listener local_addr failed");
            return;
        }
    };
    let listener = Arc::new(Listener {
        socket,
        local,
        slot,
        hard_stop,
        default_idle,
        capacity,
        usage: Arc::default(),
        started: StdInstant::now(),
    });
    let mut tasks = JoinSet::new();
    dispatch(&listener, &stop, &mut tasks).await;
    let drain = async {
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                tracing::warn!(%error, "UDP tunnel task failed during shutdown");
            }
        }
    };
    if let Err(error) = tokio::time::timeout(Duration::from_secs(2), drain).await {
        tracing::warn!(%error,"UDP tunnel session drain timed out");
        tasks.shutdown().await;
    }
}

fn next_expiry(listener: &Listener, sessions: &mut HashMap<SocketAddr, Entry>) -> Instant {
    let idle = listener.idle();
    let elapsed = listener.started.elapsed();
    let mut next = Duration::from_secs(1);
    sessions.retain(|_, entry| {
        let left = entry.remaining(elapsed, idle);
        if left.is_zero() || entry.activity.stale(listener) {
            return false;
        }
        next = next.min(left);
        true
    });
    Instant::now() + next
}

async fn dispatch(
    listener: &Arc<Listener>,
    stop: &CancellationToken,
    tasks: &mut JoinSet<SocketAddr>,
) {
    let mut sessions: HashMap<SocketAddr, Entry> = HashMap::new();
    let mut buffer = vec![0u8; 65_535];
    let losses = Losses::default();
    let mut tick = Instant::now() + Duration::from_secs(1);
    loop {
        let (size, peer) = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = listener.hard_stop.cancelled() => break,
            Some(done) = tasks.join_next_with_id() => {
                match done {
                    Ok((task, peer)) => {
                        // An expired task may finish after a replacement starts.
                        if sessions.get(&peer).is_some_and(|e| e.task == task) {
                            sessions.remove(&peer);
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error,"UDP tunnel task failed");
                        sessions.retain(|_, entry| entry.task != error.id());
                    }
                }
                continue;
            }
            () = tokio::time::sleep_until(tick), if !sessions.is_empty() => {
                tick = next_expiry(listener, &mut sessions);
                continue;
            }
            received = listener.socket.recv_from(&mut buffer) => match received {
                Ok(value) => value,
                Err(error) if is_transient_udp_error(&error) => continue,
                Err(error) => {
                    tracing::warn!(%error, "UDP tunnel receive failed");
                    continue;
                }
            },
        };
        let idle = listener.idle();
        let bytes = &buffer[..size];
        if size > relvo_transport::frame::MAX_UDP_DGRAM_LEN {
            losses.note(&listener.slot.load(), "UDP tunnel oversized datagram");
            continue;
        }
        if let Some(entry) = sessions.get(&peer) {
            if entry.forward(listener, bytes, idle, &losses) {
                continue;
            }
            sessions.remove(&peer);
        }
        let handler = listener.slot.load_full();
        if sessions.len() >= listener.capacity {
            losses.note(&handler, "UDP tunnel listener at capacity");
            continue;
        }
        let (quota, pending) = match Quota::stream(peer.ip(), &listener.usage) {
            Ok(quota) => quota,
            Err(error) => {
                tracing::debug!(%peer, %error, "UDP tunnel client quota exhausted");
                losses.note(&handler, "UDP tunnel client quota exhausted");
                continue;
            }
        };
        let Some(first) = quota.first(bytes, idle) else {
            losses.note(&handler, "UDP tunnel first packet queue full");
            continue;
        };
        let (tx, rx) = mpsc::channel(queue::PACKETS);
        let retire = CancellationToken::new();
        let activity = Arc::new(Activity {
            last_ms: AtomicU64::new(listener.now_ms()),
            established: AtomicBool::new(false),
            generation: Arc::downgrade(&handler),
        });
        let task = tasks
            .spawn(session::run(
                listener.clone(),
                handler,
                peer,
                (first, pending),
                rx,
                retire.clone(),
                activity.clone(),
            ))
            .id();
        sessions.insert(
            peer,
            Entry {
                task,
                tx,
                quota,
                activity,
                _retire: retire.drop_guard(),
            },
        );
        tick = tick.min(Instant::now() + idle);
    }
}

async fn admit(
    handler: &Handler,
    peer: SocketAddr,
    local_addr: SocketAddr,
    first: &[u8],
) -> Option<(Box<dyn ConnPermit>, crate::RouteDecision)> {
    if let PeekDecision::Block(reason) = inspect_udp_first_packet(first, &handler.tcp.config.peek) {
        tracing::warn!(%peer, ?reason, "UDP tunnel first packet blocked by peek policy");
        record(&handler.log, "UDP tunnel first packet blocked");
        return None;
    }
    let rule_id = handler.tcp.config.rule_id;
    let ctx = ConnectionContext {
        peer_addr: peer,
        local_addr,
        rule_id: Some(rule_id),
        client_addr: peer.ip().to_canonical(),
        protocol: Protocol::Udp,
        sni: None,
        pro_extensions: HashMap::new(),
    };
    let permit = match handler.tcp.interceptor.check_and_acquire(&ctx, None).await {
        Ok(permit) => permit,
        Err(error) => {
            tracing::warn!(%peer, %error, "UDP tunnel admission failed");
            record(&handler.log, "UDP tunnel admission failed");
            return None;
        }
    };
    let route = match handler.tcp.selector.select_route(rule_id, &ctx).await {
        Ok(route) => route,
        Err(error) => {
            tracing::warn!(%peer, %error, "UDP tunnel route selection failed");
            record(&handler.log, "UDP tunnel route failed");
            return None;
        }
    };
    let Some(_) = route.target.as_ref().filter(|_| route.rule_id == rule_id) else {
        record(&handler.log, "UDP tunnel route failed");
        return None;
    };
    if route.hops.is_empty() {
        tracing::warn!(%peer, rule_id = %rule_id, "UDP tunnel route without hops rejected (no direct fallback)");
        record(&handler.log, "UDP tunnel requires hops");
        return None;
    }
    Some((permit, route))
}

async fn open_udp_tunnel_session(
    handler: &Handler,
    peer: SocketAddr,
    local_addr: SocketAddr,
    first: &[u8],
) -> Option<OpenedUdpTunnel> {
    let (permit, route) = admit(handler, peer, local_addr, first).await?;
    let target = route.target.as_ref()?;
    let (stream, tunnel_session) = match handler.tcp.open_udp_tunnel(&route, target).await {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(%peer, %error, "UDP tunnel dial failed");
            record(&handler.log, "UDP tunnel dial failed");
            return None;
        }
    };
    Some(OpenedUdpTunnel {
        permit,
        stream,
        tunnel_session,
    })
}

pub(super) fn prepare(
    addr: SocketAddr,
    opts: &crate::sockopt::SocketOptions,
    inherited: Option<std::net::UdpSocket>,
) -> std::io::Result<UdpSocket> {
    use std::io;
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let socket = match inherited {
        Some(socket) => socket,
        None => crate::sockopt::bind_udp(addr, opts)?,
    };
    // Mirror `prepare_tcp`: Tokio signals a missing driver by
    // panicking during construction instead of returning an error.
    let socket = std::panic::catch_unwind(|| {
        drop(tokio::time::sleep(Duration::ZERO));
        UdpSocket::from_std(socket)
    })
    .map_err(|_| io::Error::other("UDP tunnel listener requires Tokio I/O and time drivers"))??;
    Ok(socket)
}
