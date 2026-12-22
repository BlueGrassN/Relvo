//! One queue owns its receive state and session table.
use std::io;
use std::num::NonZeroU64;
use std::sync::Arc;

use arc_swap::{ArcSwap, Cache};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::super::{DirectSessions, UdpRouteConfig};
#[cfg(target_os = "linux")]
use super::batch;
use super::{PreparedQueue, UdpReloadHandle, forward::PacketForwarder, start_worker_clock};
use crate::udp::{is_transient_udp_error, note_transient_udp_error, pktinfo};

const WORK_PER_TURN: usize = 32;

pub(super) async fn run_udp_worker(
    queue: PreparedQueue,
    routes: UdpReloadHandle,
    idle: NonZeroU64,
    mut changes: mpsc::Receiver<()>,
    retire: CancellationToken,
    stop: CancellationToken,
) -> io::Result<()> {
    let PreparedQueue {
        listener,
        local,
        mut ticks,
        mut sessions,
    } = queue;
    let start = start_worker_clock(&mut ticks);
    let mut input = Input {
        listener: &listener,
        route: routes.reader(),
        receiver: pktinfo::Receiver::new(local),
        start,
        retire: &retire,
        stop: &stop,
        buffer: Vec::new(),
        #[cfg(target_os = "linux")]
        batch: batch::Reader::new(local, sessions.socket_buffer),
    };
    let mut draining = false;
    let mut transient_errors = 0;
    let outcome = 'worker: loop {
        if draining && sessions.shard.entries.is_empty() && sessions.replies.is_empty() {
            break Ok(());
        }
        tokio::select! {
            biased;
            change = changes.recv() => match change {
                Some(()) => draining = true,
                None => break Ok(()),
            },
            _ = ticks.tick() => {
                let idle = input.route.load().effective_idle_secs(idle);
                sessions.shard.expire(start.elapsed().as_secs(), idle).for_each(drop);
            }
            Some(result) = sessions.replies.join_next_with_id() => sessions.reap(result),
            ready = listener.readable() => {
                if let Err(error) = ready {
                    if is_transient_udp_error(&error) {
                        note_transient_udp_error(&mut transient_errors, &error);
                        continue;
                    }
                    break Err(error);
                }
                // A perpetually readable socket can otherwise use many bursts
                // in a single Tokio poll and starve other reuseport queues.
                let mut left = WORK_PER_TURN;
                while left != 0 {
                    if changes.is_closed() {
                        break 'worker Ok(());
                    }
                    match input.transfer(&mut sessions, left).await {
                        Ok(count) => left -= count,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(error) if is_transient_udp_error(&error) => {
                            note_transient_udp_error(&mut transient_errors, &error);
                            left -= 1;
                        }
                        Err(error) => break 'worker Err(error),
                    }
                }
                if left == 0 {
                    tokio::task::yield_now().await;
                }
            }
        }
    };
    drop(sessions.shard);
    sessions.replies.shutdown().await;
    outcome
}

struct Input<'a> {
    listener: &'a Arc<UdpSocket>,
    route: Cache<&'a ArcSwap<UdpRouteConfig>, Arc<UdpRouteConfig>>,
    receiver: pktinfo::Receiver,
    start: Instant,
    retire: &'a CancellationToken,
    stop: &'a CancellationToken,
    buffer: Vec<u8>,
    #[cfg(target_os = "linux")]
    batch: batch::Reader,
}

impl Input<'_> {
    fn forwarder<'a>(&'a mut self, sessions: &'a mut DirectSessions) -> PacketForwarder<'a> {
        PacketForwarder {
            route: self.route.load(),
            stop: self.stop,
            retire: self.retire,
            listener: self.listener,
            start: self.start,
            sessions,
        }
    }

    async fn transfer(&mut self, sessions: &mut DirectSessions, left: usize) -> io::Result<usize> {
        #[cfg(not(target_os = "linux"))]
        let _ = left;
        #[cfg(target_os = "linux")]
        if self.route.load().guard.listener.is_none()
            && let Some(batch) = self.batch.receive(self.listener, self.route.load(), left)?
        {
            let mut pending = batch.packets();
            while let Some(packet) = pending.first() {
                // Read-ahead never crosses an admission, policy change or
                // pacing wait without processing the earlier datagrams first.
                let sent =
                    self.batch
                        .forward_prefix(pending, &mut self.route, sessions, self.start);
                if sent > 0 {
                    pending = &pending[sent..];
                    continue;
                }
                if self.stop.is_cancelled() {
                    tracing::trace!(
                        remaining = pending.len(),
                        "UDP batch stopped during shutdown"
                    );
                    break;
                }
                let peer = packet.peer;
                let reply = packet.reply.clone();
                let result = self
                    .forwarder(sessions)
                    .forward(reply, peer, packet.payload())
                    .await;
                if let Err(error) = result {
                    tracing::trace!(%error, "UDP packet dropped");
                }
                pending = &pending[1..];
            }
            return Ok(batch.received);
        }
        if self.buffer.is_empty() {
            self.buffer.resize(usize::from(u16::MAX), 0);
        }
        let (size, peer, reply) = if let Some(adapter) = &self.route.load().guard.listener {
            let (size, peer, local) = adapter.read_udp(self.listener, &mut self.buffer)?;
            if size > self.buffer.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            (size, peer, pktinfo::ReplyAddress::bound(local))
        } else {
            self.receiver.try_recv(self.listener, &mut self.buffer)?
        };
        let buffer = std::mem::take(&mut self.buffer);
        let result = self
            .forwarder(sessions)
            .forward(reply, peer, &buffer[..size])
            .await;
        self.buffer = buffer;
        if let Err(error) = result {
            tracing::trace!(%error, "UDP packet dropped");
        }
        Ok(1)
    }
}
