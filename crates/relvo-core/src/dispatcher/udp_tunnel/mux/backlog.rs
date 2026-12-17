//! Ingress queues belong to one authorized listener generation. Assign a
//! monotonic id on admission and schedule one complete datagram per turn.
//! Only the first turn can emit OPEN, in the original admission order.
use super::{Client, Ingress, receive};
use crate::dispatcher::udp_tunnel::{admit, queue::Quota};
use crate::metrics::UdpSessionGauge;
use crate::udp::mux;
use crate::{CoreError, RouteDecision};
use relvo_transport::frame::udp_mux::Op;
use std::io;
use std::net::SocketAddr;
use tokio::io::AsyncWrite;
use tokio::time::Instant;

impl Ingress<'_> {
    pub(super) async fn stage(&mut self, peer: SocketAddr, data: &[u8]) -> Option<RouteDecision> {
        if let Some(&id) = self.by_addr.get(&peer) {
            let single = self.awaiting_ready && self.clients.len() == 1;
            let client = self.clients.get_mut(&id)?;
            if client.expires <= Instant::now() {
                self.losses
                    .note(self.handler, "UdpMux association expired during write");
                return None;
            }
            let packet = if single {
                client.quota.startup_packet(data, self.idle)
            } else {
                client.quota.packet(data, self.idle)
            };
            if let Some(packet) = packet {
                if client.queue.is_empty() {
                    self.runnable.push_back(id);
                }
                client.queue.push_back(packet);
            } else {
                self.losses.note(self.handler, "UdpMux datagram queue full");
            }
            return None;
        }
        if self.clients.len() >= self.capacity {
            self.losses
                .note(self.handler, "UdpMux listener at capacity");
            return None;
        }
        let quota = match Quota::mux(peer.ip(), &self.usage) {
            Ok(quota) => quota,
            Err(error) => {
                tracing::debug!(%error, %peer, "UdpMux client quota exhausted");
                self.losses
                    .note(self.handler, "UdpMux client quota exhausted");
                return None;
            }
        };
        let (guard, route) = admit(self.handler, peer, self.local, data).await?;
        let packet = if self.awaiting_ready {
            quota.first(data, self.idle)
        } else {
            quota.packet(data, self.idle)
        };
        let Some(packet) = packet else {
            self.losses
                .note(self.handler, "UdpMux first datagram queue full");
            return None;
        };
        let id = self.high.checked_add(1)?;
        self.high = id;
        self.clients.insert(
            id,
            Client {
                peer,
                expires: Instant::now() + self.idle,
                _guard: guard,
                quota,
                queue: [packet].into(),
                _gauge: self
                    .handler
                    .tcp
                    .config
                    .metrics
                    .as_ref()
                    .map(UdpSessionGauge::track),
            },
        );
        self.by_addr.insert(peer, id);
        self.runnable.push_back(id);
        Some(route)
    }

    // Always keep the original operation pinned. Cancelling a partial
    // stream write or a TLS handshake on each datagram corrupts the stream.
    pub(super) async fn buffering<T>(
        &mut self,
        buf: &mut [u8],
        work: impl Future<Output = T>,
    ) -> io::Result<T> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                result = &mut work => return Ok(result),
                incoming = receive(self.socket, buf) => {
                    let (size, peer) = incoming?;
                    // The signed, static route is fixed for this generation.
                    drop(self.stage(peer, &buf[..size]).await);
                }
            }
        }
    }

    pub(super) async fn upload<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        buf: &mut [u8],
    ) -> Result<(), CoreError> {
        let Some(id) = self.runnable.pop_front() else {
            return Ok(());
        };
        let Some(client) = self.clients.get_mut(&id) else {
            return Ok(());
        };
        let Some(packet) = client.queue.pop_front() else {
            return Ok(());
        };
        if !client.queue.is_empty() {
            self.runnable.push_back(id);
        }
        let op = if id > self.sent { Op::Open } else { Op::Data };
        let cfg = &self.handler.tcp.config;
        let buckets = cfg.rate_buckets();
        let expires = client.expires;
        if !self
            .buffering(buf, packet.ready(buckets.as_deref()))
            .await?
            || Instant::now() >= expires
        {
            self.losses
                .note(self.handler, "UdpMux queued datagram expired");
            // Never promote a later packet to a first packet without peek.
            if op == Op::Open {
                self.remove(id);
            }
            return Ok(());
        }
        let payload = packet.as_ref();
        self.buffering(buf, mux::send(writer, op, id, payload))
            .await??;
        if op == Op::Open {
            self.sent = id;
        }
        if let Some(client) = self.clients.get_mut(&id) {
            client.expires = Instant::now() + self.idle;
        }
        if let Some(metrics) = &cfg.metrics {
            if op == Op::Open {
                metrics.total_conns.add(1);
            }
            metrics.raw_in.add(payload.len() as u64);
            metrics.add_forwarded(payload.len() as u64);
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, id: u64) {
        if let Some(client) = self.clients.remove(&id) {
            self.by_addr.remove(&client.peer);
            if !client.queue.is_empty() {
                self.runnable.retain(|other| *other != id);
                tracing::warn!(
                    id,
                    dropped = client.queue.len(),
                    "UdpMux queued datagrams retired"
                );
            }
        }
    }
}
