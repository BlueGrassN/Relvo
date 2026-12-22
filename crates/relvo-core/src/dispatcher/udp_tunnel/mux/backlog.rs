//! Ingress queues belong to one authorized listener generation. Assign a
//! monotonic id on admission and schedule complete datagrams in round-robin order.
//! Only the first turn can emit OPEN, in the original admission order.
use super::{Association, Client, Ingress, Queued, lanes};
use crate::dispatcher::udp_tunnel::{admit, queue::Quota};
use crate::metrics::UdpSessionGauge;
use crate::udp::mux;
use crate::{CoreError, RouteDecision};
use relvo_transport::frame::{proxy::Origin, udp_mux::Op};
use std::io;
use std::net::SocketAddr;
use tokio::io::AsyncWrite;
use tokio::time::Instant;

pub(super) struct Upload {
    id: u64,
    op: Op,
    packet: Queued,
    ready: Result<(), &'static str>,
}

impl Ingress<'_> {
    // Take a bounded turn on an already active listener. A lane has a
    // separate socket owner, so it must never read directly from here.
    pub(super) async fn receive_ready(
        &mut self,
        first: lanes::Input,
        buf: &mut [u8],
    ) -> io::Result<()> {
        let drain = self.input.is_none()
            && self.runnable.is_empty()
            && self.handler.udp_proxy.trusted_proxies.is_none()
            && matches!(&first, lanes::Input::Socket(_, addr) if self.by_addr.contains_key(&Association {
                transport: *addr, endpoints: None, send_v2: self.handler.udp_proxy.send_v2
            }));
        drop(self.enqueue(first, buf).await);
        if drain {
            let buckets = self.handler.tcp.config.rate_buckets();
            for _ in 1..mux::READ_AHEAD {
                if buckets.as_ref().is_some_and(|b| !b.upload.is_unlimited()) {
                    break;
                }
                let (len, peer) = match self.socket.try_recv_from(buf) {
                    Ok(input) => input,
                    Err(error) if super::is_transient_udp_error(&error) => break,
                    Err(error) => return Err(error),
                };
                if len > super::MAX_UDP_DGRAM_LEN {
                    tracing::warn!(len, "oversized UdpMux datagram");
                    break;
                }
                // Preserve ordinary admission and its original order. Do
                // not make a hot listener perform multiple dials in a turn.
                if self.stage(peer, &buf[..len]).await.is_some() {
                    break;
                }
            }
        }
        Ok(())
    }

    pub(super) async fn enqueue(
        &mut self,
        input: lanes::Input,
        buf: &[u8],
    ) -> Option<RouteDecision> {
        let data = match input {
            lanes::Input::Socket(len, peer) => return self.stage(peer, &buf[..len]).await,
            lanes::Input::Routed(routed) => routed,
        };
        let peer = data.peer;
        if let Some(open) = data.open {
            return self.register(peer, *open, data.packet);
        }
        let id = *self.by_addr.get(&peer)?;
        let client = self.clients.get_mut(&id)?;
        if !client.revoked() && client.expires > Instant::now() {
            client.guard.on_datagram();
            if client.queue.is_empty() {
                self.runnable.push_back(id);
            }
            client.queue.push_back(data.packet);
        }
        None
    }

    async fn stage(&mut self, peer: SocketAddr, data: &[u8]) -> Option<RouteDecision> {
        let Some((peer, data)) = Association::decode(self.handler, peer, data) else {
            self.losses
                .note(self.handler, "UdpMux invalid proxy header");
            return None;
        };
        if let Some(&id) = self.by_addr.get(&peer) {
            let single = self.awaiting_ready && self.clients.len() == 1;
            let client = self.clients.get_mut(&id)?;
            if client.expires <= Instant::now() || client.revoked() {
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
                client.guard.on_datagram();
                if client.queue.is_empty() {
                    self.runnable.push_back(id);
                }
                client.queue.push_back(packet);
            } else {
                self.losses.note(self.handler, "UdpMux datagram queue full");
            }
            return None;
        }
        if self.stop.is_cancelled() {
            return None;
        }
        if self.clients.len() >= self.capacity {
            self.losses
                .note(self.handler, "UdpMux listener at capacity");
            return None;
        }
        let quota = match Quota::mux(peer.source().ip(), &self.usage) {
            Ok(quota) => quota,
            Err(error) => {
                tracing::debug!(%error, "UdpMux client quota exhausted");
                self.losses
                    .note(self.handler, "UdpMux client quota exhausted");
                return None;
            }
        };
        let (guard, route) = admit(self.handler, peer, self.local, data).await?;
        if self.stop.is_cancelled() {
            return None;
        }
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
        self.register(
            peer,
            lanes::Open {
                guard,
                route,
                binding: None,
            },
            packet,
        )
    }

    fn register(
        &mut self,
        peer: Association,
        open: lanes::Open,
        packet: super::Queued,
    ) -> Option<RouteDecision> {
        if self.stop.is_cancelled()
            || self.by_addr.contains_key(&peer)
            || self.clients.len() >= self.capacity
        {
            return None;
        }
        let lanes::Open {
            guard,
            route,
            binding,
        } = open;
        let quota = packet.lease();
        let id = self.high.checked_add(1)?;
        self.high = id;
        self.clients.insert(
            id,
            Client {
                peer,
                expires: Instant::now() + self.idle,
                termination: guard.termination(),
                guard,
                quota,
                queue: [packet].into(),
                _binding: binding,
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
                incoming = lanes::receive(self.socket, &mut self.input,buf) => {
                    drop(self.enqueue(incoming?,buf).await);
                }
            }
        }
    }

    pub(super) fn pending_upload(&mut self) -> Option<impl Future<Output = Upload> + use<>> {
        let id = self.runnable.pop_front()?;
        let client = self.clients.get_mut(&id)?;
        let packet = client.queue.pop_front()?;
        if !client.queue.is_empty() {
            self.runnable.push_back(id);
        }
        let op = if id > self.sent { Op::Open } else { Op::Data };
        let buckets = self.handler.tcp.config.rate_buckets();
        let stop = client.termination.clone();
        let retiring = op == Op::Open && self.stop.is_cancelled();
        Some(async move {
            let ready = if retiring {
                Err("UdpMux queued datagram expired")
            } else {
                tokio::select! {
                    biased;
                    () = crate::traits::terminated(stop.as_ref()) => Err("UdpMux queued datagram expired"),
                    ok = packet.ready(buckets.as_deref()) => ok,
                }
            };
            Upload {
                id,
                op,
                packet,
                ready,
            }
        })
    }

    pub(super) async fn upload<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        buf: &mut [u8],
        pending: Upload,
    ) -> Result<usize, CoreError> {
        let Upload {
            id,
            op,
            packet,
            ready,
        } = pending;
        let Some(client) = self.clients.get(&id) else {
            return Ok(0);
        };
        let cfg = &self.handler.tcp.config;
        if ready.is_err()
            || client.expires <= Instant::now()
            || client.revoked()
            || packet.deadline <= Instant::now()
            || (op == Op::Open && self.stop.is_cancelled())
        {
            self.losses.note(
                self.handler,
                ready.err().unwrap_or("UdpMux queued datagram expired"),
            );
            // Never promote a later packet to a first packet without peek.
            if op == Op::Open {
                self.remove(id);
            }
            return Ok(0);
        }
        let mut burst = mux::Burst::default();
        if op == Op::Open && client.peer.send_v2 {
            let Ok(open) = Origin::mux_open(client.peer.source(), packet.as_ref()) else {
                self.losses
                    .note(self.handler, "UdpMux invalid or oversized proxy origin");
                self.remove(id);
                return Ok(0);
            };
            burst.push_open(id, &open, packet.as_ref().len())?;
        } else {
            burst.push(op, id, packet.as_ref())?;
        }
        // Keep each reservation until the transport has accepted the write.
        // OPEN, cancellable permits and paced traffic retain individual turns.
        let mut leases = [const { None }; mux::READ_AHEAD - 1];
        if op == Op::Data && client.termination.is_none() {
            // The engine installs a live pair even for initially unlimited
            // rules. Match the bucket's acquire() guard for every datagram
            // so a later signed rate update takes effect on the same stream.
            let buckets = cfg.rate_buckets();
            for lease in &mut leases {
                if !burst.room() || buckets.as_ref().is_some_and(|b| !b.upload.is_unlimited()) {
                    break;
                }
                let Some((next, data)) = self.take_ready() else {
                    break;
                };
                burst.push(Op::Data, next, data.as_ref())?;
                *lease = Some((next, data));
            }
        }
        let charge = |n| {
            if let Some(metrics) = &cfg.metrics {
                metrics.record_payload(n, 0, n);
            }
        };
        self.buffering(buf, burst.send(writer, charge)).await??;
        if op == Op::Open {
            self.sent = id;
        }
        let expires = Instant::now() + self.idle;
        for key in std::iter::once(id).chain(leases.iter().flatten().map(|(key, _)| *key)) {
            if let Some(client) = self.clients.get_mut(&key) {
                client.expires = expires;
            }
        }
        if op == Op::Open
            && let Some(metrics) = &cfg.metrics
        {
            metrics.total_conns.add(1);
        }
        Ok(burst.frames)
    }

    fn take_ready(&mut self) -> Option<(u64, Queued)> {
        let id = *self.runnable.front()?;
        let client = self.clients.get_mut(&id)?;
        let now = Instant::now();
        if id > self.sent
            || client.termination.is_some()
            || client.expires <= now
            || client.queue.front()?.deadline <= now
        {
            return None;
        }
        let packet = client.queue.pop_front()?;
        self.runnable.pop_front();
        if !client.queue.is_empty() {
            self.runnable.push_back(id);
        }
        Some((id, packet))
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
