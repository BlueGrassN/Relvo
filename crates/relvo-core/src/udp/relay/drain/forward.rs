//! One datagram admission or transfer through a direct worker.
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::super::{DirectSessions, SessionForward, SessionKey, UdpRouteConfig, Upstream, reply};
use crate::peek::{PeekDecision, inspect_udp_first_packet};
use crate::traits::ConnPermit;
use crate::udp::{pktinfo::ReplyAddress, touch};

pub(super) struct PacketForwarder<'a> {
    pub(super) route: &'a Arc<UdpRouteConfig>,
    pub(super) stop: &'a CancellationToken,
    pub(super) retire: &'a CancellationToken,
    pub(super) listener: &'a Arc<UdpSocket>,
    pub(super) start: Instant,
    pub(super) sessions: &'a mut DirectSessions,
}

impl PacketForwarder<'_> {
    pub(super) async fn forward(
        &mut self,
        reply_address: ReplyAddress,
        peer: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        let result = self.try_forward(reply_address, peer, packet).await;
        if let Err(error) = &result
            && error.kind() != io::ErrorKind::Interrupted
            && let Some(metrics) = &self.route.metrics
        {
            metrics.note_failure(crate::ringlog::io_label(error, "udp"));
        }
        result
    }

    async fn try_forward(
        &mut self,
        reply_address: ReplyAddress,
        peer: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        let start = self.start;
        let local = reply_address.local_addr();
        // Decode before the session lookup: with trusted proxies enabled every
        // datagram is unwrapped first, so the PPv2 claimed client — not the
        // proxy transport tuple — is the session key and the policy/quota
        // subject. Untrusted or missing headers cannot select a session.
        let route = self.route;
        let (endpoints, payload) = route
            .proxy
            .decode_datagram(peer, packet)
            .map_err(io::Error::other)?;
        let (client, destination) = endpoints.unwrap_or((peer, local));
        let key = SessionKey {
            peer: client,
            local: destination,
            transport: peer,
        };
        // `route` is this packet's snapshot; a session created under an older
        // version is rechecked against it (evicted or migrated) inside
        // `advance_route`, so hot updates reach live sessions on their next
        // packet instead of pinning the initial route until idle expiry.
        match self.sessions.advance_route(key, route)? {
            SessionForward::Forward { upstream } => {
                return self.send_existing(key, payload, &upstream).await;
            }
            SessionForward::Evict => return Ok(()),
            SessionForward::Missing => {}
        }
        // Existing associations may drain. Only admission needs to consult
        // the shared cancellation token, including before the worker gets
        // its retirement message.
        if self.retire.is_cancelled() {
            return Ok(());
        }
        // First-packet peek: a blocked datagram creates no session and takes
        // no permit or eviction slot.
        if let PeekDecision::Block(reason) = inspect_udp_first_packet(payload, &route.peek) {
            if let Some(metrics) = &route.metrics {
                metrics.note_failure("policy");
            }
            tracing::warn!(?reason, "UDP first packet blocked by peek policy");
            return Ok(());
        }
        if !self.sessions.can_open() {
            self.sessions.note_capacity_drop();
            return Ok(());
        }
        // A denied source must never evict a live session for room it
        // will not be admitted into; check policy before evicting.
        route
            .guard
            .check_source(client.ip())
            .map_err(io::Error::other)?;
        // Evict before acquiring: dropping the evicted session releases its
        // permit synchronously, so a full guard cannot deadlock the handoff.
        if self.sessions.at_capacity() {
            drop(self.sessions.evict_oldest());
        }
        let permit = tokio::select! {
            biased;
            () = self.stop.cancelled() => return Ok(()),
            () = self.retire.cancelled() => return Ok(()),
            result = route.guard.admit(client.ip(), true) => result.map_err(io::Error::other)?,
        };
        let (listener, target, socket) = self.open_destination(local)?;
        // The upstream socket was connect()ed in bind_upstream.
        let termination = permit.termination();
        let upstream_ref = SockRef::from(&socket);
        tokio::select! {
            biased;
            () = crate::traits::terminated(termination.as_ref()) => return Ok(()),
            result = send_datagram(self.stop, route, Some(key), payload, &upstream_ref) => result?,
        }
        let upstream = Arc::new(Upstream {
            socket: UdpSocket::from_std(socket)?,
            activity: Arc::new(AtomicU64::new(start.elapsed().as_secs())),
        });
        let reply_socket = upstream.clone();
        let observe = permit.reply_observer();
        #[cfg(target_os = "linux")]
        let mut reader = super::batch::Reader::new(target, self.sessions.socket_buffer);
        self.sessions.insert(
            key,
            &upstream,
            route.clone(),
            permit,
            move |policy| async move {
                reply::pump(
                    &reply_socket.socket,
                    &reply_socket.activity,
                    || {
                        if let Some(observer) = &observe {
                            observer();
                        }
                        start.elapsed().as_secs()
                    },
                    reply::Mode::Direct { target, policy },
                    |packet| reply_address.send_to(&listener, peer, packet),
                    #[cfg(target_os = "linux")]
                    |mode| {
                        reader.replies(mode, &reply_socket.socket, &listener, peer, &reply_address)
                    },
                    #[cfg(not(target_os = "linux"))]
                    |_| Ok(None),
                )
                .await
            },
        );
        Ok(())
    }

    async fn send_existing(
        &mut self,
        key: SessionKey,
        payload: &[u8],
        upstream: &Upstream,
    ) -> io::Result<()> {
        // The socket is nonblocking. Kernel backpressure affects only this datagram.
        let Some(association) = self.sessions.shard.get(key) else {
            return Ok(());
        };
        association.permit.on_datagram();
        let termination = association.permit.termination();
        let upstream_ref = SockRef::from(&upstream.socket);
        tokio::select! {
            biased;
            () = crate::traits::terminated(termination.as_ref()) => return Ok(()),
            result = send_datagram(self.stop, self.route, None, payload, &upstream_ref) => result?,
        }
        touch(&upstream.activity, self.start.elapsed().as_secs());
        Ok(())
    }

    fn open_destination(
        &self,
        local: SocketAddr,
    ) -> io::Result<(Arc<UdpSocket>, SocketAddr, std::net::UdpSocket)> {
        let route = self.route;
        Ok(if let Some(adapter) = &route.guard.listener {
            let mut mapped = (**route).clone();
            mapped
                .target
                .set_port(adapter.target_port(local, route.target.port())?);
            let target = mapped.checked_target()?;
            if target == local {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let listener = adapter.reply_socket(self.listener, local)?;
            (listener, target, self.sessions.bind_upstream(&mapped)?)
        } else {
            (
                self.listener.clone(),
                route.checked_target()?,
                self.sessions.bind_upstream(route)?,
            )
        })
    }
}

// Only the association-opening datagram carries PPv2. Charge the wire size
// against pacing and only the application bytes against raw traffic.
async fn send_datagram(
    stop: &CancellationToken,
    route: &UdpRouteConfig,
    opening: Option<SessionKey>,
    payload: &[u8],
    socket: &SockRef<'_>,
) -> io::Result<()> {
    let framed = if let Some(key) = opening {
        route
            .proxy
            .encode_datagram(key.peer, key.local, payload)
            .map_err(io::Error::other)?
    } else {
        None
    };
    let wire = framed.as_deref().unwrap_or(payload);
    debit_upload(stop, route, wire.len()).await?;
    reply::record_upload(route, socket.send(wire)?, wire.len(), payload.len())
}

// The worker owns all session permits. A long token wait must never
// hold them or the listener lease beyond the retirement deadline.
async fn debit_upload(
    stop: &CancellationToken,
    route: &UdpRouteConfig,
    bytes: usize,
) -> io::Result<()> {
    if let Some(buckets) = &route.rate_buckets {
        tokio::select! {
            biased;
            () = stop.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
            () = buckets.upload.acquire(bytes) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::GuardModule;
    use crate::metrics::RuleMetrics;
    use crate::peek::PeekPolicy;
    use crate::udp::UdpProxyConfig;
    use relvo_transport::proxy_proto::wrap_udp_ppv2;
    use std::time::Duration;

    #[tokio::test]
    async fn only_the_first_direct_packet_carries_endpoints_and_no_header_is_metered() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(target).unwrap();
        sender.set_nonblocking(true).unwrap();
        let metrics = Arc::new(RuleMetrics::default());
        let route = UdpRouteConfig {
            target,
            guard: Arc::new(GuardModule::default()),
            proxy: UdpProxyConfig {
                send_v2: true,
                ..Default::default()
            },
            allow_private_lan: true,
            egress_bind_ip: None,
            peek: PeekPolicy::default(),
            rate_buckets: None,
            metrics: Some(metrics.clone()),
            idle_override: None,
            version: 1,
        };
        let stop = CancellationToken::new();
        for (peer, local) in [
            ("192.0.2.3:3210", "192.0.2.4:9000"),
            ("[2001:db8::3]:3210", "[2001:db8::4]:9000"),
        ] {
            let peer = peer.parse().unwrap();
            let local = local.parse().unwrap();
            let key = SessionKey {
                peer,
                local,
                transport: peer,
            };
            for (index, payload) in [b"".as_slice(), b"one", b"two"].into_iter().enumerate() {
                send_datagram(
                    &stop,
                    &route,
                    (index == 0).then_some(key),
                    payload,
                    &SockRef::from(&sender),
                )
                .await
                .unwrap();
                let mut buf = [0_u8; 128];
                let n = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                if index == 0 {
                    assert_eq!(&buf[..n], wrap_udp_ppv2(peer, local, payload).unwrap());
                } else {
                    assert_eq!(&buf[..n], payload);
                }
            }
            let delta = metrics.drain_delta();
            assert_eq!((delta.raw_in, delta.raw_out), (6, 0));
        }
    }
}
