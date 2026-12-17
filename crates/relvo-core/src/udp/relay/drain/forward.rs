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
        let start = self.start;
        let local = reply_address.local_addr();
        // Decode before the session lookup: with trusted proxies enabled every
        // datagram is unwrapped first, so the PPv2 claimed client — not the
        // proxy transport tuple — is the session key and the policy/quota
        // subject. Headerless datagrams fall back to the physical peer.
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
                // The socket is nonblocking. Kernel backpressure affects only this datagram.
                send_datagram(
                    self.stop,
                    route,
                    key,
                    payload,
                    &SockRef::from(&upstream.socket),
                )
                .await?;
                touch(&upstream.activity, start.elapsed().as_secs());
                return Ok(());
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
            tracing::warn!(%client, ?reason, "UDP first packet blocked by peek policy");
            return Ok(());
        }
        if !self.sessions.can_open() {
            self.sessions.note_capacity_drop(client);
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
        let permit = route
            .guard
            .try_acquire_ip(client.ip())
            .map_err(io::Error::other)?;
        let target = route.checked_target()?;
        let socket = self.sessions.bind_upstream(route)?;
        // The upstream socket was connect()ed in bind_upstream.
        send_datagram(self.stop, route, key, payload, &SockRef::from(&socket)).await?;
        let upstream = Arc::new(Upstream {
            socket: UdpSocket::from_std(socket)?,
            activity: Arc::new(AtomicU64::new(start.elapsed().as_secs())),
        });
        let (reply_socket, listener) = (upstream.clone(), self.listener.clone());
        self.sessions.insert(
            key,
            &upstream,
            route.clone(),
            permit,
            move |policy| async move {
                reply::pump(
                    &reply_socket.socket,
                    &reply_socket.activity,
                    || start.elapsed().as_secs(),
                    reply::Mode::Direct { target, policy },
                    |packet| reply_address.send_to(&listener, peer, packet),
                )
                .await
            },
        );
        Ok(())
    }
}

// PPv2 describes a datagram, including empty ones. Charge the wire size
// against pacing and only the application bytes against raw traffic.
async fn send_datagram(
    stop: &CancellationToken,
    route: &UdpRouteConfig,
    key: SessionKey,
    payload: &[u8],
    socket: &SockRef<'_>,
) -> io::Result<()> {
    let framed = route
        .proxy
        .encode_datagram(key.peer, key.local, payload)
        .map_err(io::Error::other)?;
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
    async fn every_direct_packet_carries_endpoints_and_only_payload_is_metered() {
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
            for payload in [b"one".as_slice(), b"", b"two"] {
                send_datagram(&stop, &route, key, payload, &SockRef::from(&sender))
                    .await
                    .unwrap();
                let mut buf = [0_u8; 128];
                let n = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[..n], wrap_udp_ppv2(peer, local, payload).unwrap());
            }
            let delta = metrics.drain_delta();
            assert_eq!((delta.raw_in, delta.raw_out), (6, 0));
        }
    }
}
