//! Submit equal-size packets together only on an existing connected socket.
//! A new session or publication ends the prefix before it can mutate a shard.
use std::io::{self, IoSlice};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use arc_swap::{ArcSwap, Cache};
use nix::errno::Errno;
use nix::sys::socket::{ControlMessage, MsgFlags, getsockopt, sendmsg, sockopt::UdpGsoSegment};
use socket2::SockRef;
use tokio::time::Instant;

use super::super::super::{DirectSessions, SessionKey, UdpRouteConfig, Upstream, reply};
use super::{Packet, Reader, SLOTS, plain};
use crate::udp::touch;

// Conservative bound for IPv4 and IPv6. Larger and empty datagrams
// remain intact on the ordinary path.
pub(super) const MAX_AGGREGATE: usize = 65_507;

impl Reader {
    pub(in super::super) fn forward_prefix(
        &mut self,
        packets: &[Packet],
        route: &mut Cache<&ArcSwap<UdpRouteConfig>, Arc<UdpRouteConfig>>,
        sessions: &DirectSessions,
        start: Instant,
    ) -> usize {
        if packets.len() < 2 || self.segmented == Some(false) {
            return 0;
        }
        let policy = route.load().clone();
        if !plain(&policy) {
            return 0;
        }
        let mut targets: [Option<Arc<Upstream>>; SLOTS] = [const { None }; SLOTS];
        let mut previous = None;
        let mut count = 0;
        for (packet, slot) in packets.iter().zip(&mut targets) {
            // Recheck identity even for adjacent packets from the same peer.
            // A changed route always passes through advance_route in forward().
            if !Arc::ptr_eq(&policy, route.load()) {
                break;
            }
            let key = SessionKey {
                peer: packet.peer,
                local: packet.reply.local_addr(),
                transport: packet.peer,
            };
            // Only this worker owns the shard, and this synchronous turn
            // holds an immutable borrow. Avoid hashing three addresses for
            // adjacent packets without caching any authorization decision.
            let session = if let Some((last, session)) = previous
                && last == key
            {
                session
            } else {
                let Some(session) = sessions.shard.get(key) else {
                    break;
                };
                previous = Some((key, session));
                session
            };
            if !Arc::ptr_eq(&policy, &session.route.load()) || session.replies.is_finished() {
                break;
            }
            let Some(upstream) = session.upstream.upgrade() else {
                break;
            };
            *slot = Some(upstream);
            count += 1;
        }
        for index in 0..count {
            let Some(upstream) = targets[index].take() else {
                continue;
            };
            let mut parts = [IoSlice::new(&[]); SLOTS];
            parts[0] = IoSlice::new(packets[index].payload());
            let len = parts[0].len();
            let mut used = 1;
            for next in index + 1..count {
                if targets[next]
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(s, &upstream))
                {
                    // Never skip an incompatible packet on the same socket:
                    // that would let a later segment overtake it.
                    if len == 0 || packets[next].len != len || (used + 1) * len > MAX_AGGREGATE {
                        break;
                    }
                    parts[used] = IoSlice::new(packets[next].payload());
                    used += 1;
                    targets[next] = None;
                }
            }
            self.submit(&upstream, &policy, &parts[..used], start, segmented);
        }
        count
    }

    fn submit(
        &mut self,
        target: &Upstream,
        policy: &UdpRouteConfig,
        parts: &[IoSlice<'_>],
        start: Instant,
        submit_segments: impl FnOnce(&Upstream, &[IoSlice<'_>], u16) -> nix::Result<usize>,
    ) {
        if parts.len() > 1
            && let Ok(segment) = u16::try_from(parts[0].len())
            && *self
                .segmented
                .get_or_insert_with(|| supports_gso(&target.socket))
        {
            match submit_segments(target, parts, segment) {
                Ok(sent) => {
                    let expected = parts.len() * usize::from(segment);
                    self.record(target, policy, Ok(sent), expected, start);
                    return;
                }
                Err(error) => {
                    // A failed datagram syscall accepted no bytes. Retry each
                    // part intact, including on paths without segmentation.
                    if matches!(
                        error,
                        Errno::ENOPROTOOPT | Errno::EOPNOTSUPP | Errno::ENOSYS
                    ) {
                        self.segmented = Some(false);
                    }
                    tracing::debug!(%error, "UDP segmentation unavailable, retrying individually");
                }
            }
        }
        for part in parts {
            let result = SockRef::from(&target.socket).send(part);
            self.record(target, policy, result, part.len(), start);
        }
    }

    fn record(
        &mut self,
        target: &Upstream,
        policy: &UdpRouteConfig,
        sent: io::Result<usize>,
        expected: usize,
        start: Instant,
    ) {
        match sent.and_then(|n| reply::record_upload(policy, n, expected, expected)) {
            Ok(()) => touch(&target.activity, start.elapsed().as_secs()),
            Err(error) => {
                self.failures = self.failures.saturating_add(1);
                if self.failures == 1 || self.failures.is_multiple_of(1024) {
                    tracing::warn!(%error, failures = self.failures, "UDP send failed");
                }
            }
        }
    }
}

// Probe before sending any aggregate. An older kernel may not interpret
// UDP_SEGMENT control messages, which would lose datagram boundaries.
pub(super) fn supports_gso(socket: &tokio::net::UdpSocket) -> bool {
    match getsockopt(socket, UdpGsoSegment) {
        Ok(0) => true,
        Ok(setting) => {
            tracing::warn!(setting, "unexpected default UDP segmentation");
            false
        }
        Err(error) => {
            tracing::debug!(%error, "UDP segmentation feature unavailable");
            false
        }
    }
}

fn segmented(target: &Upstream, parts: &[IoSlice<'_>], segment: u16) -> nix::Result<usize> {
    sendmsg::<()>(
        target.socket.as_raw_fd(),
        parts,
        &[ControlMessage::UdpGsoSegments(&segment)],
        MsgFlags::MSG_DONTWAIT,
        None,
    )
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::guard::GuardModule;
    use crate::metrics::RuleMetrics;
    use crate::udp::relay::drain::batch::Batch;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    fn policy(target: SocketAddr) -> UdpRouteConfig {
        UdpRouteConfig {
            target,
            guard: Arc::new(GuardModule::default()),
            allow_private_lan: true,
            egress_bind_ip: None,
            proxy: crate::udp::UdpProxyConfig::default(),
            peek: crate::peek::PeekPolicy::default(),
            rate_buckets: None,
            metrics: Some(Arc::new(RuleMetrics::default())),
            idle_override: None,
            version: 1,
        }
    }

    async fn socket() -> UdpSocket {
        UdpSocket::bind(("127.0.0.1", 0)).await.unwrap()
    }

    #[tokio::test]
    async fn failed_group_retries_in_order_and_never_charges_a_short_write() {
        let backend = socket().await;
        let config = policy(backend.local_addr().unwrap());
        let metrics = config.metrics.as_ref().unwrap();
        let upstream = Upstream {
            socket: socket().await,
            activity: Arc::new(AtomicU64::new(0)),
        };
        upstream.socket.connect(config.target).await.unwrap();
        let mut reader = Reader::new(config.target, None);
        reader.segmented = Some(true);
        let parts = [IoSlice::new(b"one"), IoSlice::new(b"two")];
        let start = Instant::now() - Duration::from_secs(2);
        reader.submit(&upstream, &config, &parts, start, |_, _, _| Ok(5));
        assert_eq!(reader.failures, 1);
        assert_eq!(metrics.wire_totals(), (0, 0));
        assert_eq!(upstream.activity.load(Ordering::Relaxed), 0);

        reader.submit(&upstream, &config, &parts, start, |_, _, segment| {
            assert_eq!(segment, 3);
            Err(Errno::EOPNOTSUPP)
        });
        assert_eq!(reader.segmented, Some(false));
        assert_eq!(metrics.wire_totals(), (6, 6));
        assert_eq!(metrics.raw_in.load(), 6);
        assert!(upstream.activity.load(Ordering::Relaxed) >= 2);
        let mut data = [0; 16];
        for part in parts {
            let len = timeout(Duration::from_secs(2), backend.recv(&mut data))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(data[..len], part[..]);
        }
        assert_eq!(
            backend.try_recv(&mut data).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn real_segments_arrive_as_individual_datagrams_on_a_connected_socket() {
        let backend = socket().await;
        let upstream = Upstream {
            socket: socket().await,
            activity: Arc::new(AtomicU64::new(0)),
        };
        let target = backend.local_addr().unwrap();
        upstream.socket.connect(target).await.unwrap();
        let cfg = policy(target);
        let mut reader = Reader::new(target, None);
        let data: [_; SLOTS] = std::array::from_fn(|i| [u8::try_from(i).unwrap(); 1200]);
        let parts = data.each_ref().map(|bytes| IoSlice::new(bytes));
        let mut successful = false;
        reader.submit(
            &upstream,
            &cfg,
            &parts,
            Instant::now(),
            |target, parts, len| {
                let result = segmented(target, parts, len);
                successful = result.is_ok();
                result
            },
        );
        if supports_gso(&upstream.socket) {
            assert!(
                successful,
                "kernel advertises UDP_SEGMENT but submission failed"
            );
        }
        let mut buffer = [0; 2048];
        for expected in data {
            let len = timeout(Duration::from_secs(2), backend.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buffer[..len], expected);
        }
        let bytes = 1200 * SLOTS as u64;
        assert_eq!(cfg.metrics.unwrap().wire_totals(), (bytes, bytes));
    }

    #[test]
    fn unlimited_signed_user_batches_only_without_callbacks_or_active_limits() {
        use crate::guard::UserBudgets;
        use crate::tcp::pacing::RateBuckets;
        use uuid::Uuid;

        let mut users = UserBudgets::default();
        let (user, rule) = (Uuid::new_v4(), Uuid::new_v4());
        let mut route = policy(([127, 0, 0, 1], 1234).into());
        let owner = users.policy(user, rule, [0, 0], None);
        route.guard = Arc::new(GuardModule::default().with_flow_policy(owner.clone()));
        let live = Arc::new(RateBuckets::new(0, 0, 0));
        route.rate_buckets = Some(live.clone());
        assert!(plain(&route));
        for cap in [[1, 0], [0, 1]] {
            let update = users.policy(user, rule, cap, None);
            assert!(Arc::ptr_eq(&owner, &update));
            assert!(!plain(&route));
        }
        let update = users.policy(user, rule, [0, 0], None);
        assert!(Arc::ptr_eq(&owner, &update));
        assert!(plain(&route));
        live.download.set_rate_bps(1);
        assert!(!plain(&route));
        live.download.set_rate_bps(0);
        assert!(plain(&route));
        let extra = users.policy(user, rule, [0, 0], Some(owner));
        route.guard = Arc::new(GuardModule::default().with_flow_policy(extra));
        assert!(!plain(&route));
    }

    #[tokio::test]
    async fn read_budget_respects_memory_profile_pacing_proxy_and_inflight_lease() {
        let listener = socket().await;
        let addr = listener.local_addr().unwrap();
        let mut cfg = policy(addr);
        let mut reader = Reader::new(addr, None);
        let limited = Reader::new(addr, Some(4096))
            .receive(&listener, &cfg, SLOTS)
            .unwrap();
        assert!(limited.is_none());
        cfg.proxy.trusted_proxies = Some(Vec::new());
        assert!(reader.receive(&listener, &cfg, SLOTS).unwrap().is_none());
        cfg.proxy.trusted_proxies = None;
        cfg.rate_buckets = Some(Arc::new(crate::tcp::pacing::RateBuckets::new(1, 1, 1)));
        assert!(reader.receive(&listener, &cfg, SLOTS).unwrap().is_none());
        cfg.rate_buckets = None;
        let inflight = Batch::take().unwrap();
        assert!(reader.receive(&listener, &cfg, SLOTS).unwrap().is_none());
        drop(inflight);

        let client = socket().await;
        for i in 0..8 {
            client.send_to(&[i], addr).await.unwrap();
        }
        timeout(Duration::from_secs(2), listener.readable())
            .await
            .unwrap()
            .unwrap();
        for base in [0, 4] {
            let batch = reader.receive(&listener, &cfg, 4).unwrap().unwrap();
            assert_eq!(batch.packets().len(), 4);
            for (i, packet) in batch.packets().iter().enumerate() {
                assert_eq!(packet.peer, client.local_addr().unwrap());
                assert_eq!(packet.reply.local_addr(), addr);
                assert_eq!(packet.payload(), [base + u8::try_from(i).unwrap()]);
            }
        }
    }
}
