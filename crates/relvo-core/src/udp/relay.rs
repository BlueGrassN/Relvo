use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::net::UdpSocket;
use tokio::task::{AbortHandle, Id, JoinError, JoinSet};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{Shard, UdpProxyConfig};
use crate::guard::{GuardError, GuardModule, GuardPermit};
use crate::metrics::UdpSessionGauge;
#[cfg(test)]
use crate::peek::PeekPolicy;
use crate::sockopt::{SocketOptions, bind_udp};

mod binding;
mod drain;
mod reload;
pub(super) mod reply;
pub use reload::{UdpReloadHandle, UdpRouteConfig};

/// Default bounded retire drain for UDP listeners: sessions may keep
/// forwarding at most this long after `retire` before the hard stop.
pub(crate) const DEFAULT_UDP_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Settings for one listen endpoint and its resolved direct target.
pub struct UdpRelayConfig {
    pub target: SocketAddr,
    pub workers: NonZeroUsize,
    /// Total session capacity across the listener's receive queues.
    pub capacity: NonZeroUsize,
    pub idle: NonZeroU64,
    pub guard: Arc<GuardModule>,
    pub proxy: UdpProxyConfig,
    pub allow_private_lan: bool,
    pub egress_bind_ip: Option<IpAddr>,
    pub listener_options: SocketOptions,
}

/// A direct UDP relay whose workers are bound before serving packets.
pub struct UdpRelay {
    sockets: Vec<std::net::UdpSocket>,
    routes: UdpReloadHandle,
    capacity: NonZeroUsize,
    idle: NonZeroU64,
    drain_timeout: Duration,
}

impl UdpRelay {
    /// Overrides the retire-drain deadline (default 30s); call before
    /// `run`. Zero makes retirement an immediate hard stop.
    #[must_use]
    pub fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.drain_timeout = drain_timeout;
        self
    }

    /// Obtain the publication handle before passing the relay to `run`.
    #[must_use]
    pub fn reload_handle(&self) -> UdpReloadHandle {
        self.routes.clone()
    }

    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.sockets.len()
    }

    /// Serve until cancellation, then close all associations immediately.
    pub async fn run(self, cancel: CancellationToken) -> io::Result<()> {
        self.run_with_drain(cancel, CancellationToken::new()).await
    }
}

pub(super) struct Upstream {
    socket: UdpSocket,
    activity: Arc<AtomicU64>,
}

struct DirectSession {
    // A finished reply task releases its socket even if the shard still has its entry.
    upstream: Weak<Upstream>,
    replies: AbortHandle,
    // Route this session was authorized under. Replaced in place when a
    // newer route keeps the same forwarding endpoint (see `advance_route`).
    route: Arc<ArcSwap<UdpRouteConfig>>,
    // Owned by the shard entry (not the reply task) so eviction releases
    // the guard quota synchronously, without waiting for task unwind.
    permit: GuardPermit,
    gauge: Option<UdpSessionGauge>,
}

impl Drop for DirectSession {
    fn drop(&mut self) {
        self.replies.abort();
    }
}

/// One UDP association: the claimed (or physical) client/destination
/// endpoints plus the physical transport peer that delivered the
/// packets. The transport belongs to the key because replies are
/// routed to the physical sender's reply address; the same claimed
/// client arriving via a different proxy/socket is a new association
/// with its own permit and upstream, never a reuse of the first
/// sender's session. Guard quota still keys on the claimed client.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SessionKey {
    peer: SocketAddr,
    local: SocketAddr,
    transport: SocketAddr,
}

struct DirectSessions {
    socket_buffer: Option<usize>,
    shard: Shard<DirectSession, SessionKey>,
    replies: JoinSet<io::Result<()>>,
    reply_exits: TaskTracker,
    reply_keys: HashMap<Id, SessionKey>,
    capacity_drops: u64,
}

/// Outcome of resolving one packet against the latest published route.
pub(super) enum SessionForward {
    /// No live session for the key; the caller may admit a new one.
    Missing,
    /// The session was evicted by the route update; drop this packet. The
    /// next packet from the peer opens a fresh session under the new route.
    Evict,
    /// Only the previously validated, connected destination is reachable.
    Forward { upstream: Arc<Upstream> },
}

impl DirectSessions {
    fn new(capacity: NonZeroUsize, socket_buffer: Option<usize>) -> Self {
        Self {
            socket_buffer,
            shard: Shard::new(capacity),
            replies: JoinSet::new(),
            reply_exits: TaskTracker::new(),
            reply_keys: HashMap::new(),
            capacity_drops: 0,
        }
    }

    fn bind_upstream(&self, route: &UdpRouteConfig) -> io::Result<std::net::UdpSocket> {
        let wildcard = if route.target.is_ipv4() {
            IpAddr::from([0; 4])
        } else {
            IpAddr::from([0; 16])
        };
        let addr = SocketAddr::new(route.egress_bind_ip.unwrap_or(wildcard), 0);
        let options = SocketOptions {
            recv_buffer_size: self.socket_buffer,
            send_buffer_size: self.socket_buffer,
            ..Default::default()
        };
        let socket = bind_udp(addr, &options)?;
        // Direct single-target upstream: connect so the kernel drops
        // forged-source datagrams before forwarding or idle refresh. The
        // pktinfo listener sockets are separate and unaffected.
        socket.connect(route.target)?;
        Ok(socket)
    }

    #[cfg(test)]
    fn active(&mut self, key: SessionKey) -> Option<Arc<Upstream>> {
        self.active_with_route(key).map(|(upstream, _)| upstream)
    }

    fn active_with_route(
        &mut self,
        key: SessionKey,
    ) -> Option<(Arc<Upstream>, arc_swap::Guard<Arc<UdpRouteConfig>>)> {
        let session = self.shard.get(key)?;
        let upstream = session
            .upstream
            .upgrade()
            .filter(|_| !session.replies.is_finished());
        if upstream.is_none() {
            drop(self.shard.remove(key));
            return None;
        }
        let route = session.route.load();
        upstream.map(|upstream| (upstream, route))
    }

    /// Resolves one packet against the latest published route. The packet
    /// path already took a lock-free `ArcSwap` snapshot. Only a different
    /// publication from the session's recorded route enters the slow path.
    /// Identical snapshots keep the validated connected socket. A lagging
    /// session is rechecked against the new route: a forbidden or changed
    /// target, a changed egress bind or upstream proxy mode, or a deny /
    /// exhausted guard under a *different* occupancy ledger evicts the session
    /// (entry dropped synchronously: reply task aborted, permit released,
    /// upstream released with the task) and the triggering packet is
    /// dropped. When only policy fields changed (same checked target and
    /// egress, same upstream proxy mode), the session migrates in place:
    /// it keeps its slot if both policies share the live ledger, otherwise
    /// it acquires a permit from the new guard. Its route pointer is updated
    /// and this packet forwards over the existing connected upstream socket.
    fn advance_route(
        &mut self,
        key: SessionKey,
        latest: &Arc<UdpRouteConfig>,
    ) -> io::Result<SessionForward> {
        let Some((upstream, current)) = self.active_with_route(key) else {
            return Ok(SessionForward::Missing);
        };
        // Identical immutable publication, already validated immediately before
        // connect. Never treat a reused/saturated version as identity.
        if Arc::ptr_eq(&current, latest) {
            return Ok(SessionForward::Forward { upstream });
        }
        let evict = |sessions: &mut Self, reason: &'static str| {
            tracing::warn!(
                from_version = current.version,
                to_version = latest.version,
                reason,
                "UDP session evicted by route update"
            );
            drop(sessions.shard.remove(key));
            Ok(SessionForward::Evict)
        };
        let Ok(new_target) = latest.checked_target() else {
            return evict(self, "target forbidden by new route");
        };
        let Ok(old_target) = current.checked_target() else {
            return evict(self, "target forbidden by session route");
        };
        if old_target != new_target {
            return evict(self, "target changed");
        }
        if current.egress_bind_ip != latest.egress_bind_ip {
            return evict(self, "egress bind changed");
        }
        if current.proxy.send_v2 != latest.proxy.send_v2 {
            return evict(self, "upstream proxy mode changed");
        }
        if !current.guard.same_policy(&latest.guard)
            || (latest.guard.policy.is_some() && !current.guard.shares_occupancy(&latest.guard))
        {
            return evict(self, "admission policy changed");
        }
        let migrated_permit = if Arc::ptr_eq(&current.guard, &latest.guard) {
            // Same immutable guard module: its source policy and counters
            // are unchanged, so the held permit stays valid. (Guard modules
            // have no post-construction mutators.)
            None
        } else if current.guard.shares_occupancy(&latest.guard) {
            // An admitted association already occupies exactly one slot in
            // the same ledger. Recheck its source policy, but don't try to
            // double-acquire at cap. Lower limits gate new associations.
            if latest.guard.check_source(key.peer.ip()).is_err() {
                return evict(self, "source denied by new guard");
            }
            None
        } else {
            match latest.guard.try_acquire_ip(key.peer.ip()) {
                Ok(permit) => Some(permit),
                Err(GuardError::SourceDenied(_)) => {
                    return evict(self, "source denied by new guard");
                }
                Err(GuardError::ConnectionLimitReached) => {
                    return evict(self, "new guard limit reached");
                }
                Err(_) => return evict(self, "source rejected by new guard"),
            }
        };
        let Some(session) = self.shard.get_mut(key) else {
            return Ok(SessionForward::Missing);
        };
        if let Some(permit) = migrated_permit {
            // Dropping the replaced permit releases the old guard's slot
            // synchronously, after the new one was acquired above.
            session.permit = permit;
        }
        UdpSessionGauge::migrate(&mut session.gauge, latest.metrics.as_ref());
        session.route.store(latest.clone());
        Ok(SessionForward::Forward { upstream })
    }

    fn insert<F: Future<Output = io::Result<()>> + Send + 'static>(
        &mut self,
        key: SessionKey,
        upstream: &Arc<Upstream>,
        route: Arc<UdpRouteConfig>,
        permit: GuardPermit,
        reply: impl FnOnce(Arc<ArcSwap<UdpRouteConfig>>) -> F,
    ) {
        let gauge = route.metrics.as_ref().map(UdpSessionGauge::track);
        let route = Arc::new(ArcSwap::from(route));
        let termination = crate::traits::ConnPermit::termination(&permit);
        let pump = reply(route.clone());
        let reply = self.reply_exits.track_future(async move {
            tokio::select! {
                biased;
                () = crate::traits::terminated(termination.as_ref()) => Ok(()),
                result = pump => result,
            }
        });
        let replies = self.replies.spawn(reply);
        self.reply_keys.insert(replies.id(), key);
        let session = DirectSession {
            upstream: Arc::downgrade(upstream),
            replies,
            gauge,
            route,
            permit,
        };
        // Replacing or evicting here drops the returned session synchronously,
        // releasing its permit before any later acquire needs the slot.
        drop(self.shard.insert(key, upstream.activity.clone(), session));
    }

    fn at_capacity(&self) -> bool {
        self.shard.entries.len() == self.shard.capacity.get()
    }

    /// Removes the least recently active session. Dropping the result
    /// releases its guard permit synchronously.
    fn evict_oldest(&mut self) -> Option<DirectSession> {
        self.shard.pop_oldest(u64::MAX)
    }

    fn note_capacity_drop(&mut self) {
        self.capacity_drops = self.capacity_drops.saturating_add(1);
        if self.capacity_drops == 1 || self.capacity_drops.is_multiple_of(1024) {
            tracing::warn!(
                drops = self.capacity_drops,
                "UDP session capacity reached; dropping new session"
            );
        }
    }

    fn reap(&mut self, result: Result<(Id, io::Result<()>), JoinError>) {
        let id = result.map_or_else(|error| error.id(), |(id, _)| id);
        if let Some(key) = self.reply_keys.remove(&id)
            && self
                .shard
                .get(key)
                .is_some_and(|session| session.replies.id() == id)
        {
            drop(self.shard.remove(key));
        }
    }

    fn can_open(&self) -> bool {
        // Each reply task owns one upstream fd. Leave one slot for an eviction handoff.
        self.replies.len() <= self.shard.capacity.get()
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::num::NonZeroU32;

    #[cfg(target_os = "linux")]
    use socket2::SockRef;

    use super::*;
    use crate::guard::SourceIpPolicy;

    fn test_route(
        guard: Arc<GuardModule>,
        target: SocketAddr,
        allow_private_lan: bool,
        version: u64,
    ) -> Arc<UdpRouteConfig> {
        Arc::new(UdpRouteConfig {
            target,
            guard,
            proxy: UdpProxyConfig::default(),
            allow_private_lan,
            egress_bind_ip: None,
            peek: PeekPolicy::default(),
            rate_buckets: None,
            metrics: None,
            idle_override: None,
            version,
        })
    }

    async fn test_upstream() -> (Arc<Upstream>, SocketAddr) {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let peer = socket.local_addr().unwrap();
        let upstream = Arc::new(Upstream {
            socket,
            activity: Arc::new(AtomicU64::new(0)),
        });
        (upstream, peer)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn socket_budget_on_fresh_upstream_preserves_egress_bind_and_exclusive_port() {
        let local = std::net::Ipv4Addr::LOCALHOST;
        let reference = std::net::UdpSocket::bind((local, 0)).unwrap();
        let control = SockRef::from(&reference);
        let buffers =
            |s: &SockRef<'_>| (s.recv_buffer_size().unwrap(), s.send_buffer_size().unwrap());
        let defaults = buffers(&control);
        let route = UdpRouteConfig {
            target: ([127, 0, 0, 1], 443).into(),
            guard: Arc::new(GuardModule::default()),
            proxy: UdpProxyConfig::default(),
            allow_private_lan: true,
            egress_bind_ip: Some(local.into()),
            peek: PeekPolicy::default(),
            rate_buckets: None,
            metrics: None,
            idle_override: None,
            version: 1,
        };
        let mut different_receive = false;
        let mut different_send = false;
        for hint in [None, Some(4096), Some(65536)] {
            if let Some(bytes) = hint {
                control.set_recv_buffer_size(bytes).unwrap();
                control.set_send_buffer_size(bytes).unwrap();
            }
            let sessions = DirectSessions::new(NonZeroUsize::MIN, hint);
            let socket = sessions.bind_upstream(&route).unwrap();
            assert_eq!(socket.local_addr().unwrap().ip(), IpAddr::V4(local));
            let upstream = SockRef::from(&socket);
            assert!(!upstream.reuse_port().unwrap());
            let expected = buffers(&control);
            assert_eq!(buffers(&upstream), expected);
            different_receive |= expected.0 != defaults.0;
            different_send |= expected.1 != defaults.1;
        }
        assert!(
            different_receive && different_send,
            "indistinguishable controls"
        );
    }

    #[tokio::test]
    async fn finished_udp_reply_releases_permit_before_same_peer_repair() {
        let mut sessions = DirectSessions::new(NonZeroUsize::MIN, None);
        let guard = Arc::new(GuardModule::new(
            SourceIpPolicy::default(),
            Some(NonZeroU32::MIN),
        ));
        let (upstream, peer) = test_upstream().await;
        let mut route = test_route(guard.clone(), ([198, 18, 0, 1], 1234).into(), true, 1);
        let metrics = Arc::new(crate::metrics::RuleMetrics::default());
        Arc::get_mut(&mut route).unwrap().metrics = Some(metrics.clone());
        let key = SessionKey {
            peer,
            local: peer,
            transport: peer,
        };
        sessions.insert(
            key,
            &upstream,
            route.clone(),
            guard.try_acquire_ip(peer.ip()).unwrap(),
            |_| async { Ok(()) },
        );
        assert_eq!(metrics.active_udp_sessions.load(), 1);
        let finished = sessions.replies.join_next_with_id().await.unwrap();
        assert!(finished.is_ok());
        let stale_id = finished.as_ref().ok().map(|(id, _)| *id);
        // The permit lives in the shard entry; reaping removes the entry and
        // releases it synchronously.
        sessions.reap(finished);
        assert_eq!(guard.active_connections(), 0);
        assert_eq!(metrics.active_udp_sessions.load(), 0);
        assert!(sessions.active(key).is_none());

        let permit = guard.try_acquire_ip(peer.ip()).unwrap();
        sessions.insert(key, &upstream, route, permit, |_| pending());
        if let Some(id) = stale_id {
            sessions.reap(Ok((id, Ok(()))));
        }
        assert!(sessions.active(key).is_some());
        assert_eq!(guard.active_connections(), 1);
        assert_eq!(metrics.active_udp_sessions.load(), 1);
    }

    #[tokio::test]
    async fn evicting_oldest_session_releases_its_permit_synchronously() {
        let mut sessions = DirectSessions::new(NonZeroUsize::MIN, None);
        let guard = Arc::new(GuardModule::new(
            SourceIpPolicy::default(),
            Some(NonZeroU32::MIN),
        ));
        let (upstream, peer) = test_upstream().await;
        let mut route = test_route(guard.clone(), ([198, 18, 0, 1], 1234).into(), true, 1);
        let metrics = Arc::new(crate::metrics::RuleMetrics::default());
        Arc::get_mut(&mut route).unwrap().metrics = Some(metrics.clone());
        let key = SessionKey {
            peer,
            local: peer,
            transport: peer,
        };
        sessions.insert(
            key,
            &upstream,
            route,
            guard.try_acquire_ip(peer.ip()).unwrap(),
            |_| pending(),
        );
        assert_eq!(guard.active_connections(), 1);
        assert_eq!(metrics.active_udp_sessions.load(), 1);
        assert!(sessions.at_capacity());
        // Eviction must free the only permit slot before a new acquire,
        // even though the aborted reply task has not been reaped yet.
        drop(sessions.evict_oldest());
        assert_eq!(guard.active_connections(), 0);
        assert_eq!(metrics.active_udp_sessions.load(), 0);
        let _permit = guard.try_acquire_ip(peer.ip()).unwrap();
    }

    #[test]
    fn clearing_udp_idle_override_restores_the_listener_default() {
        let target = ([198, 18, 0, 1], 9999).into();
        let initial = test_route(Arc::new(GuardModule::default()), target, true, 1);
        let mut route = (*initial).clone();
        route.idle_override = Some(Duration::from_secs(1));
        let routes = UdpReloadHandle::new(route).unwrap();
        let mut reader = routes.reader();
        let default = NonZeroU64::new(60).unwrap();
        assert_eq!(reader.load().effective_idle_secs(default).get(), 1);
        routes.publish((*initial).clone()).unwrap();
        assert_eq!(reader.load().effective_idle_secs(default), default);
    }

    #[test]
    fn queue_readers_revalidate_when_the_generation_is_saturated() {
        let target = ([198, 18, 0, 1], 9999).into();
        let guard = Arc::new(GuardModule::default());
        let initial = test_route(guard, target, true, u64::MAX);
        let routes = UdpReloadHandle::new((*initial).clone()).unwrap();
        let mut first = routes.reader();
        let mut second = routes.reader();
        let prior = first.load().clone();
        assert!(Arc::ptr_eq(&prior, second.load()));
        let mut update = (*initial).clone();
        update.idle_override = Some(Duration::from_secs(45));
        routes.publish_validated(update);
        assert_eq!(first.load().version, prior.version);
        assert!(!Arc::ptr_eq(&prior, first.load()));
        assert_eq!(second.load().idle_override, Some(Duration::from_secs(45)));
        assert!(Arc::ptr_eq(first.load(), second.load()));
    }

    #[tokio::test]
    async fn route_advance_evicts_when_new_route_forbids_session_target() {
        let mut sessions = DirectSessions::new(NonZeroUsize::MIN, None);
        let guard = Arc::new(GuardModule::default());
        let (upstream, peer) = test_upstream().await;
        let key = SessionKey {
            peer,
            local: peer,
            transport: peer,
        };
        let target: SocketAddr = ([198, 18, 0, 1], 9999).into();
        let old = test_route(guard.clone(), target, true, 1);
        sessions.insert(
            key,
            &upstream,
            old,
            guard.try_acquire_ip(peer.ip()).unwrap(),
            |_| pending(),
        );
        // Same target, but the new route forbids it (198.18.0.0/15 benchmark
        // space with `allow_private_lan = false`): the session must be evicted
        // and its permit released synchronously.
        let tightened = test_route(guard.clone(), target, false, 2);
        assert!(matches!(
            sessions.advance_route(key, &tightened).unwrap(),
            SessionForward::Evict
        ));
        assert_eq!(guard.active_connections(), 0);
        assert!(sessions.active(key).is_none());
    }

    #[tokio::test]
    async fn route_advance_migrates_permit_when_only_guard_changes() {
        let mut sessions = DirectSessions::new(NonZeroUsize::MIN, None);
        let guard_old = Arc::new(GuardModule::default());
        let guard_new = Arc::new(GuardModule::default());
        let (upstream, peer) = test_upstream().await;
        let key = SessionKey {
            peer,
            local: peer,
            transport: peer,
        };
        let target: SocketAddr = ([198, 18, 0, 1], 9999).into();
        let old = test_route(guard_old.clone(), target, true, 1);
        sessions.insert(
            key,
            &upstream,
            old,
            guard_old.try_acquire_ip(peer.ip()).unwrap(),
            |_| pending(),
        );
        let latest = test_route(guard_new.clone(), target, true, 2);
        match sessions.advance_route(key, &latest).unwrap() {
            SessionForward::Forward { .. } => {
                assert_eq!(sessions.active_with_route(key).unwrap().1.target, target);
            }
            _ => panic!("expected forward after policy-only route update"),
        }
        assert_eq!(guard_old.active_connections(), 0);
        assert_eq!(guard_new.active_connections(), 1);
        // Same version again: fast path, no second acquire.
        assert!(matches!(
            sessions.advance_route(key, &latest).unwrap(),
            SessionForward::Forward { .. }
        ));
        assert_eq!(guard_new.active_connections(), 1);
    }

    #[tokio::test]
    async fn shared_occupancy_keeps_udp_slot_at_cap_but_applies_new_source_policy() {
        use crate::guard::{GuardConfig, GuardOccupancy};

        let mut sessions = DirectSessions::new(NonZeroUsize::MIN, None);
        let ledger = Arc::new(GuardOccupancy::default());
        let limited = GuardConfig {
            max_concurrent: Some(NonZeroU32::MIN),
            max_concurrent_per_ip: Some(NonZeroU32::MIN),
        };
        let (upstream, peer) = test_upstream().await;
        let key = SessionKey {
            peer,
            local: peer,
            transport: peer,
        };
        let generation = |policy, version| {
            test_route(
                Arc::new(GuardModule::with_occupancy(policy, limited, ledger.clone())),
                ([198, 18, 0, 1], 9999).into(),
                true,
                version,
            )
        };
        let first = generation(SourceIpPolicy::default(), 1);
        sessions.insert(
            key,
            &upstream,
            first.clone(),
            first.guard.try_acquire_ip(peer.ip()).unwrap(),
            |_| pending(),
        );
        let next = generation(SourceIpPolicy::default(), 2);
        assert!(matches!(
            sessions.advance_route(key, &next).unwrap(),
            SessionForward::Forward { upstream: retained, .. } if Arc::ptr_eq(&retained, &upstream)
        ));
        assert_eq!(next.guard.active_connections(), 1);
        assert_eq!(
            next.guard.try_acquire_ip(peer.ip()).unwrap_err(),
            GuardError::ConnectionLimitReached
        );
        let denied = generation(SourceIpPolicy::parse(&[], &["127.0.0.1"]).unwrap(), 3);
        assert!(matches!(
            sessions.advance_route(key, &denied).unwrap(),
            SessionForward::Evict
        ));
        assert_eq!(next.guard.active_connections(), 0);
        assert!(sessions.active(key).is_none());
    }

    #[tokio::test]
    async fn udp_retirement_handoff_is_bounded_until_reply_task_is_reaped() {
        let mut sessions = DirectSessions::new(NonZeroUsize::MIN, None);
        let old = sessions.replies.spawn(pending());
        assert!(sessions.can_open());
        old.abort();
        let replacement = sessions.replies.spawn(pending());
        assert!(!sessions.can_open());
        assert!(
            sessions
                .replies
                .join_next()
                .await
                .unwrap()
                .unwrap_err()
                .is_cancelled()
        );
        assert!(sessions.can_open());
        assert!(!replacement.is_finished());
    }
}
