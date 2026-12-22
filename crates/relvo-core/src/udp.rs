use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::io;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::metrics::RuleMetrics;
use bytes::Bytes;
use ipnet::IpNet;
use relvo_transport::proxy_proto::{
    ProxyProtoError, unwrap_udp_ppv2_endpoints, wire_endpoints, wrap_udp_ppv2,
};
use socket2::SockRef;
use tokio::net::UdpSocket;

pub(crate) mod mux;
mod pktinfo;
mod pump;
pub use pump::pump_udp_stream;
pub(crate) use pump::{pump_with_pacing, pump_with_progress};
mod relay;
pub(crate) use relay::DEFAULT_UDP_DRAIN_TIMEOUT;

pub use relay::{UdpRelay, UdpRelayConfig, UdpReloadHandle, UdpRouteConfig};

const MAX_UDP_PORTS: usize = 256;

type UdpEndpoints = (SocketAddr, SocketAddr);

/// High-PPS UDP relay and UDP-over-stream tunnel pump.
#[derive(Debug, Default)]
pub struct UdpModule;

#[derive(Debug, Clone, Copy)]
pub enum PortMapping {
    /// The target port increases by the same offset as the listen port.
    OneToOne(u16),
    /// All listen ports route to this target port.
    ManyToOne(u16),
}

/// Expands a configured port range after checking the rule limit and remaining port allowance.
pub fn expand_udp_ports(
    listen: RangeInclusive<u16>,
    mapping: PortMapping,
    port_limit: usize,
) -> io::Result<Vec<(u16, u16)>> {
    let width = listen.clone().count();
    if width == 0 || *listen.start() == 0 || width > port_limit.min(MAX_UDP_PORTS) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid UDP port range",
        ));
    }
    let (target, offset) = match mapping {
        PortMapping::OneToOne(base) => (base, *listen.end() - *listen.start()),
        PortMapping::ManyToOne(port) => (port, 0),
    };
    if target == 0 || target.checked_add(offset).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid UDP target range",
        ));
    }
    let start = *listen.start();
    Ok(listen
        .map(|port| {
            let target = match mapping {
                PortMapping::OneToOne(base) => base + (port - start),
                PortMapping::ManyToOne(port) => port,
            };
            (port, target)
        })
        .collect())
}

/// Updates the activity clock at most once per tick without moving it backward.
pub fn touch(activity: &AtomicU64, now: u64) {
    if now > activity.load(Ordering::Relaxed) {
        activity.fetch_max(now, Ordering::Relaxed);
    }
}

/// Transient UDP socket errors that must not terminate a worker or session:
/// interrupted syscalls, resets/aborts surfaced by ICMP, would-block, and
/// `InvalidData` from a `recvmsg` datagram without a peer address.
#[must_use]
pub(crate) fn is_transient_udp_error(error: &io::Error) -> bool {
    match error.kind() {
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::WouldBlock
        | io::ErrorKind::InvalidData => true,
        _ => is_transient_os_udp_error(error),
    }
}

#[cfg(target_os = "linux")]
fn is_transient_os_udp_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(nix::errno::Errno::from_raw),
        Some(
            nix::errno::Errno::EINTR
                | nix::errno::Errno::ECONNRESET
                | nix::errno::Errno::ENOBUFS
                | nix::errno::Errno::EMSGSIZE
        )
    )
}

#[cfg(not(target_os = "linux"))]
fn is_transient_os_udp_error(_error: &io::Error) -> bool {
    false
}

/// Counts a transient UDP error, warning on the first and then every 1024th
/// occurrence so a receive-error flood stays observable without spamming.
pub(crate) fn note_transient_udp_error(count: &mut u64, error: &io::Error) {
    *count = count.saturating_add(1);
    if *count == 1 || count.is_multiple_of(1024) {
        tracing::warn!(%error, count = *count, "UDP transient socket error; continuing");
    }
}

fn same_socket_addr(left: SocketAddr, right: SocketAddr) -> bool {
    SocketAddr::new(left.ip().to_canonical(), left.port())
        == SocketAddr::new(right.ip().to_canonical(), right.port())
}

/// A receive queue's exclusively owned sessions for one rule and listen address.
/// Reply tasks share only the atomic activity of their own session.
pub struct SessionShard<T>(Shard<T, SocketAddr>);

impl<T> SessionShard<T> {
    #[must_use]
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self(Shard::new(capacity))
    }

    #[must_use]
    pub fn get(&self, peer: SocketAddr) -> Option<&T> {
        self.0.get(peer)
    }

    /// Adds a session, returning the least recently active session at capacity.
    /// Replacing a peer returns its previous session.
    pub fn insert(&mut self, peer: SocketAddr, activity: Arc<AtomicU64>, value: T) -> Option<T> {
        self.0.insert(peer, activity, value)
    }

    /// Removes sessions idle for at least the given number of full seconds.
    pub fn expire(&mut self, now: u64, idle: NonZeroU64) -> impl Iterator<Item = T> + '_ {
        self.0.expire(now, idle)
    }
}

/// Maximum stale candidates one `pop_oldest` call refreshes before
/// evicting approximately: the oldest confirmed candidate among those
/// scanned, or the current heap top when it is provably older.
pub(crate) const MAX_EVICT_SCAN: usize = 64;

struct Shard<T, K> {
    capacity: NonZeroUsize,
    entries: HashMap<K, Session<T>>,
    order: BTreeSet<(u64, K)>,
}

struct Session<T> {
    indexed: u64,
    activity: Arc<AtomicU64>,
    value: T,
}

impl<T, K: Copy + Hash + Ord> Shard<T, K> {
    fn new(capacity: NonZeroUsize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            order: BTreeSet::new(),
        }
    }

    fn get(&self, key: K) -> Option<&T> {
        self.entries.get(&key).map(|session| &session.value)
    }

    fn get_mut(&mut self, key: K) -> Option<&mut T> {
        self.entries.get_mut(&key).map(|session| &mut session.value)
    }

    fn insert(&mut self, key: K, activity: Arc<AtomicU64>, value: T) -> Option<T> {
        let evicted = self.remove(key).or_else(|| self.make_room());
        let indexed = activity.load(Ordering::Relaxed);
        let session = Session {
            indexed,
            activity,
            value,
        };
        self.order.insert((indexed, key));
        self.entries.insert(key, session);
        evicted
    }

    fn expire(&mut self, now: u64, idle: NonZeroU64) -> impl Iterator<Item = T> + '_ {
        // Activity may have occurred at the end of its recorded second.
        let limit = now
            .checked_sub(idle.get())
            .and_then(|tick| tick.checked_sub(1));
        std::iter::from_fn(move || self.pop_oldest(limit?))
    }

    fn make_room(&mut self) -> Option<T> {
        (self.entries.len() == self.capacity.get())
            .then(|| self.pop_oldest(u64::MAX))
            .flatten()
    }

    fn pop_oldest(&mut self, limit: u64) -> Option<T> {
        // Bounded refresh: at most MAX_EVICT_SCAN stale candidates are
        // re-indexed per call, so a same-second renewal burst cannot turn
        // one eviction into an O(C log C) scan. The victim is the oldest
        // confirmed candidate seen (scanned entries, or the heap top when
        // its recorded activity is already older); under a mass renewal
        // this is approximate LRU, which is acceptable for eviction.
        // Expiry callers simply invoke this again for the next victim.
        let mut scanned_oldest: Option<(u64, K)> = None;
        let mut scans = 0usize;
        while scans < MAX_EVICT_SCAN {
            let Some(&(last, key)) = self.order.first().filter(|(last, _)| *last <= limit) else {
                break;
            };
            let Some(session) = self.entries.get_mut(&key) else {
                self.order.remove(&(last, key));
                continue;
            };
            let current = session.activity.load(Ordering::Relaxed);
            if current == last {
                return Some(match scanned_oldest {
                    Some((best, best_key)) if best < current => self.remove(best_key)?,
                    _ => self.remove(key)?,
                });
            }
            scans += 1;
            self.order.remove(&(last, key));
            self.order.insert((current, key));
            session.indexed = current;
            if current <= limit && scanned_oldest.is_none_or(|(best, _)| current < best) {
                scanned_oldest = Some((current, key));
            }
        }
        let (best, best_key) = scanned_oldest?;
        if let Some(&(last, top_key)) = self.order.first()
            && top_key != best_key
            && let Some(top) = self.entries.get(&top_key)
        {
            let top_current = top.activity.load(Ordering::Relaxed);
            if top_current <= limit && top_current < best && last <= top_current {
                return self.remove(top_key);
            }
        }
        self.remove(best_key)
    }

    fn remove(&mut self, key: K) -> Option<T> {
        let session = self.entries.remove(&key)?;
        self.order.remove(&(session.indexed, key));
        Some(session.value)
    }
}

/// Require v2 for every inbound datagram when trusted. Send v2 only on a new association.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UdpProxyConfig {
    /// When enabled, require a full PROXY v2 header from a trusted peer on every datagram.
    pub trusted_proxies: Option<Vec<IpNet>>,
    pub send_v2: bool,
}

impl UdpProxyConfig {
    pub fn accept_datagram<'a>(
        &self,
        peer: SocketAddr,
        packet: &'a [u8],
    ) -> Result<(SocketAddr, &'a [u8]), ProxyProtoError> {
        let (endpoints, payload) = self.decode_datagram(peer, packet)?;
        Ok((endpoints.map_or(peer, |(client, _)| client), payload))
    }

    pub(crate) fn decode_datagram<'a>(
        &self,
        peer: SocketAddr,
        packet: &'a [u8],
    ) -> Result<(Option<UdpEndpoints>, &'a [u8]), ProxyProtoError> {
        let Some(trusted) = &self.trusted_proxies else {
            return Ok((None, packet));
        };
        unwrap_udp_ppv2_endpoints(packet, peer, trusted)
    }

    pub fn encode_datagram(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> Result<Option<Bytes>, ProxyProtoError> {
        self.send_v2
            .then(|| {
                let (client, destination) = wire_endpoints(client, destination);
                wrap_udp_ppv2(client, destination, payload)
            })
            .transpose()
    }
}

/// Forwards responses from an unconnected (tunnel-side) session socket back
/// through its original receive queue. A full downstream send buffer drops
/// the packet.
///
/// Direct relay sessions do not use this helper: their single-target
/// upstream socket is `connect()`ed and replies are source-checked inside
/// `relay::reply::pump`. Tunnel upstreams carry multiplexed traffic with no
/// single destination to bind to, so they keep this unconnected path and
/// the caller owns any source policy.
pub async fn pump_udp_replies(
    upstream: &UdpSocket,
    listener: &UdpSocket,
    peer: SocketAddr,
    clock: &AtomicU64,
    activity: &AtomicU64,
    metrics: Option<Arc<RuleMetrics>>,
) -> io::Result<()> {
    relay::reply::pump(
        upstream,
        activity,
        || clock.load(Ordering::Relaxed),
        relay::reply::Mode::Tunnel(metrics),
        |packet| SockRef::from(listener).send_to(packet, &peer.into()),
        |_| Ok(None),
    )
    .await
}
