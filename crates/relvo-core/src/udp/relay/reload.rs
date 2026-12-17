use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use arc_swap::ArcSwap;

use super::UdpProxyConfig;
use crate::guard::{GuardModule, validate_resolved_endpoint};
use crate::metrics::RuleMetrics;
use crate::peek::PeekPolicy;
use crate::tcp::pacing::RateBuckets;

/// Direct-route policy for new UDP sessions. Listener and shard settings are fixed at bind.
#[derive(Clone)]
pub struct UdpRouteConfig {
    pub target: SocketAddr,
    pub guard: Arc<GuardModule>,
    pub proxy: UdpProxyConfig,
    pub allow_private_lan: bool,
    pub egress_bind_ip: Option<IpAddr>,
    /// First-packet peek policy (`inspect_udp_first_packet`) for new sessions.
    pub peek: PeekPolicy,
    /// Monotonic publication generation. The reload handle bumps this on
    /// every successful publish, so `0` (unset) is normalized to `1` by
    /// `validated` for a handle's seed route and each later publication is
    /// strictly newer than the route it replaces. Sessions record the
    /// version they were created under; see `DirectSessions::advance_route`.
    pub version: u64,
    /// Shared per-rule rate buckets for direct UDP relay pacing; `None` is
    /// unmetered. Populated from the rule's rates by the engine plan.
    pub rate_buckets: Option<Arc<RateBuckets>>,
    /// Shared per-rule traffic counters for direct UDP metering; `None`
    /// disables counting. Income datagrams add to `raw_in` after a
    /// successful upstream send and replies to `raw_out` after a
    /// successful client send. Populated by the engine plan from the
    /// rule's active metrics.
    pub metrics: Option<Arc<RuleMetrics>>,
    /// Per-rule idle expiry override for sessions on this listener;
    /// workers consult the published route on each tick. Clearing the
    /// override restores the original runtime default in `UdpRelayConfig.idle`.
    pub idle_override: Option<Duration>,
}

impl UdpRouteConfig {
    /// Sets an explicit generation hint. Publication still assigns
    /// `max(current, hint) + 1`, so callers never need to manage ordering.
    #[must_use]
    pub fn with_version(mut self, version: u64) -> Self {
        self.version = version;
        self
    }

    pub(super) fn checked_target(&self) -> io::Result<SocketAddr> {
        validate_resolved_endpoint(self.target, self.allow_private_lan)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))
    }

    /// Session idle expiry for this route: the per-rule override when
    /// set (rounded up to whole seconds, matching the 1s worker tick),
    /// otherwise the listener's bind-time idle.
    pub(crate) fn effective_idle_secs(
        &self,
        fallback: std::num::NonZeroU64,
    ) -> std::num::NonZeroU64 {
        match self.idle_override {
            Some(duration) => {
                std::num::NonZeroU64::new(duration.as_secs().max(1)).unwrap_or(fallback)
            }
            None => fallback,
        }
    }

    pub(crate) fn validated(mut self) -> io::Result<Self> {
        self.target = self.checked_target()?;
        // Canonicalize a mapped egress address so `::ffff:127.0.0.1` matches
        // an IPv4 target (and binds the IPv4 socket family) instead of
        // failing the family check below.
        if let Some(ip) = self.egress_bind_ip {
            self.egress_bind_ip = Some(ip.to_canonical());
        }
        if self
            .egress_bind_ip
            .is_some_and(|ip| ip.is_ipv4() != self.target.is_ipv4())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP egress IP and target use different address families",
            ));
        }
        if self.version == 0 {
            self.version = 1;
        }
        Ok(self)
    }
}

/// Publishes direct routes to all receive queues of one bound listener.
#[derive(Clone)]
pub struct UdpReloadHandle {
    route: Arc<ArcSwap<UdpRouteConfig>>,
    /// Serializes publishers only (cold path). Packet paths read the
    /// lock-free `ArcSwap` snapshot and compare publication identity.
    publish_lock: Arc<Mutex<()>>,
}

impl UdpReloadHandle {
    pub(super) fn new(route: UdpRouteConfig) -> io::Result<Self> {
        Ok(Self {
            route: Arc::new(ArcSwap::from_pointee(route.validated()?)),
            publish_lock: Arc::new(Mutex::new(())),
        })
    }

    fn lock_publish(&self) -> MutexGuard<'_, ()> {
        match self.publish_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Validates and atomically replaces the route used to open subsequent sessions.
    /// Existing sessions recheck the new version on their next packet (see
    /// `DirectSessions::advance_route`). On error the previous route stays live.
    pub fn publish(&self, route: UdpRouteConfig) -> io::Result<()> {
        let mut route = route.validated()?;
        let _guard = self.lock_publish();
        let next = self
            .route
            .load_full()
            .version
            .max(route.version)
            .checked_add(1)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "UDP route version overflow")
            })?;
        route.version = next;
        self.route.store(Arc::new(route));
        Ok(())
    }

    /// Stores an already-validated route without re-validating, for the
    /// infallible publication closures built at `RuleManager::bind` time.
    /// The version still bumps monotonically so live sessions recheck this
    /// publication; overflow saturates (unreachable in practice: it needs
    /// `u64::MAX` publications) because this path cannot fail.
    pub(crate) fn publish_validated(&self, mut route: UdpRouteConfig) {
        let _guard = self.lock_publish();
        route.version = self
            .route
            .load_full()
            .version
            .max(route.version)
            .saturating_add(1);
        self.route.store(Arc::new(route));
    }

    /// Queue-local ownership avoids incrementing the same route's reference
    /// count on every packet. Each load checks the published pointer, even
    /// within a burst and even when the version counter has saturated.
    pub(super) fn reader(&self) -> arc_swap::Cache<&ArcSwap<UdpRouteConfig>, Arc<UdpRouteConfig>> {
        arc_swap::Cache::new(self.route.as_ref())
    }

    pub(crate) fn snapshot(&self) -> Arc<UdpRouteConfig> {
        self.route.load_full()
    }
}
