use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// 64-byte cache-line aligned atomic traffic metrics.
#[derive(Debug, Default)]
pub struct MetricsModule;

/// A counter that occupies its own 64-byte cache line.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CacheLineU64(AtomicU64);

impl CacheLineU64 {
    pub fn add(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }

    pub fn sub(&self, value: u64) {
        self.0.fetch_sub(value, Ordering::Relaxed);
    }

    #[must_use]
    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn drain(&self) -> u64 {
        // Leave the cache line shared when there is no traffic to drain.
        if self.load() == 0 {
            return 0;
        }
        self.0.swap(0, Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
pub struct RuleMetrics {
    pub raw_in: CacheLineU64,
    pub raw_out: CacheLineU64,
    /// Receive-only contributions. Use [`Self::wire_totals`] for the full count.
    pub wire_rx: CacheLineU64,
    /// Transmit-only contributions. Use [`Self::wire_totals`] for the full count.
    pub wire_tx: CacheLineU64,
    /// Each forwarded byte contributes once to both local legs. Keeping
    /// the pair in one cache line prevents a drain between two increments.
    forwarded: CacheLineU64,
    pub diag_bytes: CacheLineU64,
    /// Live TCP connections only.
    pub active_conns: CacheLineU64,
    /// Live direct and tunnel ingress UDP associations, independent of byte drains.
    pub active_udp_sessions: UdpSessionCount,
    pub total_conns: CacheLineU64,
}

/// The listener count lets a retiring agent observe late admissions without
/// reporting bound sockets as active sessions. Both fit in one cache line.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct UdpSessionCount {
    sessions: AtomicU64,
    listeners: AtomicU64,
}

impl UdpSessionCount {
    pub fn add(&self, value: u64) {
        self.sessions.fetch_add(value, Ordering::Relaxed);
    }

    pub fn sub(&self, value: u64) {
        self.sessions.fetch_sub(value, Ordering::Relaxed);
    }

    #[must_use]
    pub fn load(&self) -> u64 {
        self.sessions.load(Ordering::Relaxed)
    }

    /// Retirement can race a first packet already admitted for forwarding.
    /// Observe the last listener's exit before concluding that zero is final.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        self.listeners.load(Ordering::Acquire) == 0 && self.load() == 0
    }
}

pub(crate) struct UdpListenerGauge(Arc<RuleMetrics>);

impl UdpListenerGauge {
    pub(crate) fn track(metrics: &Arc<RuleMetrics>) -> Self {
        metrics
            .active_udp_sessions
            .listeners
            .fetch_add(1, Ordering::Relaxed);
        Self(metrics.clone())
    }
}

impl Drop for UdpListenerGauge {
    fn drop(&mut self) {
        self.0
            .active_udp_sessions
            .listeners
            .fetch_sub(1, Ordering::Release);
    }
}

/// One live association. Owning this guard in the session table ties the
/// gauge to admission and eviction, even when a reply task outlives its entry.
pub(crate) struct UdpSessionGauge(Arc<RuleMetrics>);

impl UdpSessionGauge {
    pub(crate) fn track(metrics: &Arc<RuleMetrics>) -> Self {
        metrics.active_udp_sessions.add(1);
        Self(metrics.clone())
    }

    pub(crate) fn migrate(current: &mut Option<Self>, next: Option<&Arc<RuleMetrics>>) {
        if current.as_ref().map(|g| Arc::as_ptr(&g.0)) != next.map(Arc::as_ptr) {
            *current = next.map(Self::track);
        }
    }
}

impl Drop for UdpSessionGauge {
    fn drop(&mut self) {
        self.0.active_udp_sessions.sub(1);
    }
}

impl RuleMetrics {
    /// Record payload accepted by the destination once for both node
    /// directions. User ingress/egress billing remains independently metered.
    pub fn add_forwarded(&self, n: u64) {
        self.forwarded.add(n);
    }

    /// Undrained (receive, transmit) totals for a non-destructive probe.
    /// Only the shared payload has a single sampling point; independent
    /// directional contributions may change during this observation.
    #[must_use]
    pub fn wire_totals(&self) -> (u64, u64) {
        let paired = self.forwarded.load();
        (
            self.wire_rx.load().saturating_add(paired),
            self.wire_tx.load().saturating_add(paired),
        )
    }

    /// Drain shared payload once. Splitting a pair across adjacent samples
    /// would overcharge a node billed by the larger direction per sample.
    /// Other counters drain independently. Connection gauges are sampled.
    #[must_use]
    pub fn drain_delta(&self) -> TrafficDeltaSnapshot {
        let paired = self.forwarded.drain();
        TrafficDeltaSnapshot {
            raw_in: self.raw_in.drain(),
            raw_out: self.raw_out.drain(),
            wire_rx: self.wire_rx.drain().saturating_add(paired),
            wire_tx: self.wire_tx.drain().saturating_add(paired),
            diag_bytes: self.diag_bytes.drain(),
            active_conns: self.active_conns.load(),
            total_conns: self.total_conns.load(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TrafficDeltaSnapshot {
    pub raw_in: u64,
    pub raw_out: u64,
    pub wire_rx: u64,
    pub wire_tx: u64,
    pub diag_bytes: u64,
    pub active_conns: u64,
    pub total_conns: u64,
}
