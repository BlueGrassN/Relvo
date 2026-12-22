use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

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
    /// The same bounded ring owned by the dispatcher. Reusing the enrolled
    /// metrics lifetime also covers failed binds and direct UDP workers.
    pub(crate) errors: crate::dispatcher::Log,
    // Enabled only by a sampler which drains these observations regularly.
    observations: Option<Mutex<BTreeMap<i64, TrafficDeltaSnapshot>>>,
    pub raw_in: CacheLineU64,
    pub raw_out: CacheLineU64,
    /// Receive-only contributions. Use [`Self::wire_totals`] for the full count.
    pub wire_rx: CacheLineU64,
    /// Transmit-only contributions. Use [`Self::wire_totals`] for the full count.
    pub wire_tx: CacheLineU64,
    /// Each forwarded byte contributes once to both local legs. Keeping
    /// the pair in one cache line prevents a drain between two increments.
    forwarded: CacheLineU64,
    directional: AtomicBool,
    pub diag_bytes: CacheLineU64,
    /// Live TCP connections only.
    pub active_conns: CacheLineU64,
    /// Live direct and tunnel ingress UDP associations, independent of byte drains.
    pub active_udp_sessions: UdpSessionCount,
    pub total_conns: CacheLineU64,
    // Monotonic lifetime samples, independent of the metering drain.
    live_in: AtomicU64,
    live_out: AtomicU64,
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
    /// Chronological snapshot. No raw error strings or remote addresses.
    #[must_use]
    pub fn recent_failures(&self) -> Vec<(i64, &'static str)> {
        self.errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .timed_entries()
            .collect()
    }

    pub(crate) fn note_failure(&self, label: &'static str) {
        self.errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(label);
    }

    /// One slot per active Unix second. Capturing the write time prevents a
    /// delayed sampler from moving bytes into a later reporting interval.
    #[must_use]
    pub fn sampled() -> Self {
        Self {
            observations: Some(Mutex::default()),
            ..Self::default()
        }
    }

    /// A signed assignment may request separate upload and download
    /// measurements in addition to aggregate wire counters.
    pub fn enable_forwarded_directions(&self) {
        self.directional.store(true, Ordering::Release);
    }

    pub(crate) fn record_forwarded(&self, upload: bool, n: u64) {
        if self.directional.load(Ordering::Acquire) {
            if upload {
                self.record_payload(n, 0, n);
            } else {
                self.record_payload(0, n, n);
            }
        } else {
            self.add_forwarded(n);
        }
    }

    /// Called only after bytes were accepted, including partial TCP writes.
    pub fn record_payload(&self, incoming: u64, outgoing: u64, paired: u64) {
        if self.observations.is_none() {
            self.add_counts(incoming, outgoing, paired);
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
            });
        self.record_payload_at(now, incoming, outgoing, paired);
    }

    #[must_use]
    pub fn live_totals(&self) -> (u64, u64) {
        (
            self.live_in.load(Ordering::Relaxed),
            self.live_out.load(Ordering::Relaxed),
        )
    }

    fn add_counts(&self, incoming: u64, outgoing: u64, paired: u64) {
        if incoming != 0 {
            self.raw_in.add(incoming);
            self.live_in.fetch_add(incoming, Ordering::Relaxed);
        }
        if outgoing != 0 {
            self.raw_out.add(outgoing);
            self.live_out.fetch_add(outgoing, Ordering::Relaxed);
        }
        if paired != 0 {
            self.add_forwarded(paired);
        }
    }

    /// For producers which already captured a Unix timestamp at the write.
    pub fn record_payload_at(&self, at: i64, incoming: u64, outgoing: u64, paired: u64) {
        if let Some(observations) = &self.observations {
            let mut slots = observations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let row = slots.entry(at).or_default();
            row.raw_in = row.raw_in.saturating_add(incoming);
            row.raw_out = row.raw_out.saturating_add(outgoing);
            row.wire_rx = row.wire_rx.saturating_add(paired);
            row.wire_tx = row.wire_tx.saturating_add(paired);
            self.add_counts(incoming, outgoing, paired);
        } else {
            self.add_counts(incoming, outgoing, paired);
        }
    }

    /// A single critical section detaches the time series and drains its
    /// mirrored counters. Untimed counters (e.g. diagnostics) retain the
    /// sampler time. No byte can appear in both collections.
    #[must_use]
    pub fn drain_observations(&self, at: i64) -> BTreeMap<i64, TrafficDeltaSnapshot> {
        let (mut rows, mut rest) = if let Some(observations) = &self.observations {
            let mut slots = observations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (std::mem::take(&mut *slots), self.drain_counts())
        } else {
            (BTreeMap::new(), self.drain_counts())
        };
        for timed in rows.values() {
            rest.raw_in = rest.raw_in.saturating_sub(timed.raw_in);
            rest.raw_out = rest.raw_out.saturating_sub(timed.raw_out);
            rest.wire_rx = rest.wire_rx.saturating_sub(timed.wire_rx);
            rest.wire_tx = rest.wire_tx.saturating_sub(timed.wire_tx);
        }
        if rest.raw_in | rest.raw_out | rest.wire_rx | rest.wire_tx | rest.diag_bytes != 0 {
            let slot = rows.entry(at).or_default();
            slot.raw_in = slot.raw_in.saturating_add(rest.raw_in);
            slot.raw_out = slot.raw_out.saturating_add(rest.raw_out);
            slot.wire_rx = slot.wire_rx.saturating_add(rest.wire_rx);
            slot.wire_tx = slot.wire_tx.saturating_add(rest.wire_tx);
            slot.diag_bytes = rest.diag_bytes;
        }
        rows
    }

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
        if let Some(observations) = &self.observations {
            let mut slots = observations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.clear();
            return self.drain_counts();
        }
        self.drain_counts()
    }

    fn drain_counts(&self) -> TrafficDeltaSnapshot {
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
