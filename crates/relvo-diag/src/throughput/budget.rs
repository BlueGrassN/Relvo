//! One signed budget shared by all transport sessions for a single job.
use super::ThroughputGrant;
use crate::reachability::{DiagnosticGate, DiagnosticPermit, DiagnosticScope, denied, require};
use relvo_core::CoreError;
use relvo_proto::{diag::valid_transfer, v1::DiagThroughputPermit};
use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, sleep_until};

const BLOCK: u32 = 32 * 1024;
pub(super) const DATAGRAM: u32 = 1024;
pub(super) const DRAIN: Duration = Duration::from_millis(500);

/// The reservation is tied to one concrete local gate. Neither a second gate
/// nor another probe ID can reuse its admission. Stream ordinals are single-use.
pub struct Window {
    gate: Arc<DiagnosticGate>,
    held: Mutex<Option<DiagnosticPermit>>,
    ordinal_mask: AtomicU32,
    start: OnceLock<Instant>,
    pub(super) nonce: String,
    pub(super) seconds: u32,
    pub(super) streams: u32,
    pub(super) bytes: u32,
    pub(super) bps: u64,
    pub(super) udp: bool,
    sent: AtomicU32,
}

impl Window {
    pub fn new(p: &DiagThroughputPermit, gate: Arc<DiagnosticGate>) -> Result<Self, CoreError> {
        require(valid_transfer(
            &p.protocol,
            p.streams,
            p.duration_secs,
            p.payload_bytes,
            p.bandwidth_bps,
        ))?;
        super::require_valid_id(&p.probe_id)?;
        Ok(Self {
            gate,
            held: Mutex::default(),
            ordinal_mask: AtomicU32::default(),
            start: OnceLock::new(),
            nonce: p.probe_id.clone(),
            seconds: p.duration_secs,
            streams: p.streams,
            bytes: p.payload_bytes,
            bps: p.bandwidth_bps,
            udp: p.protocol == "udp",
            sent: AtomicU32::default(),
        })
    }

    pub(super) fn gate(&self) -> &DiagnosticGate {
        &self.gate
    }

    pub(super) fn admit(
        &self,
        scope: &DiagnosticScope<'_>,
        grant: &ThroughputGrant<'_>,
    ) -> Result<(), CoreError> {
        grant.authorize(scope)?;
        require(grant.task_id == self.nonce && std::ptr::eq(scope.gate, self.gate.as_ref()))?;
        let mut held = self.held.lock().map_err(|_| denied())?;
        if held.is_none() {
            *held = Some(scope.acquire()?);
        }
        Ok(())
    }

    pub(super) fn until(&self) -> Instant {
        *self.start.get_or_init(Instant::now) + Duration::from_secs(self.seconds.into())
    }

    pub(super) fn claim(&self, ordinal: u8) -> Result<Lane<'_>, CoreError> {
        let index = u32::from(ordinal);
        require(index < self.streams)?;
        let mask = 1 << index;
        require(self.ordinal_mask.fetch_or(mask, Ordering::AcqRel) & mask == 0)?;
        let limit = if self.bps == 0 {
            self.bytes
        } else {
            u32::try_from(u64::from(self.bytes).min(self.bps * u64::from(self.seconds) / 8))
                .map_err(|_| denied())?
        };
        let bytes = limit / self.streams + u32::from(index < limit % self.streams);
        // Approx. 20ms of data at the authorized rate per TCP stream.
        let chunk = if self.udp {
            DATAGRAM
        } else if self.bps == 0 {
            BLOCK
        } else {
            u32::try_from(self.bps / (400 * u64::from(self.streams)))
                .map_err(|_| denied())?
                .clamp(1, BLOCK)
        };
        Ok(Lane {
            window: self,
            ordinal,
            bytes,
            chunk,
        })
    }

    pub(super) fn add(&self, n: u32) {
        self.sent.fetch_add(n, Ordering::Relaxed);
    }

    #[must_use]
    pub fn progress(&self) -> (u32, Duration) {
        (
            self.sent.load(Ordering::Relaxed),
            self.start.get().map_or(Duration::ZERO, Instant::elapsed),
        )
    }
}

pub(super) struct Lane<'a> {
    pub window: &'a Window,
    pub ordinal: u8,
    pub bytes: u32,
    chunk: u32,
}

impl Lane<'_> {
    pub fn next(&self, done: u32) -> u32 {
        self.chunk.min(self.bytes - done)
    }

    /// Both ends apply the same absolute clock per lane, so concurrent
    /// streams never multiply the requested aggregate rate.
    pub async fn pace(&self, done: u32) {
        if self.window.bps > 0 {
            let nanos = (u128::from(done) * 8_000_000_000 * u128::from(self.window.streams))
                .div_ceil(u128::from(self.window.bps));
            let start = *self.window.start.get_or_init(Instant::now);
            // <=15s, plus at most one rounding byte per stream.
            let when = start + Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
            if when > Instant::now() {
                sleep_until(when).await;
            }
        }
    }
}

#[derive(Default, Debug)]
pub struct Receipt {
    pub delivered_bytes: u32,
    pub packets_sent: u32,
    pub packets_received: u32,
    pub jitter_ms: f64,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_lanes_reject_duplicates_and_share_the_exact_budget() {
        let window = Window::new(
            &DiagThroughputPermit {
                protocol: "tcp".into(),
                streams: 7,
                probe_id: "bounded".into(),
                duration_secs: 15,
                payload_bytes: 123_456,
                bandwidth_bps: 8192,
                ..Default::default()
            },
            Arc::default(),
        )
        .unwrap();
        let sum: u32 = (0..7)
            .map(|ordinal| window.claim(ordinal).unwrap().bytes)
            .sum();
        assert_eq!(sum, 15 * 1024);
        assert!(window.claim(0).is_err());
        assert!(window.claim(7).is_err());
    }
}
