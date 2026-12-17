//! Jittered exponential backoff. Extracted from `conn.rs`.

use std::time::Duration;

use uuid::Uuid;

/// Exponential-backoff parameters with full jitter:
/// `delay = jitter ∈ [0,1) × min(cap, base × 2^attempt)`.
#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    pub base: Duration,
    pub cap: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(1),
            cap: Duration::from_secs(60),
        }
    }
}

impl Backoff {
    /// Bounded jittered delay for `attempt` (0-based). The result
    /// never exceeds `cap`; `jitter_frac` is clamped into `[0, 1]`.
    #[must_use]
    pub fn delay(&self, attempt: u32, jitter_frac: f64) -> Duration {
        let shift = attempt.min(31);
        let grown = self
            .base
            .saturating_mul(1_u32.checked_shl(shift).unwrap_or(u32::MAX));
        let ceiling = grown.min(self.cap);
        let frac = if jitter_frac.is_finite() {
            jitter_frac.clamp(0.0, 1.0)
        } else {
            0.0
        };
        ceiling.mul_f64(frac)
    }
}

/// Default jitter source: entropy from a fresh `UUIDv4` reduced to
/// `[0, 1)` (the agent crate has no direct `rand` edge).
#[must_use]
pub fn default_jitter() -> f64 {
    let bytes = Uuid::new_v4().into_bytes();
    let head = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    f64::from(head) / f64::from(u32::MAX)
}

/// Snapshot delivery enters Steady before the panel can commit the
/// resulting reports. An explicit persistence failure overrides Steady
/// for this connection, even if additional frames precede the WS close.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SessionProgress {
    Negotiating,
    Steady,
    PersistenceFailed,
}

impl SessionProgress {
    pub(super) fn is_persistence_error(
        payload: Option<&relvo_proto::v1::control_envelope::Payload>,
    ) -> bool {
        use relvo_proto::v1::control_envelope::Payload;
        matches!(payload, Some(Payload::ErrorDetail(error)) if error.code == "status_persist_failed")
    }

    pub(super) fn note_steady_frame(&mut self, persist_failed: bool) {
        if persist_failed {
            *self = Self::PersistenceFailed;
        } else if *self == Self::Negotiating {
            *self = Self::Steady;
        }
    }

    pub(super) fn delay(self, backoff: &Backoff, attempt: &mut u32, jitter: f64) -> Duration {
        if self == Self::Steady {
            *attempt = 0;
            return backoff.delay(0, jitter);
        }
        let current = *attempt;
        *attempt = current.saturating_add(1);
        let delay = backoff.delay(current, jitter);
        if self == Self::PersistenceFailed {
            // Equal jitter keeps even the shortest retry at half the
            // growing window (30–60 s once capped with default settings).
            // Every reconnect still consumes a distinct challenge nonce.
            // A sufficiently long outage can exhaust the loop's 8192 nonce
            // budget. Recovery then requires restarting the agent after
            // restoring storage. Never evict nonces to bypass that limit.
            let ceiling = backoff.delay(current, 1.0);
            return delay + ceiling.saturating_sub(delay) / 2;
        }
        delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_proto::v1::{ErrorDetail, FullSnapshot, Heartbeat, control_envelope::Payload};

    fn receive(progress: &mut SessionProgress, payload: &Payload) {
        progress.note_steady_frame(SessionProgress::is_persistence_error(Some(payload)));
    }

    #[test]
    fn repeated_status_write_failures_grow_even_after_resume_and_reset_after_recovery() {
        let config = Backoff::default();
        let failed = Payload::ErrorDetail(ErrorDetail {
            code: "status_persist_failed".into(),
            ..Default::default()
        });
        let snapshot = Payload::FullSnapshot(FullSnapshot::default());
        let mut attempt = 0;
        for seconds in [1, 2, 4, 8, 16, 32, 60, 60, 60] {
            let mut progress = SessionProgress::Negotiating;
            receive(&mut progress, &snapshot);
            receive(&mut progress, &failed);
            receive(&mut progress, &Payload::Heartbeat(Heartbeat::default()));
            let ceiling = Duration::from_secs(seconds);
            let mut low = attempt;
            assert_eq!(progress.delay(&config, &mut low, 0.0), ceiling / 2);
            assert_eq!(progress.delay(&config, &mut attempt, 1.0), ceiling);
        }
        let mut recovered = SessionProgress::Negotiating;
        receive(&mut recovered, &snapshot);
        receive(
            &mut recovered,
            &Payload::ErrorDetail(ErrorDetail {
                code: "route_not_bound".into(),
                ..Default::default()
            }),
        );
        assert_eq!(
            recovered.delay(&config, &mut attempt, 0.25),
            Duration::from_millis(250)
        );
        assert_eq!(attempt, 0);
    }

    #[test]
    fn pre_resume_failures_keep_existing_full_jitter_and_configured_cap() {
        let config = Backoff {
            base: Duration::from_millis(20),
            cap: Duration::from_millis(50),
        };
        let mut attempt = 2;
        assert_eq!(
            SessionProgress::Negotiating.delay(&config, &mut attempt, 0.0),
            Duration::ZERO
        );
        assert_eq!(attempt, 3);
        assert_eq!(
            SessionProgress::PersistenceFailed.delay(&config, &mut attempt, 1.0),
            config.cap
        );
    }
}
