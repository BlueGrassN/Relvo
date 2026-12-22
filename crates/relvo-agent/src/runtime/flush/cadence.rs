//! Short-lived panel feedback for metered, additive ingress usage.
//! No background task. A single in-flight report disables extra sampling.
use std::sync::Arc;
use std::time::{Duration, Instant};

use relvo_proto::v1::TrafficBatchAck;
use uuid::Uuid;

const ONLINE_INTERVAL: Duration = Duration::from_secs(5);
const ONLINE_BYTES: u64 = 32 * 1024 * 1024;
const HINT_LIFETIME: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(crate) struct Cadence {
    /// Include already-sent bytes in the node-wide trigger, so
    /// splitting one rule does not move its neighbours' sampling boundary.
    pub(super) sampled: u64,
    last_send: Option<(u64, Instant)>,
    rules: Arc<[Uuid]>,
    urgent_until: Option<Instant>,
    remaining_bytes: Option<u64>,
}

impl Cadence {
    pub(super) fn reset_feedback(&mut self) {
        *self = Self {
            sampled: self.sampled,
            ..Self::default()
        };
    }

    pub(super) fn sent(&mut self, seq: u64, now: Instant) {
        self.last_send = Some((seq, now));
    }

    /// Called only after the WAL accepted a complete ACK. A replayed batch
    /// from disk must never authorize sampling under a newer configuration.
    pub(super) fn acknowledge(&mut self, ack: &TrafficBatchAck, now: Instant) {
        if self.last_send.is_none_or(|(seq, _)| seq != ack.seq_id) {
            return;
        }
        self.remaining_bytes = ack.remaining_bytes;
        self.rules = ack
            .accelerated_rule_ids
            .iter()
            .filter_map(|s| Uuid::parse_str(s).ok())
            .collect();
        if self.rules.is_empty() {
            self.urgent_until = None;
        } else if ack.quota_near_limit {
            self.urgent_until = Some(now + HINT_LIFETIME);
        }
    }

    pub(super) fn probe(&self, now: Instant) -> Option<(Arc<[Uuid]>, u64)> {
        let elapsed = now.saturating_duration_since(self.last_send?.1);
        if self.rules.is_empty() || elapsed >= HINT_LIFETIME {
            return None;
        }
        let due = self.urgent_until.is_some_and(|until| now < until) || elapsed >= ONLINE_INTERVAL;
        let threshold = self
            .remaining_bytes
            .map_or(ONLINE_BYTES, |n| (n / 4).clamp(1, ONLINE_BYTES));
        Some((self.rules.clone(), if due { 1 } else { threshold }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_latest_fresh_ack_can_accelerate_and_urgency_expires() {
        let mut cadence = Cadence::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut ack = TrafficBatchAck {
            seq_id: 1,
            accepted_items: 1,
            accelerated_rule_ids: vec![Uuid::from_u128(1).to_string()],
            quota_near_limit: false,
            remaining_bytes: None,
            cumulative_accounting: false,
        };
        // A replay on a fresh runtime or an ACK for an earlier send cannot
        // change the selection.
        cadence.acknowledge(&ack, start);
        assert!(cadence.probe(start).is_none());
        cadence.sent(2, start);
        cadence.acknowledge(&ack, start);
        assert!(cadence.probe(start).is_none());
        ack.seq_id = 2;
        cadence.acknowledge(&ack, start);
        assert_eq!(cadence.probe(at(4)).unwrap().1, 32 * 1024 * 1024);
        ack.remaining_bytes = Some(1024);
        cadence.acknowledge(&ack, at(2));
        assert_eq!(cadence.probe(at(2)).unwrap().1, 256);
        ack.remaining_bytes = None;
        assert_eq!(cadence.probe(at(5)).unwrap().1, 1);
        assert!(cadence.probe(at(30)).is_none());
        cadence.reset_feedback();
        cadence.acknowledge(&ack, at(6));
        assert!(cadence.probe(at(7)).is_none());
        cadence.sent(3, at(31));
        ack.seq_id = 3;
        ack.quota_near_limit = true;
        cadence.acknowledge(&ack, at(31));
        assert_eq!(cadence.probe(at(32)).unwrap().1, 1);
        // A smaller, more frequent sample must not immediately undo the warning.
        cadence.sent(4, at(59));
        ack.seq_id = 4;
        ack.quota_near_limit = false;
        cadence.acknowledge(&ack, at(59));
        assert_eq!(cadence.probe(at(60)).unwrap().1, 1);
        assert_eq!(cadence.probe(at(61)).unwrap().1, ONLINE_BYTES);
        cadence.sent(5, at(62));
        cadence.acknowledge(
            &TrafficBatchAck {
                seq_id: 5,
                accepted_items: 1,
                ..Default::default()
            },
            at(62),
        );
        assert!(cadence.probe(at(63)).is_none());
    }
}
