//! In-flight state is deliberately transient. A crash, timeout or lost ACK
//! can only replay the original WAL sequence. Never infer delivery from a
//! queue attempt, and never let offline replay monopolize the control queue.
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[cfg(test)]
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{ControlEnvelope, TrafficBatchAck};

use super::{AgentRuntime, RuntimeError};
use crate::wal::{TrafficWal, WalError};

const WINDOW: usize = 8;
const ACK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct Window {
    in_flight: HashMap<u64, (Instant, Duration, String)>,
}

impl Window {
    fn acknowledge(
        &mut self,
        wal: &TrafficWal,
        ack: &TrafficBatchAck,
        reply_to: &str,
    ) -> Result<bool, WalError> {
        if reply_to.is_empty()
            || self
                .in_flight
                .get(&ack.seq_id)
                .is_none_or(|(_, _, msg)| msg != reply_to)
        {
            return Ok(false);
        }
        let complete = wal.ack_current(ack)?;
        if complete {
            self.in_flight.remove(&ack.seq_id);
        }
        Ok(complete)
    }

    fn pump(
        &mut self,
        wal: &TrafficWal,
        now: Instant,
        send: impl Fn(ControlEnvelope) -> bool,
    ) -> Result<Vec<u64>, WalError> {
        let mut queued = Vec::new();
        // An ACK removes its durable record before freeing the window slot.
        let ids = wal.pending_ids(WINDOW)?;
        self.in_flight.retain(|id, _| ids.contains(id));
        for id in ids {
            let delay = match self.in_flight.get(&id) {
                Some((deadline, _, _)) if now < *deadline => continue,
                Some((_, delay, _)) => (*delay * 2).min(MAX_TIMEOUT),
                None => ACK_TIMEOUT,
            };
            let Some(payload) = wal.prepare_handoff(id)? else {
                continue;
            };
            // Durable mark BEFORE handoff. The original ID stays frozen even
            // if the sink was full or the process exits during handoff.
            let message = AgentRuntime::envelope(payload);
            let request = message.msg_id.clone();
            if !send(message) {
                break; // Leave the sequence due for the next ACK or timer tick.
            }
            self.in_flight.insert(id, (now + delay, delay, request));
            queued.push(id);
        }
        Ok(queued)
    }
}

impl AgentRuntime {
    pub(crate) fn on_traffic_reply(
        &self,
        ack: &TrafficBatchAck,
        reply_to: &str,
    ) -> Result<bool, RuntimeError> {
        if !self.link.is_connected() {
            return Ok(false);
        }
        let complete = self
            .delivery
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .acknowledge(&self.wal, ack, reply_to)?;
        if complete {
            self.cadence().acknowledge(ack, Instant::now());
        }
        Ok(complete)
    }

    /// Supervisors with a bounded queue must signal backpressure explicitly.
    pub(crate) fn set_traffic_sender(
        &mut self,
        sender: impl Fn(ControlEnvelope) -> bool + Send + Sync + 'static,
    ) {
        self.traffic_sender = Box::new(sender);
    }

    /// Reconnecting invalidates feedback from any earlier panel. Keep WAL
    /// identities, including batches marked sent before a failed handoff.
    pub async fn resend_pending(&self) -> Result<usize, RuntimeError> {
        let _guard = self.flush_lock.lock().await;
        self.cadence().reset_feedback();
        self.wal.reset_feedback()?;
        // If the optional rewrite cannot create its temporary file, the
        // original durable records remain available for ordinary delivery.
        if self.link.is_connected()
            && let Err(error) = self.wal.seal_replay_tail()
        {
            tracing::warn!(%error,"could not seal traffic replay tail");
        }
        self.delivery
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?
            .in_flight
            .clear();
        Ok(self.pump_traffic()?.len())
    }

    /// Called by the supervisor both after an ACK and on the one-second timer.
    pub(crate) async fn retry_pending(&self) -> Result<(), RuntimeError> {
        let _guard = self.flush_lock.lock().await;
        self.pump_traffic()?;
        Ok(())
    }

    pub(super) fn pump_traffic(&self) -> Result<Vec<u64>, RuntimeError> {
        if !self.link.is_connected() {
            return Ok(Vec::new());
        }
        let mut delivery = self
            .delivery
            .lock()
            .map_err(|_| RuntimeError::LockPoisoned)?;
        Ok(delivery.pump(&self.wal, Instant::now(), &self.traffic_sender)?)
    }
}

#[cfg(test)]
mod replay;

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_proto::v1::{TrafficBatchAck, TrafficDeltaItem};

    #[test]
    fn cumulative_feedback_requires_a_current_complete_ack_and_never_survives_reopen() {
        let dir = std::env::temp_dir().join(format!("traffic-window-{}", uuid::Uuid::new_v4()));
        let path = dir.join("traffic.wal");
        let config = crate::wal::WalConfig::default();
        let wal = TrafficWal::open(&path, config).unwrap();
        let append = |wal: &TrafficWal, at| {
            wal.append_batch(
                "node",
                vec![TrafficDeltaItem {
                    rule_id: "test".into(),
                    raw_in: 1,
                    period_hour_unix: at,
                    ..Default::default()
                }],
                at,
            )
            .unwrap()
            .seq_id
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let mut w = Window::default();
        let now = Instant::now();
        let enqueue = |env| tx.try_send(env).is_ok();
        let mut ack = TrafficBatchAck {
            seq_id: append(&wal, 1),
            accepted_items: 1,
            cumulative_accounting: true,
            ..Default::default()
        };
        w.pump(&wal, now, enqueue).unwrap();
        let stale = rx.try_recv().unwrap().msg_id;
        w.in_flight.clear();
        wal.reset_feedback().unwrap();
        w.pump(&wal, now, enqueue).unwrap();
        let current = rx.try_recv().unwrap().msg_id;
        assert_ne!(current, stale);
        assert!(!w.acknowledge(&wal, &ack, &stale).unwrap());
        assert!(!w.acknowledge(&wal, &ack, "").unwrap());
        for count in [0, 2] {
            ack.accepted_items = count;
            assert!(!w.acknowledge(&wal, &ack, &current).unwrap());
        }
        append(&wal, 2);
        append(&wal, 3);
        assert_eq!(wal.compact(999).unwrap().packed_slots, 0);
        ack.accepted_items = 1;
        assert!(w.acknowledge(&wal, &ack, &current).unwrap());
        assert!(!w.acknowledge(&wal, &ack, &current).unwrap());
        assert_eq!(wal.compact(999).unwrap().packed_slots, 1);
        drop(wal);
        let wal = TrafficWal::open(&path, config).unwrap();
        w.pump(&wal, now, enqueue).unwrap();
        let page = rx.try_recv().unwrap();
        assert!(matches!(page.payload, Some(Payload::TrafficPageFrame(_))));
        assert!(rx.try_recv().is_err(), "a replay page is single-flight");
        let committed = TrafficBatchAck {
            seq_id: 2,
            accepted_items: 2,
            cumulative_accounting: true,
            ..Default::default()
        };
        assert!(w.acknowledge(&wal, &committed, &page.msg_id).unwrap());
        drop(wal);
        let wal = TrafficWal::open(&path, config).unwrap();
        append(&wal, 4);
        append(&wal, 5);
        assert_eq!(wal.compact(2000).unwrap().packed_slots, 0);
        w.pump(&wal, now, enqueue).unwrap();
        let earlier = rx.try_recv().unwrap();
        let latest = rx.try_recv().unwrap();
        let reply = |envelope: &ControlEnvelope, cumulative_accounting| {
            let Some(Payload::TrafficBatchReport(report)) = &envelope.payload else {
                unreachable!()
            };
            TrafficBatchAck {
                seq_id: report.seq_id,
                accepted_items: 1,
                cumulative_accounting,
                ..Default::default()
            }
        };
        assert!(
            w.acknowledge(&wal, &reply(&latest, false), &latest.msg_id)
                .unwrap()
        );
        assert!(
            w.acknowledge(&wal, &reply(&earlier, true), &earlier.msg_id)
                .unwrap()
        );
        append(&wal, 6);
        append(&wal, 7);
        assert_eq!(wal.compact(2000).unwrap().packed_slots, 0);
        drop(wal);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn full_queue_and_missing_ack_recover_on_the_same_connection() {
        let dir = std::env::temp_dir().join(format!("traffic-window-{}", uuid::Uuid::new_v4()));
        let wal =
            TrafficWal::open(dir.join("traffic.wal"), crate::wal::WalConfig::default()).unwrap();
        for raw_in in [11, 17] {
            wal.append_batch(
                "node",
                vec![TrafficDeltaItem {
                    raw_in,
                    period_hour_unix: 123,
                    ..Default::default()
                }],
                123,
            )
            .unwrap();
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let enqueue = |env| tx.try_send(env).is_ok();
        let mut w = Window::default();
        let now = Instant::now();
        assert_eq!(w.pump(&wal, now, enqueue).unwrap(), [1]);
        assert_eq!(wal.pending_count(), 2);
        let first = rx.try_recv().unwrap().payload;
        assert_eq!(w.pump(&wal, now, enqueue).unwrap(), [2]);
        let second = rx.try_recv().unwrap().payload;
        assert!(matches!(second, Some(Payload::TrafficBatchReport(report)) if report.seq_id == 2));
        let ack = |seq_id| TrafficBatchAck {
            seq_id,
            accepted_items: 1,
            ..Default::default()
        };
        assert!(wal.ack(&ack(2)).unwrap());
        assert_eq!(w.pump(&wal, now, enqueue).unwrap(), [] as [u64; 0]);
        assert_eq!(w.pump(&wal, now + ACK_TIMEOUT, enqueue).unwrap(), [1]);
        assert_eq!(rx.try_recv().unwrap().payload, first);
        assert_eq!(
            w.pump(&wal, now + ACK_TIMEOUT * 2, enqueue).unwrap(),
            [] as [u64; 0]
        );
        assert!(wal.ack(&ack(1)).unwrap());
        assert!(!wal.ack(&ack(1)).unwrap());
        assert_eq!(wal.pending_count(), 0);
        drop(wal);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
