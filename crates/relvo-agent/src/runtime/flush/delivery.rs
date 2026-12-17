//! In-flight state is deliberately transient. A crash, timeout or lost ACK
//! can only replay the original WAL sequence. Never infer delivery from a
//! queue attempt, and never let offline replay monopolize the control queue.
use std::collections::HashMap;
use std::time::{Duration, Instant};

use relvo_proto::v1::ControlEnvelope;
use relvo_proto::v1::control_envelope::Payload;

use super::{AgentRuntime, RuntimeError};
use crate::wal::{TrafficWal, WalError};

const WINDOW: usize = 8;
const ACK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct Window {
    in_flight: HashMap<u64, (Instant, Duration)>,
}

impl Window {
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
                Some((deadline, _)) if now < *deadline => continue,
                Some((_, delay)) => (*delay * 2).min(MAX_TIMEOUT),
                None => ACK_TIMEOUT,
            };
            let Some(report) = wal.report(id)? else {
                continue;
            };
            // Durable mark BEFORE handoff. The original ID stays frozen even
            // if the sink was full or the process exits during handoff.
            wal.mark_sent(id)?;
            if !send(AgentRuntime::envelope(Payload::TrafficBatchReport(report))) {
                break; // Leave the sequence due for the next ACK or timer tick.
            }
            self.in_flight.insert(id, (now + delay, delay));
            queued.push(id);
        }
        Ok(queued)
    }
}

impl AgentRuntime {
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
mod tests {
    use super::*;
    use relvo_proto::v1::{TrafficBatchAck, TrafficDeltaItem};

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
