//! Bounded in-memory micro-batch queue (two-tier caps).
//!
//! Tier 1 (global): max pending batches and max pending items across
//! all nodes. Tier 2 (per-node): max pending batches for one node, so
//! a single chatty/broken agent cannot starve the others. Enqueue
//! past either cap fails fast with `RateLimited` (explicit
//! backpressure: the agent keeps its WAL and retries — no ack means
//! no cleanup). The queue is never unbounded.
//!
//! The std `Mutex` is only held for the short push/drain critical
//! sections, never across an `.await`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::oneshot;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};

use super::types::{IngestBatch, TrafficBatchAck};

pub const DEFAULT_GLOBAL_MAX_BATCHES: usize = 1_024;
pub const DEFAULT_PER_NODE_MAX_BATCHES: usize = 128;
pub const DEFAULT_GLOBAL_MAX_ITEMS: usize = 100_000;
/// Flusher cadence within the 100–200 ms budget.
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_millis(150);

#[derive(Debug, Clone, Copy)]
pub struct QueueConfig {
    pub global_max_batches: usize,
    pub per_node_max_batches: usize,
    pub global_max_items: usize,
    pub flush_interval: Duration,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            global_max_batches: DEFAULT_GLOBAL_MAX_BATCHES,
            per_node_max_batches: DEFAULT_PER_NODE_MAX_BATCHES,
            global_max_items: DEFAULT_GLOBAL_MAX_ITEMS,
            flush_interval: DEFAULT_FLUSH_INTERVAL,
        }
    }
}

pub struct PendingBatch {
    pub authed_node: Uuid,
    pub batch: IngestBatch,
    /// Reserved together with the first report, under the global item cap.
    pub(super) additional: Vec<IngestBatch>,
    /// Completed only after the flush transaction commits (or with
    /// the batch's validation/conflict error). Never acked early.
    pub reply: oneshot::Sender<Result<TrafficBatchAck, ApiError>>,
}

#[derive(Default)]
struct QueueInner {
    closed: bool,
    drain_failed: bool,
    pending: Vec<PendingBatch>,
    per_node_batches: HashMap<Uuid, usize>,
    total_items: usize,
}

pub struct BatchQueue {
    config: QueueConfig,
    inner: Mutex<QueueInner>,
}

impl BatchQueue {
    #[must_use]
    pub fn new(config: QueueConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(QueueInner::default()),
        }
    }

    #[must_use]
    pub fn config(&self) -> QueueConfig {
        self.config
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, QueueInner> {
        // Poison can only mean a panicked holder; recover the queue
        // contents rather than panicking the ingest path.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Enqueue after cheap validation; full tiers shed with
    /// `RateLimited` and nothing is queued (hence never acked).
    pub fn enqueue(
        &self,
        authed_node: Uuid,
        batch: IngestBatch,
    ) -> Result<oneshot::Receiver<Result<TrafficBatchAck, ApiError>>, ApiError> {
        self.enqueue_group(authed_node, batch, Vec::new())
    }

    pub(super) fn enqueue_group(
        &self,
        authed_node: Uuid,
        batch: IngestBatch,
        additional: Vec<IngestBatch>,
    ) -> Result<oneshot::Receiver<Result<TrafficBatchAck, ApiError>>, ApiError> {
        let items = batch.items.len() + additional.iter().map(|b| b.items.len()).sum::<usize>();
        let node_id = batch.node_id;
        let mut inner = self.lock_inner();
        if inner.closed {
            return Err(ApiError::new(
                ErrorCode::RateLimited,
                "billing queue shutting down, retry later",
            ));
        }
        let node_batches = inner.per_node_batches.get(&node_id).copied().unwrap_or(0);
        if inner.pending.len() >= self.config.global_max_batches
            || inner.total_items + items > self.config.global_max_items
        {
            return Err(ApiError::new(
                ErrorCode::RateLimited,
                "billing queue full (global cap); retry later",
            ));
        }
        if node_batches >= self.config.per_node_max_batches {
            return Err(ApiError::new(
                ErrorCode::RateLimited,
                "billing queue full (per-node cap); retry later",
            ));
        }
        let (tx, rx) = oneshot::channel();
        inner.total_items += items;
        *inner.per_node_batches.entry(node_id).or_insert(0) += 1;
        inner.pending.push(PendingBatch {
            authed_node,
            batch,
            additional,
            reply: tx,
        });
        Ok(rx)
    }

    // Serialize admission and closing under the same short lock. A
    // shutdown can't miss a producer that already passed the closed check.
    pub(super) fn close(&self) {
        self.lock_inner().closed = true;
    }

    // Remember a failed writer even if its waiter was another hub task
    // or flusher, or a concurrent shutdown has already observed the error.
    pub(super) fn record_failure(&self) {
        let mut inner = self.lock_inner();
        if inner.closed {
            inner.drain_failed = true;
        }
    }

    pub(super) fn drain_failed(&self) -> bool {
        self.lock_inner().drain_failed
    }

    /// Drain all pending batches, resetting the tier counters.
    pub fn take_pending(&self) -> Vec<PendingBatch> {
        let mut inner = self.lock_inner();
        let drained = std::mem::take(&mut inner.pending);
        inner.per_node_batches.clear();
        inner.total_items = 0;
        drained
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.lock_inner().pending.len()
    }

    #[must_use]
    pub fn pending_items(&self) -> usize {
        self.lock_inner().total_items
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::billing::types::IngestItem;

    fn batch(node: Uuid, seq: i64) -> IngestBatch {
        IngestBatch {
            node_id: node,
            seq_id: seq,
            reported_at_unix: 1_700_000_000,
            items: vec![IngestItem {
                route_id: Uuid::from_u128(1),
                leg_role: "ingress".to_owned(),
                raw_in_bytes: 1,
                raw_out_bytes: 0,
                wire_rx_bytes: 0,
                wire_tx_bytes: 0,
                diag_bytes: 0,
                period_hour_unix: 1_700_000_000,
            }],
        }
    }

    #[test]
    fn queue_caps_shed() {
        let queue = BatchQueue::new(QueueConfig {
            global_max_batches: 10,
            per_node_max_batches: 2,
            global_max_items: 100,
            flush_interval: Duration::from_millis(150),
        });
        let node = Uuid::from_u128(7);
        assert!(queue.enqueue(node, batch(node, 1)).is_ok());
        assert!(queue.enqueue(node, batch(node, 2)).is_ok());
        let third = queue.enqueue(node, batch(node, 3));
        assert_eq!(third.err().map(|e| e.code), Some(ErrorCode::RateLimited));
        assert_eq!(queue.pending_count(), 2);
        let drained = queue.take_pending();
        assert_eq!(drained.len(), 2);
        assert_eq!(queue.pending_count(), 0);
        // After drain the tier reset allows new enqueues.
        assert!(queue.enqueue(node, batch(node, 3)).is_ok());
    }
}
