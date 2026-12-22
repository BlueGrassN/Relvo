//! Pending-reply registry for hub-initiated request/response
//! payloads (diag tasks, reachability probes, ring-log pulls).
//!
//! The registry enforces global and per-node caps. It sweeps
//! expired entries (default TTL of 15 seconds) on registration and
//! on lookup. Keys are the request `correlation_id` and, as an
//! alias, the request envelope `msg_id` (agents reply with
//! `reply_to = msg_id` and echo `correlation_id` when known).
//! Diag progress carries a per-task `seq`: duplicates/replays
//! (`seq <= last_seen`, seq != 0) are dropped before delivery.

mod port;
pub(crate) use port::PortReport;
pub use port::{PortOutcome, PortWait};

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use relvo_proto::v1::ControlEnvelope;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::web::DiagViewer;
use crate::error::{ApiError, ErrorCode};

/// Bounded waiter channel depth per pending request.
pub const PENDING_CHANNEL_CAP: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReplyKind {
    Progress,
    Reachability,
}

pub(super) struct Binding {
    pub viewer: DiagViewer,
    pub kind: ReplyKind,
    pub expected_id: String,
}

struct PendingEntry {
    binding: Option<Binding>,
    node_id: Uuid,
    correlation_id: String,
    msg_id: String,
    tx: mpsc::Sender<ControlEnvelope>,
    expires_at: Instant,
    last_diag_seq: std::sync::Mutex<u32>,
}

impl PendingEntry {
    fn expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

/// Hub-initiated request registry. Clone-cheap via `Arc`.
#[derive(Clone)]
pub struct PendingRegistry {
    port_waiters: port::PortWaiters,
    by_correlation: Arc<DashMap<String, Arc<PendingEntry>>>,
    by_msg_id: Arc<DashMap<String, Arc<PendingEntry>>>,
    per_node: Arc<DashMap<Uuid, usize>>,
    global_cap: usize,
    per_node_cap: usize,
    ttl: Duration,
}

#[allow(clippy::missing_fields_in_debug, reason = "summary debug by design")]
impl std::fmt::Debug for PendingRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingRegistry")
            .field("global_cap", &self.global_cap)
            .field("per_node_cap", &self.per_node_cap)
            .field("live", &self.by_correlation.len())
            .finish()
    }
}

impl PendingRegistry {
    #[must_use]
    pub fn new(global_cap: usize, per_node_cap: usize, ttl: Duration) -> Self {
        Self {
            port_waiters: port::PortWaiters::default(),
            by_correlation: Arc::new(DashMap::new()),
            by_msg_id: Arc::new(DashMap::new()),
            per_node: Arc::new(DashMap::new()),
            global_cap,
            per_node_cap,
            ttl,
        }
    }

    /// Register a waiter for `(node_id, correlation_id, msg_id)`.
    /// Overwrites any stale entry under the same keys. Fails with
    /// `Conflict` when a tier cap is reached (expired entries are
    /// swept first).
    pub fn register(
        &self,
        node_id: Uuid,
        correlation_id: &str,
        msg_id: &str,
    ) -> Result<mpsc::Receiver<ControlEnvelope>, ApiError> {
        self.register_bound(node_id, correlation_id, msg_id, None)
    }

    pub(super) fn register_bound(
        &self,
        node_id: Uuid,
        correlation_id: &str,
        msg_id: &str,
        binding: Option<Binding>,
    ) -> Result<mpsc::Receiver<ControlEnvelope>, ApiError> {
        if correlation_id.is_empty() && msg_id.is_empty() {
            return Err(ApiError::bad_request(
                "pending reply needs a correlation or msg id",
            ));
        }
        self.sweep_expired();
        // Re-registering under an existing key replaces the old
        // entry (and its per-node count) instead of leaking it.
        let mut existing: Vec<Arc<PendingEntry>> = Vec::new();
        if !correlation_id.is_empty()
            && let Some(entry) = self.by_correlation.get(correlation_id).map(|v| v.clone())
        {
            existing.push(entry);
        }
        if !msg_id.is_empty()
            && let Some(entry) = self.by_msg_id.get(msg_id).map(|v| v.clone())
            && !existing.iter().any(|x| Arc::ptr_eq(x, &entry))
        {
            existing.push(entry);
        }
        for entry in &existing {
            self.remove_entry(entry);
        }
        let node_count = self.per_node.get(&node_id).map_or(0, |v| *v);
        if node_count >= self.per_node_cap {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("too many pending replies for node {node_id}"),
            ));
        }
        if self.by_correlation.len() >= self.global_cap {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "pending reply registry full",
            ));
        }
        let (tx, rx) = mpsc::channel(PENDING_CHANNEL_CAP);
        let entry = Arc::new(PendingEntry {
            binding,
            node_id,
            correlation_id: correlation_id.to_owned(),
            msg_id: msg_id.to_owned(),
            tx,
            expires_at: Instant::now() + self.ttl,
            last_diag_seq: std::sync::Mutex::new(0),
        });
        if !correlation_id.is_empty() {
            self.by_correlation
                .insert(correlation_id.to_owned(), entry.clone());
        }
        if !msg_id.is_empty() {
            self.by_msg_id.insert(msg_id.to_owned(), entry.clone());
        }
        *self.per_node.entry(node_id).or_insert(0) += 1;
        Ok(rx)
    }

    fn remove_entry(&self, entry: &PendingEntry) {
        if !entry.correlation_id.is_empty() {
            self.by_correlation.remove(&entry.correlation_id);
        }
        if !entry.msg_id.is_empty() {
            self.by_msg_id.remove(&entry.msg_id);
        }
        if let Some(mut count) = self.per_node.get_mut(&entry.node_id)
            && *count > 0
        {
            *count -= 1;
        }
    }

    fn sweep_expired(&self) {
        let now = Instant::now();
        let expired: Vec<Arc<PendingEntry>> = self
            .by_correlation
            .iter()
            .filter(|kv| kv.value().expired(now))
            .map(|kv| kv.value().clone())
            .collect();
        for entry in expired {
            self.remove_entry(&entry);
        }
    }

    fn lookup(&self, key: &str) -> Option<Arc<PendingEntry>> {
        if key.is_empty() {
            return None;
        }
        let entry = self
            .by_correlation
            .get(key)
            .map(|v| v.clone())
            .or_else(|| self.by_msg_id.get(key).map(|v| v.clone()))?;
        if entry.expired(Instant::now()) {
            self.remove_entry(&entry);
            return None;
        }
        Some(entry)
    }

    /// Deliver an inbound reply/progress envelope to its waiter.
    /// `sender_node` is the authenticated node; envelopes whose
    /// waiter belongs to a different node are dropped (no
    /// cross-node injection via guessed correlation/task ids).
    /// Lookup order: `correlation_id`, then `reply_to`, then the
    /// diag `task_id` / reachability `probe_id` carried in the
    /// payload (callers pass that id as `fallback_key`). Diag
    /// sequence duplicates are dropped. Returns `true` when a
    /// waiter consumed the envelope; a full waiter channel drops
    /// the event (progress is lossy; callers own timeouts).
    #[must_use]
    pub fn deliver(
        &self,
        sender_node: Uuid,
        envelope: &ControlEnvelope,
        fallback_key: &str,
        diag_seq: Option<u32>,
    ) -> bool {
        self.deliver_bound(sender_node, envelope, fallback_key, diag_seq, None)
            .0
    }

    pub(super) fn deliver_bound(
        &self,
        sender_node: Uuid,
        envelope: &ControlEnvelope,
        fallback_key: &str,
        diag_seq: Option<u32>,
        kind: Option<ReplyKind>,
    ) -> (bool, Option<DiagViewer>) {
        let entry = self
            .lookup(&envelope.correlation_id)
            .or_else(|| self.lookup(&envelope.reply_to))
            .or_else(|| self.lookup(fallback_key));
        let Some(entry) = entry else {
            return (false, None);
        };
        if entry.node_id != sender_node {
            tracing::debug!(
                waiter_node = %entry.node_id,
                sender_node = %sender_node,
                "pending reply from non-owning node dropped"
            );
            return (false, None);
        }
        if let Some(seq) = diag_seq
            && seq != 0
        {
            let mut last = entry
                .last_diag_seq
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if seq <= *last {
                return (true, None); // consumed (deduped)
            }
            *last = seq;
        }
        match entry.tx.try_send(envelope.clone()) {
            Ok(()) => {
                let viewer = entry
                    .binding
                    .as_ref()
                    .filter(|b| {
                        Some(b.kind) == kind
                            && b.expected_id == fallback_key
                            && !b.viewer.user_id.is_nil()
                            && (envelope.correlation_id == entry.correlation_id
                                || envelope.reply_to == entry.msg_id)
                    })
                    .map(|b| b.viewer);
                (true, viewer)
            }
            Err(_) => (false, None),
        }
    }

    /// Drop all waiters for a node (disconnect cleanup).
    pub fn remove_node(&self, node_id: Uuid) {
        let mine: Vec<Arc<PendingEntry>> = self
            .by_correlation
            .iter()
            .filter(|kv| kv.value().node_id == node_id)
            .map(|kv| kv.value().clone())
            .collect();
        for entry in mine {
            self.remove_entry(&entry);
        }
        // Entries registered only by msg_id are swept the same way.
        let mine: Vec<Arc<PendingEntry>> = self
            .by_msg_id
            .iter()
            .filter(|kv| kv.value().node_id == node_id)
            .map(|kv| kv.value().clone())
            .collect();
        for entry in mine {
            self.remove_entry(&entry);
        }
    }

    /// Remove the waiter registered under `correlation_id` and/or
    /// `msg_id` (dispatch rollback when the send itself failed, so
    /// unsent requests never linger until TTL). No-op when absent.
    pub fn remove_pending(&self, correlation_id: &str, msg_id: &str) {
        for key in [correlation_id, msg_id] {
            if let Some(entry) = self.lookup(key) {
                self.remove_entry(&entry);
            }
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_correlation.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_correlation.is_empty()
    }
}

/// Default per-node registry snapshot for tests/debugging.
#[must_use]
pub fn pending_counts(registry: &PendingRegistry) -> HashMap<Uuid, usize> {
    registry
        .per_node
        .iter()
        .map(|kv| (*kv.key(), *kv.value()))
        .collect()
}
