//! Billing service: idempotent micro-batch traffic
//! accounting across `leg_role` tracks.
//!
//! ## Ingest and persistence
//!
//! - The hub supplies the *authenticated* node ID from the agent
//!   connection to [`BillingService::ingest_and_flush`]. The wire
//!   `node_id` is never trusted alone (mismatch -> `Forbidden`).
//!   Acks are delivered only after the flush transaction commits.
//! - Dedup/conflict/watermark semantics live in `flush`. Replay of
//!   `(node_id, seq_id)` with identical merged counters is an
//!   idempotent ack (no double count); the same key with different
//!   counters is a `Conflict` rejection; `seq_id <=
//!   NODE.min_retained_seq_id` is an already-confirmed replay only
//!   outside the gaps preserved by `rollup::prune`. Delayed reports
//!   in a gap still require ordinary validation and accounting.
//! - Negative counters or unknown legs reject the *whole* batch
//!   atomically (one transaction, no partial writes).
//! - Quota: grant waterfall (earliest expiry -> periodic reset ->
//!   permanent) + route limit are take-strict — either exceeded
//!   sets `lifecycle_state = 'quota_exceeded'` and emits a
//!   `quota_exceeded` event carrying the effective cutoff mode.
//!   The agent applies the effective cutoff (`hard_cut` or `graceful_drain`).
//!   This service records the transition and publishes the event.
//! - The panel supplies its own [`BillingService`] to the hub and
//!   background workers. Independently built hubs own their queues.
//! - Rule cache: this service owns the insert bound for
//!   `AppState.rule_billing_cache`. Entries are written 1:1 for
//!   live routes seen at flush, evicted when a
//!   referenced route no longer exists, and capped (see
//!   `MAX_CACHE_ENTRIES`) with DB fallback on overflow. DB rows are
//!   authoritative at ingest; the cache is write-through for
//!   downstream readers, never a stale substitute.

pub mod apply;
mod audit;
pub mod build;
mod drain;
pub mod existing;
pub mod flush;
mod history;
pub mod hops;
pub mod meta;
mod nodes;
mod periods;
pub mod queue;
pub mod quota;
mod replay;
pub(crate) mod retirement;
mod segments;
pub mod settlement;
mod snapshots;
pub mod types;
pub mod waterfall;

pub use queue::{BatchQueue, QueueConfig};
pub use types::{IngestBatch, IngestItem, TrafficBatchAck};
pub use waterfall::GrantState;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use dashmap::DashMap;
use sea_orm::DatabaseConnection;
use uuid::Uuid;

use crate::error::ApiError;
use crate::services::billing::meta::RouteMeta;
use crate::state::RuleBillingMeta;
use crate::traits::{EventBus, PanelEvent};

/// Hard cap for cache inserts owned by this service (tier 2 of the
/// two-tier cache bound; tier 1 is 1:1-with-live-routes).
pub const MAX_CACHE_ENTRIES: usize = 100_000;

/// Active workspace balances across all grants before and after the flush.
/// Period resets precede the baseline. `None` denotes unmetered traffic.
#[derive(Clone, Copy, Debug)]
pub struct WorkspaceUsage {
    pub workspace_id: Uuid,
    pub at_unix: i64,
    pub total_bytes: Option<i128>,
    pub before_bytes: i128,
    pub after_bytes: i128,
    pub has_read_only: bool,
}

impl WorkspaceUsage {
    /// Active limits only. Round each threshold up to a whole byte without
    /// multiplying a potentially large aggregate by the percentage first.
    pub fn crossed_thresholds(self) -> impl Iterator<Item = u8> {
        [80, 100].into_iter().filter(move |percent| {
            let Some(total) = self.total_bytes.filter(|n| *n > 0) else {
                return false;
            };
            let pct = i128::from(*percent);
            let boundary = (total / 100) * pct + ((total % 100) * pct + 99) / 100;
            self.before_bytes < boundary && self.after_bytes >= boundary
        })
    }
}

/// Pure projection only. Events join the transaction's existing outbox and
/// are published only after commit. No observer is installed by default.
pub type UsageObserver = fn(WorkspaceUsage) -> Vec<PanelEvent>;

pub(crate) struct Inner {
    settlement: OnceLock<Arc<dyn settlement::Settlement>>,
    flow: OnceLock<Arc<dyn crate::hub::flow::FlowCoordinator>>,
    usage_observer: OnceLock<UsageObserver>,
    pub(crate) db: DatabaseConnection,
    pub(crate) queue: BatchQueue,
    pub(crate) cache: Option<Arc<DashMap<Uuid, RuleBillingMeta>>>,
    pub(crate) event_bus: Option<Arc<dyn EventBus>>,
    /// Serializes flush execution (flusher task vs hub flush vs
    /// shutdown drain) so dedup check-then-insert cannot race.
    flush_lock: Arc<tokio::sync::Mutex<()>>,
    stopping: tokio::sync::watch::Sender<bool>,
}

/// Micro-batch billing engine. Cheap to clone (shared queue).
#[derive(Clone)]
pub struct BillingService {
    inner: Arc<Inner>,
}

impl BillingService {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self::with_parts(db, QueueConfig::default(), None, None)
    }

    #[must_use]
    pub fn with_parts(
        db: DatabaseConnection,
        config: QueueConfig,
        cache: Option<Arc<DashMap<Uuid, RuleBillingMeta>>>,
        event_bus: Option<Arc<dyn EventBus>>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                db,
                queue: BatchQueue::new(config),
                cache,
                event_bus,
                settlement: OnceLock::new(),
                flow: OnceLock::new(),
                usage_observer: OnceLock::new(),
                flush_lock: Arc::new(tokio::sync::Mutex::new(())),
                stopping: tokio::sync::watch::Sender::new(false),
            }),
        }
    }

    pub(crate) fn cumulative_accounting(&self) -> bool {
        self.inner
            .settlement
            .get()
            .is_some_and(|hook| hook.cumulative_accounting())
    }

    /// Configure once, before accepting any traffic reports.
    #[must_use]
    pub fn set_settlement(&self, hook: Arc<dyn settlement::Settlement>) -> bool {
        self.inner.settlement.set(hook).is_ok()
    }

    #[must_use]
    pub fn set_flow_coordinator(&self, hook: Arc<dyn crate::hub::flow::FlowCoordinator>) -> bool {
        self.inner.flow.set(hook).is_ok()
    }

    /// Install a usage projection before starting the flusher.
    #[must_use]
    pub fn set_usage_observer(&self, observer: UsageObserver) -> bool {
        self.inner.usage_observer.set(observer).is_ok()
    }

    #[must_use]
    pub fn with_cache(db: DatabaseConnection, cache: Arc<DashMap<Uuid, RuleBillingMeta>>) -> Self {
        Self::with_parts(db, QueueConfig::default(), Some(cache), None)
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.inner.queue.pending_count()
    }

    /// Validate + enqueue; full tiers shed with `RateLimited`.
    // Justification: `enqueue` is a public async API seam — callers
    // (incl. `ingest`/`ingest_and_flush` and external tests) await it
    // directly. Validation/enqueue are synchronous today, so there is
    // no `.await` in the body; dropping `async` would be a breaking API
    // change for await-based callers with no behavioural benefit.
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn enqueue(
        &self,
        authed_node: Uuid,
        batch: IngestBatch,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<TrafficBatchAck, ApiError>>, ApiError> {
        types::validate_batch(authed_node, &batch)?;
        if u32::try_from(batch.items.len()).is_err() {
            return Err(types::validation("too many items in batch"));
        }
        self.inner.queue.enqueue(authed_node, batch)
    }

    /// Enqueue and await the post-commit ack. Requires a running
    /// flusher (see [`Self::spawn_flusher`]) or a concurrent
    /// [`Self::flush_pending`] caller.
    pub async fn ingest(
        &self,
        authed_node: Uuid,
        batch: IngestBatch,
    ) -> Result<TrafficBatchAck, ApiError> {
        let receiver = self.enqueue(authed_node, batch).await?;
        receiver
            .await
            .map_err(|_| ApiError::internal("billing flush dropped the batch"))?
    }

    /// One queue slot per network request. Every original sample is
    /// charged to the queue's item bound before the page can be admitted.
    pub async fn ingest_page(
        &self,
        authed_node: Uuid,
        page: &relvo_proto::v1::TrafficBatchPage,
    ) -> Result<TrafficBatchAck, ApiError> {
        types::validate_page(authed_node, page, relvo_proto::MAX_TRAFFIC_ITEMS)?;
        let mut reports = page.reports.iter().map(|report| {
            let batch = IngestBatch::from_proto(report)?;
            types::validate_batch(authed_node, &batch)?;
            Ok::<_, ApiError>(batch)
        });
        let first = reports
            .next()
            .ok_or_else(|| types::validation("empty replay"))??;
        let additional = reports.collect::<Result<Vec<_>, _>>()?;
        let receiver = self
            .inner
            .queue
            .enqueue_group(authed_node, first, additional)?;
        if let Err(error) = self.flush_pending().await {
            tracing::warn!(%error, "billing replay flush failed");
        }
        receiver
            .await
            .map_err(|_| ApiError::internal("billing writer dropped replay"))?
    }

    /// Enqueue then flush immediately (hub path; coalesces
    /// any other pending batches into the same transaction).
    pub async fn ingest_and_flush(
        &self,
        authed_node: Uuid,
        batch: IngestBatch,
    ) -> Result<TrafficBatchAck, ApiError> {
        let receiver = self.enqueue(authed_node, batch).await?;
        if let Err(error) = self.flush_pending().await {
            // A different writer may already have settled this batch. Its
            // own post-commit receipt is authoritative for this caller.
            tracing::warn!(%error, "billing request flush failed");
        }
        receiver
            .await
            .map_err(|_| ApiError::internal("billing flush dropped the batch"))?
    }

    /// Flush every pending batch in one transaction; returns the
    /// number of batches settled. Test-deterministic entry point.
    pub async fn flush_pending(&self) -> Result<usize, ApiError> {
        flush::flush_pending(self).await
    }

    pub(crate) async fn publish_events(&self, events: &[PanelEvent]) {
        if let Some(bus) = &self.inner.event_bus {
            for event in events {
                if let Err(err) = bus.publish(event.clone()).await {
                    tracing::warn!(event_type = %event.event_type, error = %err, "billing event publish failed");
                }
            }
        }
    }

    /// Write-through cache refresh for routes loaded at flush:
    /// 1:1 with live routes, evicting referenced-but-missing routes,
    /// capped at `MAX_CACHE_ENTRIES` new entries (existing entries
    /// always refresh in place).
    pub(crate) fn refresh_rule_cache(
        &self,
        routes: &HashMap<Uuid, RouteMeta>,
        referenced: &HashSet<Uuid>,
    ) {
        let Some(cache) = &self.inner.cache else {
            return;
        };
        update_rule_cache(cache, routes, referenced);
    }

    /// Evict one route's cache entry (route CRUD / lifecycle seam).
    pub fn evict_route_cache(&self, route_id: Uuid) {
        if let Some(cache) = &self.inner.cache {
            cache.remove(&route_id);
        }
    }

    pub fn retain_live_route_cache(&self, live: &HashSet<Uuid>) {
        if let Some(cache) = &self.inner.cache {
            cache.retain(|route_id, _| live.contains(route_id));
        }
    }
}

impl BillingService {
    pub(crate) fn db_conn(&self) -> &DatabaseConnection {
        &self.inner.db
    }

    pub(crate) fn queue_ref(&self) -> &BatchQueue {
        &self.inner.queue
    }
}

/// Both accounting flushes and committed route edits publish the same
/// calculated multipliers. Malformed or deleted routes evict stale entries.
pub(crate) fn update_rule_cache(
    cache: &DashMap<Uuid, RuleBillingMeta>,
    routes: &HashMap<Uuid, RouteMeta>,
    referenced: &HashSet<Uuid>,
) {
    for route_id in referenced {
        if !routes.contains_key(route_id) {
            cache.remove(route_id);
        }
    }
    for meta in routes.values() {
        // Preserve the owner populated by the route service on refresh.
        let preserved_user_id = cache
            .get(&meta.id)
            .and_then(|existing| existing.value().user_id);
        let entry = RuleBillingMeta {
            route_id: meta.id,
            workspace_id: meta.workspace_id,
            user_id: preserved_user_id,
            applied_multiplier_bps: i32::try_from(meta.effective_multiplier_bps)
                .unwrap_or(i32::MAX),
            applied_overhead_bps: i32::try_from(meta.overhead_bps).unwrap_or(i32::MAX),
            traffic_limit_bytes: meta.traffic_limit,
            traffic_reset_cycle: meta.traffic_reset_cycle,
            traffic_reset_at: meta.traffic_reset_at,
        };
        if cache.contains_key(&meta.id) || cache.len() < MAX_CACHE_ENTRIES {
            cache.insert(meta.id, entry);
        }
    }
}
