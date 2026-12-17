//! Micro-batch flush: one transaction for every drained batch.
//!
//! Flush execution is serialized per service (`flush_lock`), so the
//! dedup check-then-insert sequence cannot race between the
//! background flusher, HTTP `ingest_and_flush` handlers and shutdown
//! draining; inserted batch/delta row counts are additionally
//! asserted against the accepted counts before rollup/quota writes
//! (a mismatch rolls the whole flush back with an error).
//!
//! Classification per batch (in queue order): bad stored node/route
//! config -> that batch only; unknown node -> `NotFound`; replay of
//! a stored `(node_id, seq_id)` matching its original receipt ->
//! ack, no double count; same key with different counters ->
//! `Conflict`; `seq_id <= min_retained_seq_id` with no stored batch
//! -> watermark ack-drop; otherwise candidate. Intra-flush
//! duplicates are **deferred**: their outcome mirrors the primary
//! batch's final outcome, resolved only after the primary is
//! classified/calculated/prechecked (and, on commit failure,
//! converted to the flush error by `flush_pending`). Per-candidate
//! overflow prechecks (rollup sums, route-used sums) reject only
//! the offending candidate before any writes; a database failure
//! rolls the whole flush back and errors every not-yet-failed
//! batch. Acks are sent only after commit.

use std::collections::{HashMap, HashSet};

use crate::services::quota::begin_immediate;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::services::lifecycle::sweep::evaluate_node_fuse;
use crate::services::rollup::store::{self, NodeRollupAgg, RouteRollupAgg};
use crate::traits::PanelEvent;

use super::BillingService;
use super::apply;
use super::build::{Accepted, BatchKey, calc_candidate};
use super::existing::{classify_parsed, load_existing};
use super::meta;
use super::periods::{Receipt, prepare};
use super::quota::apply_quota;
use super::retirement::Ledger;
use super::types::{IngestBatch, IngestItem, TrafficBatchAck, validate_batch, validation};

pub(super) type Outcome = Option<Result<TrafficBatchAck, ApiError>>;

pub(crate) struct Parsed {
    pub(crate) idx: usize,
    pub(crate) batch: IngestBatch,
    pub(crate) samples: Vec<IngestItem>,
    pub(super) receipt: Receipt,
}

pub(super) fn ack(batch: &IngestBatch) -> Result<TrafficBatchAck, ApiError> {
    Ok(TrafficBatchAck {
        seq_id: batch.seq_id,
        accepted_items: u32::try_from(batch.items.len())
            .map_err(|_| validation("too many items in batch"))?,
        accelerated_rule_ids: Vec::new(),
        quota_near_limit: false,
    })
}

/// Drain and flush. Returns the number of batches settled.
pub async fn flush_pending(svc: &BillingService) -> Result<usize, ApiError> {
    super::drain::run_flush(svc).await
}

pub(super) async fn settle(
    svc: &BillingService,
    pending: Vec<super::queue::PendingBatch>,
) -> Result<usize, ApiError> {
    let drained = pending.len();
    let mut outcomes: Vec<Outcome> = (0..drained).map(|_| None).collect();
    let mut parsed: Vec<Parsed> = Vec::new();
    for (idx, item) in pending.iter().enumerate() {
        match validate_batch(item.authed_node, &item.batch).and_then(|()| {
            prepare(&item.batch).map(|prepared| Parsed {
                idx,
                batch: item.batch.clone(),
                samples: prepared.samples,
                receipt: prepared.receipt,
            })
        }) {
            Ok(p) => parsed.push(p),
            Err(err) => outcomes[idx] = Some(Err(err)),
        }
    }
    // PendingBatch items are consumed below via their reply senders;
    // keep them aligned by index.
    let replies: Vec<_> = pending.into_iter().map(|p| p.reply).collect();

    let executed = execute_flush(svc, &parsed, &mut outcomes).await;
    let succeeded = executed.is_ok();
    let publish: Vec<PanelEvent> = match &executed {
        Ok(events) => events.clone(),
        Err(_) => Vec::new(),
    };
    match &executed {
        Ok(_) => {}
        Err(err) => {
            // Rollback: no batch may be acked. Convert undecided
            // and prematurely-Ok outcomes to the flush error
            // (fresh copies; ApiError is not Clone by design);
            // already-failed per-batch errors keep their code.
            for slot in &mut outcomes {
                match slot {
                    Some(Err(_)) => {}
                    _ => {
                        *slot = Some(Err(ApiError::new(err.code, err.message.clone())));
                    }
                }
            }
        }
    }
    for (slot, reply) in outcomes.into_iter().zip(replies) {
        let outcome =
            slot.unwrap_or_else(|| Err(ApiError::internal("billing flush produced no outcome")));
        if reply.send(outcome).is_err() {
            tracing::debug!("billing caller disconnected before receiving its outcome");
        }
    }
    if succeeded {
        svc.publish_events(&publish).await;
    }
    executed.map(|_| drained)
}

async fn execute_flush(
    svc: &BillingService,
    parsed: &[Parsed],
    outcomes: &mut [Outcome],
) -> Result<Vec<PanelEvent>, ApiError> {
    let mut events: Vec<PanelEvent> = Vec::new();
    if parsed.is_empty() {
        return Ok(events);
    }
    let txn = begin_immediate(svc.db_conn()).await?;
    meta::lock_routes(&txn, parsed).await?;

    let node_ids: HashSet<Uuid> = parsed.iter().map(|p| p.batch.node_id).collect();
    let (nodes, bad_nodes) = meta::load_nodes(&txn, &node_ids).await?;

    let keys: Vec<BatchKey> = parsed
        .iter()
        .map(|p| (p.batch.node_id, p.batch.seq_id))
        .collect();
    let existing = load_existing(&txn, &keys).await?;

    let classified = classify_parsed(parsed, &nodes, &bad_nodes, &existing, outcomes);

    let route_ids: HashSet<Uuid> = classified
        .candidates
        .iter()
        .flat_map(|p| p.samples.iter().map(|d| d.route_id))
        .collect();
    let mut routes = Ledger::load(&txn, &route_ids, &node_ids).await?;
    let accepted = calculate_accepted(classified.candidates, &routes, &nodes, outcomes);
    routes.periods =
        super::history::RouteHistory::load(&txn, &accepted, &mut routes.live, routes.now).await?;
    routes.grants = super::history::LockedGrants::load(&txn, &accepted, &routes).await?;
    let (accepted, rollup_maps) = precheck_accepted(accepted, &routes, &nodes, outcomes);
    let surviving_idx: HashSet<usize> = accepted.iter().map(|a| a.idx).collect();
    super::build::resolve_deferred_dups(
        outcomes,
        &classified.deferred,
        &classified.primary_by_key,
        &surviving_idx,
    );

    if accepted.is_empty() {
        txn.commit().await.map_err(ApiError::from)?;
        svc.refresh_rule_cache(&routes.live, &route_ids);
        return Ok(events);
    }

    persist_accepted(
        &txn,
        &accepted,
        &routes,
        &nodes,
        rollup_maps,
        outcomes,
        &mut events,
    )
    .await?;
    txn.commit().await.map_err(ApiError::from)?;
    svc.refresh_rule_cache(&routes.live, &route_ids);
    Ok(events)
}

/// Calculate deltas for candidate batches; bad/missing routes and
/// calculation failures reject only the offending candidate.
fn calculate_accepted(
    candidates: Vec<&Parsed>,
    routes: &Ledger,
    nodes: &HashMap<Uuid, meta::NodeMeta>,
    outcomes: &mut [Outcome],
) -> Vec<Accepted> {
    let mut accepted: Vec<Accepted> = Vec::new();
    for candidate in candidates {
        match calc_candidate(candidate, routes, nodes) {
            Ok(batch) => accepted.push(batch),
            Err(err) => outcomes[candidate.idx] = Some(Err(err)),
        }
    }
    accepted
}

/// Rollup aggregates accumulated by the overflow precheck.
struct RollupMaps {
    route: HashMap<(Uuid, String, DateTime<Utc>), RouteRollupAgg>,
    node: HashMap<(Uuid, String, DateTime<Utc>), NodeRollupAgg>,
}

/// Per-candidate overflow precheck before any writes; rejected
/// candidates keep only their own outcome error.
fn precheck_accepted(
    accepted: Vec<Accepted>,
    routes: &Ledger,
    nodes: &HashMap<Uuid, meta::NodeMeta>,
    outcomes: &mut [Outcome],
) -> (Vec<Accepted>, RollupMaps) {
    let mut billed_running = HashMap::new();
    let mut route_agg_map: HashMap<(Uuid, String, DateTime<Utc>), RouteRollupAgg> = HashMap::new();
    let mut node_agg_map: HashMap<(Uuid, String, DateTime<Utc>), NodeRollupAgg> = HashMap::new();
    let mut surviving: Vec<Accepted> = Vec::new();
    for acc in accepted {
        match super::build::try_accept_candidate(
            &acc,
            routes,
            nodes,
            &mut billed_running,
            &mut route_agg_map,
            &mut node_agg_map,
        ) {
            Ok(()) => surviving.push(acc),
            Err(err) => outcomes[acc.idx] = Some(Err(err)),
        }
    }
    (
        surviving,
        RollupMaps {
            route: route_agg_map,
            node: node_agg_map,
        },
    )
}

/// Write accepted batches/deltas, rollups, quota and node fuses
/// inside the flush transaction; ack outcomes are set here but the
/// transaction commits (and acks are sent) in the caller.
async fn persist_accepted(
    txn: &sea_orm::DatabaseTransaction,
    accepted: &[Accepted],
    routes: &Ledger,
    nodes: &HashMap<Uuid, meta::NodeMeta>,
    rollup_maps: RollupMaps,
    outcomes: &mut [Outcome],
    events: &mut Vec<PanelEvent>,
) -> Result<(), ApiError> {
    // Batch + delta writes (chunked multi-row); assert inserted
    // counts before any rollup/quota writes (concurrency backstop).
    let inserted_batches = apply::insert_batches(txn, accepted).await?;
    let (live, retired): (Vec<_>, Vec<_>) = accepted
        .iter()
        .flat_map(|a| a.audit_rows.iter().cloned())
        .partition(|row| routes.live.contains_key(&row.route_id));
    let inserted_deltas =
        apply::insert_deltas(txn, &live).await? + apply::insert_late_deltas(txn, &retired).await?;
    let expected_batches = u64::try_from(accepted.len()).unwrap_or(u64::MAX);
    let expected_deltas = u64::try_from(live.len() + retired.len()).unwrap_or(u64::MAX);
    if inserted_batches != expected_batches || inserted_deltas != expected_deltas {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "concurrent insert conflict during billing flush",
        ));
    }

    let route_aggs: Vec<RouteRollupAgg> = rollup_maps.route.into_values().collect();
    let node_aggs: Vec<NodeRollupAgg> = rollup_maps.node.into_values().collect();
    store::upsert_route_rollups(txn, &route_aggs)
        .await
        .map_err(ApiError::from)?;
    store::upsert_node_rollups(txn, &node_aggs)
        .await
        .map_err(ApiError::from)?;

    // Quota waterfall + route counters/lifecycle (take-strict).
    let quota = apply_quota(txn, accepted, routes, events).await?;

    // Node fuse for reporting nodes; quota-transition bumps fold
    // into the fuse evaluation's single +1 per node (see lifecycle).
    // Historical WAL delivery can cross a monthly reset. Bucket by event
    // time, but only the panel's current period may change live node state.
    let fuse_at = Utc::now();
    let fuse_nodes: HashSet<Uuid> = accepted.iter().map(|a| a.node_id).collect();
    for node_id in &fuse_nodes {
        if let Some(node_meta) = nodes.get(node_id) {
            evaluate_node_fuse(
                txn,
                &node_meta.row,
                fuse_at,
                quota.bump_nodes.contains(node_id),
                events,
            )
            .await?;
        }
    }

    for acc in accepted {
        let (accelerated_rule_ids, quota_near_limit) =
            quota.reporting_hint(acc, nodes.get(&acc.node_id));
        outcomes[acc.idx] = Some(Ok(TrafficBatchAck {
            seq_id: acc.seq_id,
            accepted_items: acc.item_count,
            accelerated_rule_ids,
            quota_near_limit,
        }));
    }
    Ok(())
}
