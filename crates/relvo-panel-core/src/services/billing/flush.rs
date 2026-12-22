//! Micro-batch flush: one transaction for every drained batch.
//!
//! Flush execution is serialized per service (`flush_lock`), so the
//! dedup check-then-insert sequence cannot race between the
//! background flusher, hub `ingest_and_flush` handlers and shutdown
//! draining; inserted batch/delta row counts are additionally
//! asserted against the accepted counts before rollup/quota writes
//! (a mismatch rolls the whole flush back with an error).
//!
//! Classification per batch (in queue order): bad stored node/route
//! config -> that batch only; unknown node -> `NotFound`; replay of
//! a stored `(node_id, seq_id)` matching its original receipt ->
//! ack, no double count; same key with different counters ->
//! `Conflict`; a pruned sequence outside any receipt gap gets an
//! idempotent acknowledgement; otherwise candidate. Intra-flush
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
use chrono::Utc;
use sea_orm::TransactionTrait;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::services::lifecycle::sweep::evaluate_metered_node;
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
        remaining_bytes: None,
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

    let executed = execute_flush(svc, &parsed, &mut outcomes, false).await;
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

pub(super) async fn execute_flush(
    svc: &BillingService,
    parsed: &[Parsed],
    outcomes: &mut [Outcome],
    page: bool,
) -> Result<Vec<PanelEvent>, ApiError> {
    if parsed.is_empty() {
        return Ok(Vec::new());
    }
    let txn = begin_immediate(svc.db_conn()).await?;
    meta::lock_routes(&txn, parsed).await?;

    let node_ids: HashSet<Uuid> = parsed.iter().map(|p| p.batch.node_id).collect();
    let (nodes, bad_nodes) = meta::load_nodes(&txn, &node_ids).await?;

    let keys: Vec<BatchKey> = parsed
        .iter()
        .map(|p| (p.batch.node_id, p.batch.seq_id))
        .collect();
    let mut existing = load_existing(&txn, &keys).await?;

    let gaps = super::existing::unconfirmed(&txn, &keys, &nodes, &mut existing).await?;
    let classified = classify_parsed(parsed, &nodes, &bad_nodes, &existing, &gaps, outcomes);

    let route_ids: HashSet<Uuid> = classified
        .candidates
        .iter()
        .flat_map(|p| p.samples.iter().map(|d| d.route_id))
        .collect();
    let earliest = classified
        .candidates
        .iter()
        .flat_map(|p| p.samples.iter().map(|d| d.period_hour_unix))
        .min()
        .unwrap_or(i64::MAX);
    let mut routes = Ledger::load(&txn, &route_ids, &node_ids, earliest).await?;
    let accepted = calculate_accepted(classified.candidates, &routes, &nodes, outcomes);
    if page {
        for slot in &mut *outcomes {
            if let Some(Err(err)) = slot {
                return Err(ApiError::new(err.code, err.message.clone()));
            }
        }
    }
    let mut events = Vec::new();
    routes.periods = super::history::RouteHistory::load(
        &txn,
        &accepted,
        &mut routes.live,
        routes.now,
        &mut events,
    )
    .await?;
    routes.grants = super::history::LockedGrants::load(&txn, &accepted, &routes).await?;
    let (accepted, rollup_maps) = precheck_accepted(
        accepted,
        &routes,
        &nodes,
        outcomes,
        &txn,
        svc.inner.settlement.get().map(AsRef::as_ref),
        page,
    )
    .await?;
    if !classified.deferred.is_empty() {
        let surviving_idx: HashSet<usize> = accepted.iter().map(|a| a.idx).collect();
        super::build::resolve_deferred_dups(
            outcomes,
            &classified.deferred,
            &classified.primary_by_key,
            &surviving_idx,
        );
    }
    if !accepted.is_empty() {
        let raw = if page {
            super::segments::retain(&txn, &accepted, &routes, &nodes).await?
        } else {
            accepted.iter().collect()
        };
        persist_receipts(&txn, &raw, &routes).await?;
        events.extend(
            persist_accepted(&txn, &accepted, &routes, &nodes, rollup_maps, outcomes, svc).await?,
        );
    }
    if let Some(bus) = &svc.inner.event_bus {
        for event in &events {
            bus.stage(&txn, event).await?;
        }
    }
    txn.commit().await.map_err(ApiError::from)?;
    if let Some(hook) = svc.inner.settlement.get() {
        for batch in &accepted {
            hook.committed(batch.node_id, &batch.audit_rows);
        }
    }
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
#[derive(Default)]
struct RollupMaps {
    entries: Vec<Box<dyn super::settlement::PendingEntries>>,
    route: super::build::Buckets<RouteRollupAgg>,
    node: super::build::Buckets<NodeRollupAgg>,
}

/// Per-candidate overflow precheck before any writes; rejected
/// candidates keep only their own outcome error.
async fn precheck_accepted(
    mut accepted: Vec<Accepted>,
    routes: &Ledger,
    nodes: &HashMap<Uuid, meta::NodeMeta>,
    outcomes: &mut [Outcome],
    txn: &sea_orm::DatabaseTransaction,
    hook: Option<&dyn super::settlement::Settlement>,
    page: bool,
) -> Result<(Vec<Accepted>, RollupMaps), ApiError> {
    let mut billed_running = HashMap::new();
    let mut maps = RollupMaps::default();
    // A page already owns a dedicated all-or-nothing transaction. Price
    // in original sequence order with a single read of historical terms.
    if page {
        if let Some(hook) = hook {
            maps.entries
                .extend(super::settlement::price(hook, txn, routes, &mut accepted).await?);
        }
        super::build::try_accept_candidate(
            &accepted,
            routes,
            nodes,
            &mut billed_running,
            &mut maps.route,
            &mut maps.node,
        )?;
        return Ok((accepted, maps));
    }
    let mut surviving: Vec<Accepted> = Vec::new();
    for mut acc in accepted {
        let savepoint = if let Some(hook) = hook {
            let save = txn.begin().await?;
            match super::settlement::price(hook, &save, routes, std::slice::from_mut(&mut acc))
                .await
            {
                Ok(writes) => Some((save, writes)),
                Err(err) => {
                    save.rollback().await?;
                    if err.code == ErrorCode::InternalError {
                        return Err(err);
                    }
                    outcomes[acc.idx] = Some(Err(err));
                    continue;
                }
            }
        } else {
            None
        };
        match super::build::try_accept_candidate(
            std::slice::from_ref(&acc),
            routes,
            nodes,
            &mut billed_running,
            &mut maps.route,
            &mut maps.node,
        ) {
            Ok(()) => {
                if let Some((save, entries)) = savepoint {
                    save.commit().await?;
                    maps.entries.extend(entries);
                }
                surviving.push(acc);
            }
            Err(err) => {
                if let Some((save, _)) = savepoint {
                    save.rollback().await?;
                }
                outcomes[acc.idx] = Some(Err(err));
            }
        }
    }
    Ok((surviving, maps))
}

// Duplicates have been screened before entering the write path. Never
// issue another SQL statement in a failed transaction or acknowledge a
// race as a successful replay. Let the caller retry after rollback.
fn receipt_error(error: sea_orm::DbErr) -> ApiError {
    if matches!(
        error.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    ) {
        receipt_conflict()
    } else {
        ApiError::from(error)
    }
}

fn receipt_conflict() -> ApiError {
    ApiError::new(
        ErrorCode::Conflict,
        "concurrent insert conflict during billing flush",
    )
}

async fn persist_receipts(
    txn: &sea_orm::DatabaseTransaction,
    accepted: &[&Accepted],
    routes: &Ledger,
) -> Result<(), ApiError> {
    // Batch + delta writes (chunked multi-row); assert inserted
    // counts before any rollup/quota writes (concurrency backstop).
    let inserted_batches = apply::insert_batches(txn, accepted)
        .await
        .map_err(receipt_error)?;
    let (live, retired) = super::audit::split(accepted, routes)?;
    let inserted_deltas = apply::insert_deltas(txn, &live)
        .await
        .map_err(receipt_error)?
        + apply::insert_late_deltas(txn, &retired)
            .await
            .map_err(receipt_error)?;
    let expected_batches = u64::try_from(accepted.len()).unwrap_or(u64::MAX);
    let expected_deltas = u64::try_from(live.len() + retired.len()).unwrap_or(u64::MAX);
    if inserted_batches != expected_batches || inserted_deltas != expected_deltas {
        return Err(receipt_conflict());
    }

    Ok(())
}

/// Write rollups, quota and node fuses
/// inside the flush transaction; ack outcomes are set here but the
/// transaction commits (and acks are sent) in the caller.
async fn persist_accepted(
    txn: &sea_orm::DatabaseTransaction,
    accepted: &[Accepted],
    routes: &Ledger,
    nodes: &HashMap<Uuid, meta::NodeMeta>,
    rollup_maps: RollupMaps,
    outcomes: &mut [Outcome],
    svc: &BillingService,
) -> Result<Vec<PanelEvent>, ApiError> {
    let mut events = Vec::new();
    let route_aggs: Vec<RouteRollupAgg> = rollup_maps.route.into_values().collect();
    let node_aggs: Vec<NodeRollupAgg> = rollup_maps.node.into_values().collect();
    store::upsert_route_rollups(txn, &route_aggs)
        .await
        .map_err(ApiError::from)?;
    store::upsert_node_rollups(txn, &node_aggs)
        .await
        .map_err(ApiError::from)?;

    // Quota waterfall + route counters/lifecycle (take-strict).
    let quota = apply_quota(
        txn,
        accepted,
        routes,
        &mut events,
        svc.inner.usage_observer.get().copied(),
        svc.inner.flow.get().map(AsRef::as_ref),
    )
    .await?;

    // Node fuse for reporting nodes; quota-transition bumps fold
    // into the fuse evaluation's single +1 per node (see lifecycle).
    // Historical WAL delivery can cross a monthly reset. Bucket by event
    // time, but only the panel's current period may change live node state.
    let fuse_at = Utc::now();
    let fuse_nodes: HashSet<Uuid> = accepted.iter().map(|a| a.node_id).collect();
    let usage = super::nodes::current_usage(txn, nodes, &fuse_nodes, &node_aggs, fuse_at).await?;
    let totals: HashMap<_, _> = usage.iter().map(|u| (u.node_id, u.after_bytes)).collect();
    for node_id in &fuse_nodes {
        if let Some(node_meta) = nodes.get(node_id) {
            evaluate_metered_node(
                txn,
                &node_meta.row,
                fuse_at,
                quota.bump_nodes.contains(node_id),
                &mut events,
                totals.get(node_id).copied().unwrap_or_default(),
            )
            .await?;
        }
    }

    if let Some(hook) = svc.inner.settlement.get() {
        super::settlement::persist(txn, rollup_maps.entries, &quota.allocations).await?;
        hook.finish(txn, &quota.balances, &usage, &events).await?;
    }
    for acc in accepted {
        let (accelerated_rule_ids, quota_near_limit, remaining_bytes) =
            quota.reporting_hint(acc, nodes.get(&acc.node_id));
        outcomes[acc.idx] = Some(Ok(TrafficBatchAck {
            seq_id: acc.seq_id,
            accepted_items: acc.item_count,
            accelerated_rule_ids,
            quota_near_limit,
            remaining_bytes,
        }));
    }
    Ok(events)
}
