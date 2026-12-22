//! Per-delta calculation and rollup aggregation for a flush.
//!
//! The effective multiplier applied here is the precombined
//! snapshot from `meta`. The calculation uses
//! `effective_multiplier_bps` verbatim via a single-factor
//! `IngressOnly` application and never recomputes per-leg
//! factors. Per-hop factors are folded into that snapshot
//! upstream by `meta::load_routes` (same derivation as the
//! route-side billing cache sync), so DB and cache snapshots
//! agree by construction.
//!
//! Ledger checks every original item before aggregating. A live tunnel
//! requires the actual assigned position. An already replaced or deleted
//! leg additionally requires an in-window historical binding.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::dto::enums::BucketType;
use crate::error::{ApiError, ErrorCode};
use crate::services::rate_calculator::{MultiplierMode, billed_for_delta_i64, counted_node_bytes};
use crate::services::rollup::buckets::{local_bucket_start, utc_bucket_start};
use crate::services::rollup::prune::RollupWindow;
use crate::services::rollup::store::{NodeRollupAgg, RouteRollupAgg};
use crate::traits::PanelEvent;

use super::apply::DeltaRow;
use super::flush::Parsed;
use super::history::RouteCounter;
use super::meta::NodeMeta;
use super::periods::Receipt;
use super::retirement::Ledger;
use super::types::{leg_to_proto, validation};
/// `(node_id, seq_id)` batch identity key.
pub(crate) type BatchKey = (Uuid, i64);

/// Intra-flush duplicate deferred for settlement: `(outcome idx, seq_id, item count)`.
pub(crate) type DeferredDup = (usize, i64, u32);

/// Deferred duplicates keyed by their primary batch key.
pub(crate) type DeferredDups = HashMap<BatchKey, Vec<DeferredDup>>;

pub(crate) struct CalcDelta {
    pub(super) record_id: Option<Uuid>,
    pub(crate) row: DeltaRow,
    pub(crate) counted: i64,
    pub(super) node_direction: crate::dto::enums::NodeBillingDirection,
    pub(super) rate_from: i64,
    pub(super) direction: crate::services::rate_calculator::BillingDirection,
    pub(crate) period_hour_unix: i64,
}

pub(crate) struct Accepted {
    pub(crate) idx: usize,
    pub(crate) node_id: Uuid,
    pub(crate) seq_id: i64,
    pub(crate) reported_at: DateTime<Utc>,
    pub(crate) item_count: u32,
    pub(super) receipt: Receipt,
    pub(super) quarantined_items: Option<serde_json::Value>,
    pub(crate) audit_rows: Vec<DeltaRow>,
    pub(crate) deltas: Vec<CalcDelta>,
}

pub(crate) fn add_checked(slot: &mut i64, value: i64) -> Result<(), ApiError> {
    *slot = slot
        .checked_add(value)
        .ok_or_else(|| validation("rollup sum overflow"))?;
    Ok(())
}

/// Attribute incremental charges in timestamp order inside a single
/// (batch, route, leg, UTC hour). The final total must equal billing the
/// whole hour once, including max-of-directions and fractional rounding.
#[derive(Default)]
struct Hour {
    incoming: i64,
    outgoing: i64,
    rx: i64,
    tx: i64,
    billed: i64,
    counted: i64,
}

impl Hour {
    fn increment(
        &mut self,
        delta: &super::types::IngestItem,
        route: super::retirement::Rates,
        node: &NodeMeta,
    ) -> Result<(i64, i64), ApiError> {
        add_checked(&mut self.incoming, delta.raw_in_bytes)?;
        add_checked(&mut self.outgoing, delta.raw_out_bytes)?;
        add_checked(&mut self.rx, delta.wire_rx_bytes)?;
        add_checked(&mut self.tx, delta.wire_tx_bytes)?;
        let proto_leg = leg_to_proto(&delta.leg_role)?;
        let billed = billed_for_delta_i64(
            route.billing_direction,
            &[route.effective_multiplier_bps],
            MultiplierMode::IngressOnly,
            route.overhead_bps,
            proto_leg,
            self.incoming,
            self.outgoing,
        )
        .map_err(|err| validation(format!("billing calculation failed: {err}")))?;
        let billed_i64 = i64::try_from(billed.billed_bytes)
            .map_err(|_| validation("billed_bytes exceeds i64 range"))?;
        let counted = counted_node_bytes(
            node.billing_direction,
            u64::try_from(self.rx).map_err(|_| validation("wire_rx_bytes negative"))?,
            u64::try_from(self.tx).map_err(|_| validation("wire_tx_bytes negative"))?,
        )
        .map_err(|err| validation(format!("node counted calculation failed: {err}")))?;
        let counted_i64 =
            i64::try_from(counted).map_err(|_| validation("counted bytes exceed i64 range"))?;
        let result = (billed_i64 - self.billed, counted_i64 - self.counted);
        self.billed = billed_i64;
        self.counted = counted_i64;
        Ok(result)
    }
}

pub(super) fn calc_candidate(
    candidate: &Parsed,
    routes: &Ledger,
    nodes: &HashMap<Uuid, NodeMeta>,
) -> Result<Accepted, ApiError> {
    let node = nodes
        .get(&candidate.batch.node_id)
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "reporting node not found"))?;
    let mut out = Vec::with_capacity(candidate.samples.len());
    let mut quarantined = Vec::new();
    let mut previous = None;
    let mut hour = Hour::default();
    let mut price_start = 0;
    for delta in &candidate.samples {
        if let Some(item) = routes.quarantine(&candidate.batch, delta)? {
            quarantined.push(item);
            continue;
        }
        let key = (
            delta.route_id,
            &delta.leg_role,
            delta.period_hour_unix.div_euclid(3600),
        );
        if previous != Some(key) {
            previous = Some(key);
            hour = Hour::default();
        }
        let period = routes.period(&delta.route_id, delta.period_hour_unix)?;
        if price_start != period.start {
            price_start = period.start;
            // A route price cut never resets the node's independent NIC maximum.
            hour.incoming = 0;
            hour.outgoing = 0;
            hour.billed = 0;
        }
        let route = period.terms;
        let (billed_i64, counted_i64) = hour.increment(delta, route, node)?;
        out.push(CalcDelta {
            record_id: None,
            row: DeltaRow {
                node_id: candidate.batch.node_id,
                seq_id: candidate.batch.seq_id,
                route_id: delta.route_id,
                leg_role: delta.leg_role.clone(),
                raw_in_bytes: delta.raw_in_bytes,
                raw_out_bytes: delta.raw_out_bytes,
                wire_rx_bytes: delta.wire_rx_bytes,
                wire_tx_bytes: delta.wire_tx_bytes,
                diag_bytes: delta.diag_bytes,
                applied_multiplier_bps: i32::try_from(route.effective_multiplier_bps)
                    .map_err(|_| validation("applied multiplier exceeds i32 range"))?,
                applied_overhead_bps: i32::try_from(route.overhead_bps)
                    .map_err(|_| validation("applied overhead exceeds i32 range"))?,
                billed_bytes: billed_i64,
            },
            counted: counted_i64,
            node_direction: node.billing_direction,
            rate_from: period.start,
            direction: route.billing_direction,
            period_hour_unix: delta.period_hour_unix,
        });
    }
    // The frozen audit PK is (node,seq,route,leg), not an individual
    // period. Keep one aggregate audit row, but SUM already rounded billed
    // bytes from the hourly calculations rather than reapplying max/round.
    let mut audits = Vec::<DeltaRow>::new();
    for d in &out {
        let row = &d.row;
        if let Some(prev) = audits.last_mut()
            && prev.route_id == row.route_id
            && prev.leg_role == row.leg_role
        {
            add_checked(&mut prev.billed_bytes, row.billed_bytes)?;
            add_checked(&mut prev.raw_in_bytes, row.raw_in_bytes)?;
            add_checked(&mut prev.raw_out_bytes, row.raw_out_bytes)?;
            add_checked(&mut prev.wire_rx_bytes, row.wire_rx_bytes)?;
            add_checked(&mut prev.wire_tx_bytes, row.wire_tx_bytes)?;
            add_checked(&mut prev.diag_bytes, row.diag_bytes)?;
        } else {
            audits.push(row.clone());
        }
    }
    Ok(Accepted {
        idx: candidate.idx,
        node_id: candidate.batch.node_id,
        seq_id: candidate.batch.seq_id,
        reported_at: DateTime::from_timestamp(candidate.batch.reported_at_unix, 0)
            .ok_or_else(|| validation("reported_at_unix out of range"))?,
        item_count: u32::try_from(candidate.batch.items.len())
            .map_err(|_| validation("too many items in batch"))?,
        receipt: candidate.receipt,
        quarantined_items: (!quarantined.is_empty())
            .then_some(serde_json::Value::Array(quarantined)),
        audit_rows: audits,
        deltas: out,
    })
}

pub(super) type Buckets<T> = HashMap<(Uuid, &'static str, DateTime<Utc>), T>;

fn build_rollups(
    accepted: &[Accepted],
    routes: &Ledger,
    nodes: &HashMap<Uuid, NodeMeta>,
) -> Result<(Buckets<RouteRollupAgg>, Buckets<NodeRollupAgg>), ApiError> {
    let window = RollupWindow::at(routes.now);
    let mut route_aggs: Buckets<RouteRollupAgg> = HashMap::new();
    let mut node_aggs: Buckets<NodeRollupAgg> = HashMap::new();
    for acc in accepted {
        let node = nodes
            .get(&acc.node_id)
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "reporting node not found"))?;
        for delta in &acc.deltas {
            // Node track: every leg (incl. diag wire bytes).
            for bucket in [BucketType::Minute, BucketType::Hour, BucketType::Day] {
                let start = local_bucket_start(delta.period_hour_unix, bucket, node.tz)?;
                if !window.keeps(bucket, start) {
                    continue;
                }
                let key = (acc.node_id, bucket_str(bucket), start);
                let agg = node_aggs.entry(key).or_insert_with(|| NodeRollupAgg {
                    node_id: acc.node_id,
                    bucket_type: bucket_str(bucket).to_owned(),
                    bucket_start: start,
                    nic_rx_bytes: 0,
                    nic_tx_bytes: 0,
                    counted_quota_bytes: 0,
                });
                add_checked(&mut agg.nic_rx_bytes, delta.row.wire_rx_bytes)?;
                add_checked(&mut agg.nic_tx_bytes, delta.row.wire_tx_bytes)?;
                add_checked(&mut agg.counted_quota_bytes, delta.counted)?;
            }
            // User track: ingress only.
            if delta.row.leg_role == "ingress" && routes.live.contains_key(&delta.row.route_id) {
                for bucket in [BucketType::Minute, BucketType::Hour, BucketType::Day] {
                    let start = utc_bucket_start(delta.period_hour_unix, bucket)?;
                    if !window.keeps(bucket, start) {
                        continue;
                    }
                    let key = (delta.row.route_id, bucket_str(bucket), start);
                    let agg = route_aggs.entry(key).or_insert_with(|| RouteRollupAgg {
                        route_id: delta.row.route_id,
                        bucket_type: bucket_str(bucket).to_owned(),
                        bucket_start: start,
                        raw_in_bytes: 0,
                        raw_out_bytes: 0,
                        wire_bytes: 0,
                        billed_bytes: 0,
                    });
                    add_checked(&mut agg.raw_in_bytes, delta.row.raw_in_bytes)?;
                    add_checked(&mut agg.raw_out_bytes, delta.row.raw_out_bytes)?;
                    let wire = delta
                        .row
                        .wire_rx_bytes
                        .checked_add(delta.row.wire_tx_bytes)
                        .ok_or_else(|| validation("wire sum overflow"))?;
                    add_checked(&mut agg.wire_bytes, wire)?;
                    add_checked(&mut agg.billed_bytes, delta.row.billed_bytes)?;
                }
            }
        }
    }
    Ok((route_aggs, node_aggs))
}

/// Per-candidate overflow precheck (transactional merge into the
/// running rollup/billed maps): rollup-sum or route-used overflow
/// rejects only this candidate, leaving sibling batches untouched.
/// Maps are only replaced on success.
pub(super) fn try_accept_candidate(
    accepted: &[Accepted],
    routes: &Ledger,
    nodes: &HashMap<Uuid, NodeMeta>,
    billed_running: &mut HashMap<RouteCounter, i64>,
    route_map: &mut Buckets<RouteRollupAgg>,
    node_map: &mut Buckets<NodeRollupAgg>,
) -> Result<(), ApiError> {
    let (mut route_aggs, mut node_aggs) = build_rollups(accepted, routes, nodes)?;
    // Stage only touched keys. No sibling's totals change if a later key
    // overflows, and an unrelated large microbatch need not be copied.
    for (key, agg) in &mut route_aggs {
        if let Some(old) = route_map.get(key) {
            add_checked(&mut agg.raw_in_bytes, old.raw_in_bytes)?;
            add_checked(&mut agg.raw_out_bytes, old.raw_out_bytes)?;
            add_checked(&mut agg.wire_bytes, old.wire_bytes)?;
            add_checked(&mut agg.billed_bytes, old.billed_bytes)?;
        }
    }
    for (key, agg) in &mut node_aggs {
        if let Some(old) = node_map.get(key) {
            add_checked(&mut agg.nic_rx_bytes, old.nic_rx_bytes)?;
            add_checked(&mut agg.nic_tx_bytes, old.nic_tx_bytes)?;
            add_checked(&mut agg.counted_quota_bytes, old.counted_quota_bytes)?;
        }
    }
    let mut local_billed: HashMap<RouteCounter, i64> = HashMap::new();
    for delta in accepted.iter().flat_map(|a| &a.deltas) {
        if delta.row.leg_role == "ingress" && delta.row.billed_bytes > 0 {
            super::history::check_pending_reset(
                routes,
                delta.row.route_id,
                delta.period_hour_unix,
            )?;
            let key = routes
                .periods
                .counter(delta.row.route_id, delta.period_hour_unix);
            let entry = local_billed.entry(key).or_insert(0);
            *entry = entry
                .checked_add(delta.row.billed_bytes)
                .ok_or_else(|| validation("route billed sum overflow"))?;
        }
    }
    for (&key, local) in &mut local_billed {
        let (id, end) = key;
        let used = match end {
            Some(end) => routes.periods.used((id, end))?,
            None => routes.live.get(&id).map_or(0, |m| m.traffic_used),
        };
        let running = billed_running.get(&key).copied().unwrap_or(0);
        used.checked_add(running)
            .and_then(|v| v.checked_add(*local))
            .ok_or_else(|| validation("traffic_used overflow"))?;
        add_checked(local, running)?;
    }
    if route_map.is_empty() {
        *route_map = route_aggs;
    } else {
        route_map.extend(route_aggs);
    }
    if node_map.is_empty() {
        *node_map = node_aggs;
    } else {
        node_map.extend(node_aggs);
    }
    billed_running.extend(local_billed);
    Ok(())
}

/// Settle intra-flush duplicates deferred during classification:
/// each duplicate mirrors its primary batch — ack template when
/// the primary survived precheck, otherwise a fresh copy of the
/// primary's error.
pub(crate) fn resolve_deferred_dups(
    outcomes: &mut [Option<Result<super::types::TrafficBatchAck, ApiError>>],
    deferred: &DeferredDups,
    primary_by_key: &HashMap<(Uuid, i64), usize>,
    surviving: &std::collections::HashSet<usize>,
) {
    for (key, dups) in deferred {
        let Some(primary_idx) = primary_by_key.get(key).copied() else {
            continue;
        };
        for (dup_idx, seq_id, item_count) in dups {
            outcomes[*dup_idx] = Some(if surviving.contains(&primary_idx) {
                Ok(super::types::TrafficBatchAck {
                    seq_id: *seq_id,
                    accepted_items: *item_count,
                    accelerated_rule_ids: Vec::new(),
                    quota_near_limit: false,
                    remaining_bytes: None,
                })
            } else {
                match &outcomes[primary_idx] {
                    Some(Err(err)) => Err(ApiError::new(err.code, err.message.clone())),
                    _ => Err(ApiError::internal(
                        "primary batch was not accepted in this flush",
                    )),
                }
            });
        }
    }
}

fn bucket_str(bucket: BucketType) -> &'static str {
    crate::services::rollup::buckets::bucket_type_str(bucket)
}

pub(crate) fn event(
    event_type: &str,
    payload: serde_json::Value,
    now: DateTime<Utc>,
) -> PanelEvent {
    PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: event_type.to_owned(),
        actor_id: None,
        payload,
        occurred_at_unix: now.timestamp(),
    }
}
