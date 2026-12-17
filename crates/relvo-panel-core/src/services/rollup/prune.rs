//! Tiered TTL cleanup.
//!
//! Retention: `TRAFFIC_DELTA` + `TRAFFIC_BATCH` 7 days (batch
//! `reported_at` is the delta's only timestamp; deltas are deleted
//! via their batch), route-rollup `minute` 7 days, `hour` 90 days,
//! `day` forever; node-rollup `hour` 90 days, `day` forever. Before a
//! batch row is deleted its `(node_id, seq_id)` advances that node's
//! `NODE.min_retained_seq_id` watermark to the maximum pruned seq;
//! replays at or below the watermark are then ack-dropped by ingest
//! (see `billing` for replay semantics).
//!
//! Deletes are chunked (500 batch keys per round) inside one
//! transaction so a single large prune cannot hold the WAL write lock
//! for an unbounded statement.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use sea_orm::sea_query::Query;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, DbErr, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set, TransactionTrait,
};
use uuid::Uuid;

use crate::entity::{
    late_traffic_delta, node, node_traffic_rollup, retired_route, traffic_batch, traffic_delta,
    traffic_rollup,
};
pub(crate) const BATCH_RETENTION: Duration = Duration::days(7);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TtlCleanupReport {
    pub deltas_deleted: u64,
    pub batches_deleted: u64,
    pub route_rollups_deleted: u64,
    pub node_rollups_deleted: u64,
    pub watermarks_advanced: usize,
}

const CHUNK: u64 = 500;

fn batch_keys_condition(keys: &[(Uuid, i64)]) -> Condition {
    let mut cond = Condition::any();
    for (node_id, seq_id) in keys {
        cond = cond.add(
            Condition::all()
                .add(traffic_batch::Column::NodeId.eq(*node_id))
                .add(traffic_batch::Column::SeqId.eq(*seq_id)),
        );
    }
    cond
}

fn delta_keys_condition(keys: &[(Uuid, i64)]) -> Condition {
    let mut cond = Condition::any();
    for (node_id, seq_id) in keys {
        cond = cond.add(
            Condition::all()
                .add(traffic_delta::Column::NodeId.eq(*node_id))
                .add(traffic_delta::Column::SeqId.eq(*seq_id)),
        );
    }
    cond
}

pub async fn run_ttl_cleanup(
    db: &DatabaseConnection,
    now: DateTime<Utc>,
) -> Result<TtlCleanupReport, DbErr> {
    let batch_cutoff = now - BATCH_RETENTION;
    let minute_cutoff = now - Duration::days(7);
    let hour_cutoff = now - Duration::days(90);
    let txn = db.begin().await?;
    let mut report = TtlCleanupReport::default();
    let mut max_pruned: HashMap<Uuid, i64> = HashMap::new();

    loop {
        let batches = traffic_batch::Entity::find()
            .filter(traffic_batch::Column::ReportedAt.lt(batch_cutoff))
            .order_by_asc(traffic_batch::Column::SeqId)
            .limit(CHUNK)
            .all(&txn)
            .await?;
        if batches.is_empty() {
            break;
        }
        let keys: Vec<(Uuid, i64)> = batches.iter().map(|b| (b.node_id, b.seq_id)).collect();
        for (node_id, seq_id) in &keys {
            let entry = max_pruned.entry(*node_id).or_insert(*seq_id);
            *entry = (*entry).max(*seq_id);
        }
        let deltas = traffic_delta::Entity::delete_many()
            .filter(delta_keys_condition(&keys))
            .exec(&txn)
            .await?;
        report.deltas_deleted += deltas.rows_affected;
        let deleted = traffic_batch::Entity::delete_many()
            .filter(batch_keys_condition(&keys))
            .exec(&txn)
            .await?;
        report.batches_deleted += deleted.rows_affected;
        if keys.len() < usize::try_from(CHUNK).unwrap_or(usize::MAX) {
            break;
        }
    }

    // Compact retired_leg bindings remain until node/workspace deletion.
    // They allow old WAL samples to be quarantined after billing expires.
    // Batch deletion cascades into late_traffic_delta. A compacted WAL
    // receipt can be younger than the retired route it references. Keep
    // its audit until batch expiry.
    retired_route::Entity::delete_many()
        .filter(retired_route::Column::RetiredAt.lt(batch_cutoff))
        .filter(
            retired_route::Column::RouteId.not_in_subquery(
                Query::select()
                    .column(late_traffic_delta::Column::RouteId)
                    .from(late_traffic_delta::Entity)
                    .to_owned(),
            ),
        )
        .exec(&txn)
        .await?;

    for (node_id, max_seq) in &max_pruned {
        if let Some(model) = node::Entity::find_by_id(*node_id).one(&txn).await?
            && *max_seq > model.min_retained_seq_id
        {
            let mut active: node::ActiveModel = model.into();
            active.min_retained_seq_id = Set(*max_seq);
            active.update(&txn).await?;
            report.watermarks_advanced += 1;
        }
    }

    let route_minute = traffic_rollup::Entity::delete_many()
        .filter(traffic_rollup::Column::BucketType.eq("minute"))
        .filter(traffic_rollup::Column::BucketStart.lt(minute_cutoff))
        .exec(&txn)
        .await?;
    report.route_rollups_deleted += route_minute.rows_affected;
    let route_hour = traffic_rollup::Entity::delete_many()
        .filter(traffic_rollup::Column::BucketType.eq("hour"))
        .filter(traffic_rollup::Column::BucketStart.lt(hour_cutoff))
        .exec(&txn)
        .await?;
    report.route_rollups_deleted += route_hour.rows_affected;

    let node_hour = node_traffic_rollup::Entity::delete_many()
        .filter(node_traffic_rollup::Column::BucketType.eq("hour"))
        .filter(node_traffic_rollup::Column::BucketStart.lt(hour_cutoff))
        .exec(&txn)
        .await?;
    report.node_rollups_deleted += node_hour.rows_affected;

    txn.commit().await?;
    Ok(report)
}
