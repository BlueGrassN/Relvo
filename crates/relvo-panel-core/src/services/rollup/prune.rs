//! Tiered TTL cleanup.
//!
//! Retention: `TRAFFIC_DELTA` + `TRAFFIC_BATCH` 7 days (batch
//! `reported_at` is the delta's only timestamp; deltas are deleted
//! via their batch), route-rollup `minute` 7 days, `hour` 90 days,
//! `day` forever; node-rollup `minute` 7 days, `hour` 90 days, `day` forever. Before a
//! batch row is deleted its `(node_id, seq_id)` advances that node's
//! `NODE.min_retained_seq_id` watermark to the maximum pruned seq;
//! disjoint inclusive gaps preserve eligibility for delayed reports
//! below that mark. Watermark and receipt changes commit together.
//!
//! Deletes are chunked by node and sequence inside one
//! transaction so a single large prune cannot hold the WAL write lock
//! for an unbounded statement.

pub(crate) mod receipts;

use chrono::{DateTime, Duration, Utc};
use sea_orm::sea_query::Query;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DbBackend, DbErr, EntityTrait, QueryFilter,
    SqliteTransactionMode, TransactionOptions, TransactionTrait,
};

use crate::dto::enums::BucketType;
use crate::entity::{
    late_traffic_delta, node_interface_rollup, node_traffic_rollup, retired_route,
    route_rate_snapshot, traffic_rollup,
};
pub(crate) const BATCH_RETENTION: Duration = Duration::days(7);
/// Thirty days offline and one day to finish replay. This applies to
/// withdrawal eligibility and rating history, never raw batch retention.
pub(crate) const WITHDRAWAL_RETENTION: Duration = Duration::days(31);

/// Use the same bucket-start cutoffs at ingest and on scheduled cleanup.
/// A delayed report can still affect daily totals and its original bill,
/// even when its minute or hour has already been swept.
pub struct RollupWindow {
    minute: DateTime<Utc>,
    hour: DateTime<Utc>,
}

impl RollupWindow {
    #[must_use]
    pub fn at(now: DateTime<Utc>) -> Self {
        Self {
            minute: now - Duration::days(7),
            hour: now - Duration::days(90),
        }
    }

    /// Inclusive lower bound on bucket starts. A bucket exactly at the
    /// cutoff is retained. Daily totals have no expiry.
    #[must_use]
    pub fn cutoff(&self, kind: BucketType) -> Option<DateTime<Utc>> {
        match kind {
            BucketType::Minute => Some(self.minute),
            BucketType::Hour => Some(self.hour),
            BucketType::Day => None,
        }
    }

    #[must_use]
    pub fn keeps(&self, kind: BucketType, start: DateTime<Utc>) -> bool {
        self.cutoff(kind).is_none_or(|cutoff| start >= cutoff)
    }
}

// For "stored < cutoff", PostgreSQL needs the first representable
// timestamp at or after the cutoff. Binding a sub-microsecond fraction
// directly would truncate it. Preserve the original instant on SQLite.
fn deletion_cutoff(backend: DbBackend, cutoff: DateTime<Utc>) -> DateTime<Utc> {
    if backend == DbBackend::Postgres {
        let nanos = cutoff.timestamp_subsec_nanos() % 1_000;
        if nanos != 0 {
            return cutoff + Duration::nanoseconds(i64::from(1_000 - nanos));
        }
    }
    cutoff
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TtlCleanupReport {
    pub deltas_deleted: u64,
    pub batches_deleted: u64,
    pub route_rollups_deleted: u64,
    pub node_rollups_deleted: u64,
    pub interface_rollups_deleted: u64,
    pub watermarks_advanced: usize,
}

pub async fn run_ttl_cleanup(
    db: &DatabaseConnection,
    now: DateTime<Utc>,
) -> Result<TtlCleanupReport, DbErr> {
    let batch_cutoff = now - BATCH_RETENTION;
    let RollupWindow {
        minute: minute_cutoff,
        hour: hour_cutoff,
    } = RollupWindow::at(now);
    let backend = db.get_database_backend();
    let billing_minute_cutoff = deletion_cutoff(backend, minute_cutoff);
    let billing_hour_cutoff = deletion_cutoff(backend, hour_cutoff);
    let txn = db
        .begin_with_options(TransactionOptions {
            isolation_level: None,
            access_mode: None,
            sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
        })
        .await?;
    let mut report = TtlCleanupReport::default();
    receipts::prune(&txn, batch_cutoff, &mut report).await?;

    // Compact retired_leg bindings remain until node/workspace deletion.
    // They allow old WAL samples to be quarantined after billing expires.
    // Batch deletion cascades into late_traffic_delta. A compacted WAL
    // receipt can be younger than the retired route it references. Keep
    // its audit until batch expiry.
    let expired = Condition::all()
        .add(retired_route::Column::RetiredAt.lt(now - WITHDRAWAL_RETENTION))
        .add(
            retired_route::Column::RouteId.not_in_subquery(
                Query::select()
                    .column(late_traffic_delta::Column::RouteId)
                    .from(late_traffic_delta::Entity)
                    .to_owned(),
            ),
        );
    route_rate_snapshot::Entity::delete_many()
        .filter(
            route_rate_snapshot::Column::RouteId.in_subquery(
                Query::select()
                    .column(retired_route::Column::RouteId)
                    .from(retired_route::Entity)
                    .cond_where(expired.clone())
                    .to_owned(),
            ),
        )
        .exec(&txn)
        .await?;
    retired_route::Entity::delete_many()
        .filter(expired)
        .exec(&txn)
        .await?;

    let route_minute = traffic_rollup::Entity::delete_many()
        .filter(traffic_rollup::Column::BucketType.eq("minute"))
        .filter(traffic_rollup::Column::BucketStart.lt(billing_minute_cutoff))
        .exec(&txn)
        .await?;
    report.route_rollups_deleted += route_minute.rows_affected;
    let route_hour = traffic_rollup::Entity::delete_many()
        .filter(traffic_rollup::Column::BucketType.eq("hour"))
        .filter(traffic_rollup::Column::BucketStart.lt(billing_hour_cutoff))
        .exec(&txn)
        .await?;
    report.route_rollups_deleted += route_hour.rows_affected;

    let node_minute = node_traffic_rollup::Entity::delete_many()
        .filter(node_traffic_rollup::Column::BucketType.eq("minute"))
        .filter(node_traffic_rollup::Column::BucketStart.lt(billing_minute_cutoff))
        .exec(&txn)
        .await?;
    report.node_rollups_deleted += node_minute.rows_affected;

    let node_hour = node_traffic_rollup::Entity::delete_many()
        .filter(node_traffic_rollup::Column::BucketType.eq("hour"))
        .filter(node_traffic_rollup::Column::BucketStart.lt(billing_hour_cutoff))
        .exec(&txn)
        .await?;
    report.node_rollups_deleted += node_hour.rows_affected;

    for (kind, cutoff) in [
        ("minute", minute_cutoff),
        ("hour", hour_cutoff),
        ("day", now - Duration::days(365)),
    ] {
        report.interface_rollups_deleted += node_interface_rollup::Entity::delete_many()
            .filter(node_interface_rollup::Column::BucketType.eq(kind))
            .filter(node_interface_rollup::Column::BucketStart.lt(cutoff))
            .exec(&txn)
            .await?
            .rows_affected;
    }

    txn.commit().await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::{BucketType, DateTime, DbBackend, Duration, RollupWindow, Utc, deletion_cutoff};

    #[test]
    fn ingest_keeps_the_first_inclusive_bucket_at_each_cleanup_boundary() {
        let now = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let window = RollupWindow::at(now);
        for (nanos, expected) in [
            (0, 0),
            (1, 1_000),
            (999, 1_000),
            (1_000, 1_000),
            (999_999_999, 1_000_000_000),
        ] {
            let cutoff = now + Duration::nanoseconds(nanos);
            assert_eq!(deletion_cutoff(DbBackend::Sqlite, cutoff), cutoff);
            assert_eq!(
                deletion_cutoff(DbBackend::Postgres, cutoff),
                now + Duration::nanoseconds(expected)
            );
        }
        for (kind, days) in [(BucketType::Minute, 7), (BucketType::Hour, 90)] {
            let start = now - Duration::days(days);
            assert_eq!(window.cutoff(kind), Some(start));
            assert!(window.keeps(kind, start));
            let later = RollupWindow::at(now + Duration::nanoseconds(1));
            assert!(!later.keeps(kind, start));
            assert!(!window.keeps(kind, start - Duration::nanoseconds(1)));
            assert!(window.keeps(kind, start + Duration::nanoseconds(1)));
        }
        assert_eq!(window.cutoff(BucketType::Day), None);
        assert!(window.keeps(BucketType::Day, DateTime::<Utc>::MIN_UTC));
    }
}
