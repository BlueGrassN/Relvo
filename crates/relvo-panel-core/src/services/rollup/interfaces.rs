//! Network namespace counters are a separate, operator-only measurement.
//! No billing or route state is read or advanced by this recorder.
use super::{
    RollupService, bucket_type_str, parse_bucket_type, store::placeholders, utc_bucket_start,
};
use crate::{
    dto::{
        billing::{InterfaceTrafficResponse, TrafficRollupQuery},
        enums::BucketType,
        envelope::{PageQuery, PageResponse},
    },
    entity::{
        node,
        node_interface_rollup::{Column, Entity, Model},
    },
    error::ApiError,
};
use chrono::{DateTime, Utc};
use relvo_proto::v1::NodeMetrics;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, DbErr, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, SqliteTransactionMode, Statement,
    TransactionOptions, TransactionTrait, Value,
};
use std::collections::HashMap;
use tokio::sync::mpsc;
use uuid::Uuid;

// A normal agent emits one reading every 30 seconds. A missed reading,
// clock step or reconnect starts a new baseline instead of filling a gap.
const MAX_INTERVAL: i64 = 45;
const BATCH: usize = 256;
type Buckets = HashMap<(Uuid, &'static str, DateTime<Utc>), Model>;

#[derive(Clone, Copy)]
pub(crate) struct Reading {
    node: Uuid,
    session: Uuid,
    collected: i64,
    received: i64,
    uptime: u64,
    counter_epoch: u64,
    rx: u64,
    tx: u64,
    valid: bool,
}

impl Reading {
    pub(crate) fn new(node: Uuid, session: Uuid, sample: &NodeMetrics, received: i64) -> Self {
        Self {
            node,
            session,
            received,
            collected: sample.collected_at_unix,
            uptime: sample.uptime_secs,
            counter_epoch: sample.interface_counter_epoch,
            rx: sample.nic_rx_bytes_total,
            tx: sample.nic_tx_bytes_total,
            valid: sample.interface_counters_valid && sample.interface_counter_epoch != 0,
        }
    }

    fn advance(
        self,
        recent: &mut HashMap<Uuid, Self>,
        limit: usize,
        intervals: &mut Vec<Interval>,
    ) {
        if !self.valid || self.collected.abs_diff(self.received) > 60 || self.collected <= 0 {
            recent.remove(&self.node);
            return;
        }
        if recent.len() >= limit && !recent.contains_key(&self.node) {
            recent.retain(|_, old| old.received.abs_diff(self.received) <= 60);
            if recent.len() >= limit {
                return;
            }
        }
        let Some(previous) = recent.insert(self.node, self) else {
            return;
        };
        let seconds = self.collected - previous.collected;
        if previous.session != self.session
            || previous.counter_epoch != self.counter_epoch
            || !(1..=MAX_INTERVAL).contains(&seconds)
            || self
                .uptime
                .checked_sub(previous.uptime)
                .is_none_or(|dt| dt.abs_diff(seconds.unsigned_abs()) > 2)
        {
            return;
        }
        let Some(rx) = rate_delta(previous.rx, self.rx, seconds) else {
            return;
        };
        let Some(tx) = rate_delta(previous.tx, self.tx, seconds) else {
            return;
        };
        intervals.push(Interval {
            node: self.node,
            start: previous.collected,
            end: self.collected,
            rx,
            tx,
        });
    }
}

struct Interval {
    node: Uuid,
    start: i64,
    end: i64,
    rx: i64,
    tx: i64,
}

fn aggregate(intervals: Vec<Interval>, mut through: HashMap<Uuid, i64>) -> Buckets {
    let mut buckets = Buckets::new();
    for sample in intervals {
        // Admit or reject the entire interval before splitting it. Otherwise
        // an overlapping replay across midnight could add a tail to tomorrow
        // while the earlier bucket rejects its share.
        let last = through.entry(sample.node).or_default();
        if sample.start >= *last {
            *last = sample.end;
            sample.split(&mut buckets);
        }
    }
    buckets
}

impl Interval {
    fn split(&self, buckets: &mut Buckets) {
        let seconds = self.end - self.start;
        let (rx, tx) = (self.rx, self.tx);
        for (kind, width) in [
            (BucketType::Minute, 60),
            (BucketType::Hour, 3600),
            (BucketType::Day, 86400),
        ] {
            // Split at UTC boundaries in proportion to observed seconds.
            // Subtract cumulative shares to preserve every byte, including
            // the integer rounding remainder on the second side.
            let mut at = self.start;
            while at < self.end {
                let Ok(start) = utc_bucket_start(at, kind) else {
                    return;
                };
                let end = self.end.min(start.timestamp() + width);
                let label = bucket_type_str(kind);
                let row = buckets
                    .entry((self.node, label, start))
                    .or_insert_with(|| Model {
                        node_id: self.node,
                        bucket_type: label.to_owned(),
                        bucket_start: start,
                        first_sample: at,
                        last_sample: at,
                        rx_bytes: 0,
                        tx_bytes: 0,
                        observed_seconds: 0,
                    });
                if row.last_sample <= at {
                    let part = |amount: i64| {
                        let share = |t| amount * (t - self.start) / seconds;
                        share(end) - share(at)
                    };
                    row.rx_bytes += part(rx);
                    row.tx_bytes += part(tx);
                    row.observed_seconds += end - at;
                    row.last_sample = end;
                }
                at = end;
            }
        }
    }
}

fn rate_delta(old: u64, new: u64, seconds: i64) -> Option<i64> {
    // Even a full day at this rate fits the signed storage column.
    let value = i64::try_from(new.checked_sub(old)?).ok()?;
    (value <= (i64::MAX / 86400) * seconds).then_some(value)
}

pub(crate) async fn record(db: DatabaseConnection, mut rx: mpsc::Receiver<Reading>, limit: usize) {
    let mut recent = HashMap::new();
    let mut queue = Vec::with_capacity(BATCH);
    while rx.recv_many(&mut queue, BATCH).await != 0 {
        let mut intervals = Vec::new();
        for reading in queue.drain(..) {
            reading.advance(&mut recent, limit, &mut intervals);
        }
        if !intervals.is_empty()
            && let Err(error) = write(&db, intervals).await
        {
            // An uncertain commit must not be replayed as a second interval.
            tracing::warn!(%error, "interface observation batch unavailable");
        }
    }
}

async fn write(db: &DatabaseConnection, intervals: Vec<Interval>) -> Result<(), DbErr> {
    let Some(oldest) = intervals.iter().map(|v| v.start).min() else {
        return Ok(());
    };
    let day = utc_bucket_start(oldest, BucketType::Day)
        .map_err(|_| DbErr::Custom("invalid observation date".into()))?;
    let txn = db
        .begin_with_options(TransactionOptions {
            isolation_level: None,
            access_mode: None,
            sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
        })
        .await?;
    let backend = txn.get_database_backend();
    if backend == DbBackend::Postgres {
        // An outgoing recorder can still be draining while a replacement
        // starts. Serialize coverage checks even before the first daily row
        // exists. Ordered node locks also fence deletion through commit.
        // SQLite's IMMEDIATE transaction already serializes writers.
        node::Entity::find()
            .select_only()
            .column(node::Column::Id)
            .filter(node::Column::Id.is_in(intervals.iter().map(|v| v.node)))
            .order_by_asc(node::Column::Id)
            .lock_exclusive()
            .into_tuple::<Uuid>()
            .all(&txn)
            .await?;
    }
    // The daily rows contain the same coverage and outlive all finer
    // resolutions. Only days overlapping or following this batch matter.
    let through = Entity::find()
        .select_only()
        .column(Column::NodeId)
        .column(Column::LastSample)
        .filter(Column::NodeId.is_in(intervals.iter().map(|v| v.node)))
        .filter(Column::BucketType.eq("day"))
        .filter(Column::BucketStart.gte(day))
        .order_by_asc(Column::BucketStart)
        .into_tuple::<(Uuid, i64)>()
        .all(&txn)
        .await?
        .into_iter()
        .collect();
    let rows: Vec<_> = aggregate(intervals, through).into_values().collect();
    for chunk in rows.chunks(100) {
        // Ignore a node removed between admission and this write. The high
        // water mark survives panel restarts and excludes overlapping spans.
        let sql = format!(
            "WITH incoming(node_id, bucket_type, bucket_start, rx_bytes, tx_bytes, observed_seconds, first_sample, last_sample) AS (VALUES {})
             INSERT INTO node_interface_rollup (node_id, bucket_type, bucket_start, rx_bytes, tx_bytes, observed_seconds, first_sample, last_sample)
             SELECT i.* FROM incoming i WHERE EXISTS (SELECT 1 FROM node n WHERE n.id = i.node_id)
             ON CONFLICT(node_id,bucket_type,bucket_start) DO UPDATE SET
             rx_bytes = node_interface_rollup.rx_bytes + excluded.rx_bytes,
             tx_bytes = node_interface_rollup.tx_bytes + excluded.tx_bytes,
             observed_seconds = node_interface_rollup.observed_seconds + excluded.observed_seconds,
             last_sample = excluded.last_sample
             WHERE node_interface_rollup.last_sample <= excluded.first_sample",
            placeholders(backend, chunk.len(), 8)
        );
        let values = chunk.iter().flat_map(|m| {
            [
                Value::Uuid(Some(m.node_id)),
                Value::String(Some(m.bucket_type.clone())),
                Value::ChronoDateTimeUtc(Some(m.bucket_start)),
                m.rx_bytes.into(),
                m.tx_bytes.into(),
                m.observed_seconds.into(),
                m.first_sample.into(),
                m.last_sample.into(),
            ]
        });
        txn.execute_raw(Statement::from_sql_and_values(backend, sql, values))
            .await?;
    }
    txn.commit().await
}

impl RollupService {
    pub async fn interface_rollups(
        &self,
        node: Uuid,
        query: &TrafficRollupQuery,
        page: &PageQuery,
    ) -> Result<PageResponse<InterfaceTrafficResponse>, ApiError> {
        let mut select = Entity::find().filter(Column::NodeId.eq(node));
        if let Some(kind) = query.bucket_type {
            select = select.filter(Column::BucketType.eq(bucket_type_str(kind)));
        }
        if let Some(from) = query.from {
            select = select.filter(Column::BucketStart.gte(from));
        }
        if let Some(to) = query.to {
            select = select.filter(Column::BucketStart.lte(to));
        }
        let total = select.clone().count(&self.db).await?;
        let size = page.effective_per_page();
        let rows = select
            .order_by_asc(Column::BucketStart)
            .order_by_asc(Column::BucketType)
            .offset(page.offset())
            .limit(u64::from(size))
            .all(&self.db)
            .await?;
        let items = rows
            .into_iter()
            .filter_map(|row| {
                Some(InterfaceTrafficResponse {
                    node_id: row.node_id,
                    bucket_type: parse_bucket_type(&row.bucket_type)?,
                    bucket_start: row.bucket_start,
                    rx_bytes: row.rx_bytes,
                    tx_bytes: row.tx_bytes,
                    observed_seconds: row.observed_seconds,
                })
            })
            .collect();
        Ok(PageResponse::new(items, total, page.effective_page(), size))
    }
}

#[cfg(test)]
mod tests;
