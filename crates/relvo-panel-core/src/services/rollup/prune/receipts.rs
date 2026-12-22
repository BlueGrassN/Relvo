//! Preserve the complement of confirmed sequence numbers. A jump of a
//! billion costs one interval. A gap closes only when its own durable
//! receipt expires, even if a newer receipt expired several days earlier.
use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend,
    DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;

use super::TtlCleanupReport;
use crate::entity::{
    node, traffic_batch as batch, traffic_delta as delta, traffic_receipt_gap as gap,
    traffic_receipt_segment as segment,
};

use gap::Column as G;

const CHUNK: usize = 250;

fn invalid() -> DbErr {
    DbErr::Custom("inconsistent traffic receipt intervals".into())
}

/// The caller holds the node lock. Keys must be sorted and distinct. At most
/// one disjoint gap can contain each key, even across a very sparse page.
pub(crate) async fn gaps(
    tx: &DatabaseTransaction,
    node: Uuid,
    keys: &[i64],
) -> Result<Vec<gap::Model>, DbErr> {
    let Some((&first, &last)) = keys.first().zip(keys.last()) else {
        return Ok(Vec::new());
    };
    if first <= 0 || keys.len() > CHUNK || keys.windows(2).any(|a| a[1] <= a[0]) {
        return Err(invalid());
    }
    let mut q = gap::Entity::find().filter(G::NodeId.eq(node));
    if last - first == i64::try_from(keys.len() - 1).map_err(|_| invalid())? {
        q = q
            .filter(G::FirstSeqId.lte(last))
            .filter(G::LastSeqId.gte(first));
    } else {
        let mut any = Condition::any();
        for &seq in keys {
            any = any.add(
                Condition::all()
                    .add(G::FirstSeqId.lte(seq))
                    .add(G::LastSeqId.gte(seq)),
            );
        }
        q = q.filter(any);
    }
    let found = q.order_by_asc(G::FirstSeqId).all(tx).await?;
    let mut end = 0;
    for g in &found {
        if g.first_seq_id <= end || g.last_seq_id < g.first_seq_id {
            return Err(invalid());
        }
        end = g.last_seq_id;
    }
    Ok(found)
}

pub(crate) fn slices(keys: &[i64]) -> std::slice::Chunks<'_, i64> {
    keys.chunks(CHUNK)
}

fn interval(node: Uuid, first: i64, last: i64) -> gap::ActiveModel {
    gap::ActiveModel {
        node_id: Set(node),
        first_seq_id: Set(first),
        last_seq_id: Set(last),
    }
}

// Remove precisely this set of confirmed points from existing intervals.
// Their endpoints are strictly below the watermark, so the successor fits.
fn subtract(
    pending: &[gap::Model],
    watermark: i64,
    keys: &[i64],
    add: &mut Vec<gap::ActiveModel>,
) -> Result<(), DbErr> {
    let mut keys = keys.iter().copied().peekable();
    for g in pending {
        if g.last_seq_id >= watermark {
            return Err(invalid());
        }
        let mut start = g.first_seq_id;
        while let Some(seq) = keys.next_if(|&s| s <= g.last_seq_id) {
            if seq < start {
                return Err(invalid());
            }
            if start < seq {
                add.push(interval(g.node_id, start, seq - 1));
            }
            start = seq + 1;
        }
        if start <= g.last_seq_id {
            add.push(interval(g.node_id, start, g.last_seq_id));
        }
    }
    if keys.next().is_some() {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) async fn advance(
    tx: &DatabaseTransaction,
    node: Uuid,
    mut watermark: i64,
    keys: &[i64],
) -> Result<i64, DbErr> {
    let split = keys.partition_point(|&seq| seq <= watermark);
    let mut add = Vec::new();
    if split > 0 {
        let pending = gaps(tx, node, &keys[..split]).await?;
        subtract(&pending, watermark, &keys[..split], &mut add)?;
        let removed = gap::Entity::delete_many()
            .filter(gap::Column::NodeId.eq(node))
            .filter(gap::Column::FirstSeqId.is_in(pending.iter().map(|g| g.first_seq_id)))
            .exec(tx)
            .await?;
        if removed.rows_affected != pending.len() as u64 {
            return Err(invalid());
        }
    }
    for &seq in &keys[split..] {
        if seq - 1 > watermark {
            add.push(interval(node, watermark + 1, seq - 1));
        }
        watermark = seq;
    }
    for chunk in add.chunks(CHUNK) {
        let count = gap::Entity::insert_many(chunk.iter().cloned())
            .exec_without_returning(tx)
            .await?;
        if count != chunk.len() as u64 {
            return Err(invalid());
        }
    }
    Ok(watermark)
}

async fn expire(
    tx: &DatabaseTransaction,
    cutoff: DateTime<Utc>,
    row: node::Model,
    report: &mut TtlCleanupReport,
) -> Result<(), DbErr> {
    let id = row.id;
    let mut watermark = row.min_retained_seq_id;
    let mut after = 0_i64;
    if watermark < 0 {
        return Err(invalid());
    }
    loop {
        // Use the composite primary key for paging and exact deletion.
        let seqs = batch::Entity::find()
            .select_only()
            .column(batch::Column::SeqId)
            .filter(batch::Column::NodeId.eq(id))
            .filter(batch::Column::SeqId.gt(after))
            .filter(batch::Column::ReportedAt.lt(cutoff))
            .order_by_asc(batch::Column::SeqId)
            .limit(CHUNK as u64)
            .into_tuple::<i64>()
            .all(tx)
            .await?;
        let Some(&last) = seqs.last() else { break };
        watermark = advance(tx, id, watermark, &seqs).await?;
        let details = delta::Entity::delete_many()
            .filter(delta::Column::NodeId.eq(id))
            .filter(delta::Column::SeqId.is_in(seqs.iter().copied()))
            .exec(tx)
            .await?;
        let receipts = batch::Entity::delete_many()
            .filter(batch::Column::NodeId.eq(id))
            .filter(batch::Column::SeqId.is_in(seqs.iter().copied()))
            .exec(tx)
            .await?;
        if receipts.rows_affected != seqs.len() as u64 {
            return Err(invalid());
        }
        report.deltas_deleted += details.rows_affected;
        report.batches_deleted += receipts.rows_affected;
        if seqs.len() < CHUNK {
            break;
        }
        after = last;
    }
    if watermark > row.min_retained_seq_id {
        let mut record: node::ActiveModel = row.into();
        record.min_retained_seq_id = Set(watermark);
        record.update(tx).await?;
        report.watermarks_advanced += 1;
    }
    Ok(())
}

pub(super) async fn prune(
    tx: &DatabaseTransaction,
    cutoff: DateTime<Utc>,
    report: &mut TtlCleanupReport,
) -> Result<(), DbErr> {
    let nodes = batch::Entity::find()
        .select_only()
        .column(batch::Column::NodeId)
        .distinct()
        .filter(batch::Column::ReportedAt.lt(cutoff))
        .order_by_asc(batch::Column::NodeId)
        .into_tuple::<Uuid>()
        .all(tx)
        .await?;
    let expired = segment::Entity::find()
        .select_only()
        .column(segment::Column::NodeId)
        .distinct()
        .filter(segment::Column::ReceivedAt.lt(cutoff))
        .into_tuple::<Uuid>()
        .all(tx)
        .await?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    let nodes = nodes
        .into_iter()
        .chain(expired.iter().copied())
        .collect::<std::collections::BTreeSet<_>>();
    // Keep the same node lock order as ingest, and read each watermark
    // under that lock before selecting its expiring batch keys.
    for id in nodes {
        let mut q = node::Entity::find_by_id(id);
        if tx.get_database_backend() == DbBackend::Postgres {
            q = q.lock_exclusive();
        }
        if let Some(row) = q.one(tx).await? {
            if expired.contains(&id) {
                segment::Entity::delete_many()
                    .filter(segment::Column::NodeId.eq(id))
                    .filter(segment::Column::ReceivedAt.lt(cutoff))
                    .exec(tx)
                    .await?;
            }
            expire(tx, cutoff, row, report).await?;
        }
    }
    Ok(())
}
