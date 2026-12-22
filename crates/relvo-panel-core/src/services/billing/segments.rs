//! For an offline page whose raw rows would already be expired, run
//! accounting as usual, then advance only the committed sequence numbers.
//! Keep every receipt digest for a fresh retry window after delivery. A
//! partially expired, quarantined or retired batch retains all its rows.
use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use sea_orm::{
    ColumnTrait, Condition, DatabaseTransaction, DbErr, EntityTrait, QueryFilter, Set,
    sea_query::Expr,
};
use uuid::Uuid;

use super::{
    build::{Accepted, BatchKey},
    meta::NodeMeta,
    periods::Receipt,
    retirement::Ledger,
};
use crate::{
    entity::{node, traffic_receipt_segment as segment},
    services::rollup::prune::{self, receipts},
};
use segment::Column as S;

const WIDTH: usize = size_of::<Receipt>();

fn invalid() -> DbErr {
    DbErr::Custom("invalid traffic receipt segment".into())
}

fn expired(b: &Accepted, cutoff: DateTime<Utc>, routes: &Ledger) -> bool {
    b.reported_at < cutoff
        && b.quarantined_items.is_none()
        && !b.deltas.is_empty()
        && b.deltas.iter().all(|d| {
            d.period_hour_unix < cutoff.timestamp() && routes.live.contains_key(&d.row.route_id)
        })
}

fn encode(run: &[Accepted], received_at: DateTime<Utc>) -> segment::ActiveModel {
    let mut bytes = Vec::with_capacity(run.len() * WIDTH);
    for b in run {
        bytes.extend_from_slice(&b.receipt);
    }
    segment::ActiveModel {
        node_id: Set(run[0].node_id),
        first_seq_id: Set(run[0].seq_id),
        last_seq_id: Set(run[run.len() - 1].seq_id),
        receipts: Set(bytes),
        received_at: Set(received_at),
    }
}

/// Only called on strictly ordered, authenticated single-node pages.
/// The caller holds the same node lock as normal ingestion and cleanup.
pub(super) async fn retain<'a>(
    tx: &DatabaseTransaction,
    accepted: &'a [Accepted],
    routes: &Ledger,
    nodes: &HashMap<Uuid, NodeMeta>,
) -> Result<Vec<&'a Accepted>, DbErr> {
    let now = routes.now;
    let cutoff = now - prune::BATCH_RETENTION;
    let mut keep = Vec::new();
    let mut records = Vec::new();
    let mut keys = Vec::new();
    let node = accepted[0].node_id;
    for run in accepted.chunk_by(|a, b| {
        a.seq_id.checked_add(1) == Some(b.seq_id)
            && expired(a, cutoff, routes)
            && expired(b, cutoff, routes)
    }) {
        if run.len() == 1 {
            keep.push(&run[0]);
        } else {
            keys.extend(run.iter().map(|b| b.seq_id));
            records.push(encode(run, now));
        }
    }
    if keys.is_empty() {
        return Ok(keep);
    }
    for chunk in records.chunks(128) {
        let count = segment::Entity::insert_many(chunk.iter().cloned())
            .exec_without_returning(tx)
            .await?;
        if count != chunk.len() as u64 {
            return Err(invalid());
        }
    }
    let start = nodes.get(&node).ok_or_else(invalid)?.min_retained_seq_id;
    let mut mark = start;
    for part in receipts::slices(&keys) {
        mark = receipts::advance(tx, node, mark, part).await?;
    }
    if start != mark {
        let n = node::Entity::update_many()
            .col_expr(node::Column::MinRetainedSeqId, Expr::value(mark))
            .filter(node::Column::Id.eq(node))
            .filter(node::Column::MinRetainedSeqId.eq(start))
            .exec(tx)
            .await?;
        if n.rows_affected != 1 {
            return Err(invalid());
        }
    }
    Ok(keep)
}

// Use bounded ranges instead of loading the history between sparse keys.
// A segment holds at most one page. Querying 16 isolated keys cannot fetch
// more than 16 such segments in a valid database.
pub(super) async fn load(
    tx: &DatabaseTransaction,
    node: Uuid,
    keys: &BTreeSet<i64>,
    found: &mut HashMap<BatchKey, Receipt>,
) -> Result<(), DbErr> {
    let span = i64::try_from(relvo_proto::MAX_TRAFFIC_ITEMS).map_err(|_| invalid())?;
    let ordered = keys.iter().copied().collect::<Vec<_>>();
    let ranges = ordered
        .chunk_by(|a, b| a.checked_add(1) == Some(*b))
        .map(|run| (run[0], run[run.len() - 1]))
        .collect::<Vec<_>>();
    for group in ranges.chunks(16) {
        let mut any = Condition::any();
        for &(lo, hi) in group {
            any = any.add(
                Condition::all()
                    .add(S::FirstSeqId.between(lo - span + 1, hi))
                    .add(S::LastSeqId.gte(lo)),
            );
        }
        let records = segment::Entity::find()
            .filter(S::NodeId.eq(node))
            .filter(any)
            .all(tx)
            .await?;
        for r in records {
            let start = r.first_seq_id;
            let end = r.last_seq_id;
            if start < 1
                || end < start
                || end - start >= span
                || r.receipts.len()
                    != usize::try_from(end - start + 1).map_err(|_| invalid())? * WIDTH
            {
                return Err(invalid());
            }
            for &(lo, hi) in group {
                for seq in start.max(lo)..=end.min(hi) {
                    let at = usize::try_from(seq - start).map_err(|_| invalid())? * WIDTH;
                    let digest = r.receipts[at..at + WIDTH]
                        .try_into()
                        .map_err(|_| invalid())?;
                    if found.insert((node, seq), digest).is_some() {
                        return Err(invalid());
                    }
                }
            }
        }
    }
    Ok(())
}
