//! Batched writes inside the flush transaction: multi-row batch /
//! delta inserts (chunked at 500 rows per statement), and the
//! per-route / per-grant / per-node updates for quota enforcement.
//! Prechecked replays never reach the inserts. A primary key collision
//! here must abort the entire transaction, including earlier chunks.

use sea_orm::{ActiveModelTrait, ConnectionTrait, DbErr, EntityTrait, Set, Statement, Value};
use uuid::Uuid;

use crate::entity::{node, quota_grant, route};
use crate::services::rollup::store::insert_source;

use super::{audit::Audit, meta::NodeMeta};

pub const MAX_ROWS_PER_STMT: usize = 500;

#[derive(Debug, Clone)]
pub struct DeltaRow {
    pub node_id: Uuid,
    pub seq_id: i64,
    pub route_id: Uuid,
    pub leg_role: String,
    pub raw_in_bytes: i64,
    pub raw_out_bytes: i64,
    pub wire_rx_bytes: i64,
    pub wire_tx_bytes: i64,
    pub diag_bytes: i64,
    pub applied_multiplier_bps: i32,
    pub applied_overhead_bps: i32,
    pub billed_bytes: i64,
}

/// Bind the same typed values and conflict keys as the entity inserts.
/// A replay commonly fills all 500 tuples. Avoid building an ORM expression
/// tree and a separate active model for each one.
pub(super) async fn insert_batches<C: ConnectionTrait>(
    db: &C,
    batches: &[&super::build::Accepted],
) -> Result<u64, DbErr> {
    let mut inserted = 0_u64;
    let backend = db.get_database_backend();
    for chunk in batches.chunks(MAX_ROWS_PER_STMT) {
        // A clean receipt has no quarantine payload. Omit the nullable
        // column in that case, including on databases using typed arrays.
        let (columns, source, values) = if chunk.iter().all(|b| b.quarantined_items.is_none()) {
            let (source, values) = insert_source(backend, chunk, |b| {
                [
                    Value::from(b.node_id),
                    b.seq_id.into(),
                    b.reported_at.into(),
                    b.receipt.to_vec().into(),
                ]
            });
            (
                "node_id,seq_id,reported_at,period_receipt_v1",
                source,
                values,
            )
        } else {
            let (source, values) = insert_source(backend, chunk, |b| {
                [
                    Value::from(b.node_id),
                    b.seq_id.into(),
                    b.reported_at.into(),
                    b.receipt.to_vec().into(),
                    b.quarantined_items.clone().into(),
                ]
            });
            (
                "node_id,seq_id,reported_at,period_receipt_v1,quarantined_items",
                source,
                values,
            )
        };
        let sql = format!("INSERT INTO traffic_batch ({columns}) {source}");
        inserted += db
            .execute_raw(Statement::from_sql_and_values(backend, sql, values))
            .await?
            .rows_affected();
    }
    Ok(inserted)
}

pub(super) async fn insert_deltas<C: ConnectionTrait>(
    db: &C,
    rows: &[Audit<'_>],
) -> Result<u64, DbErr> {
    write_deltas(db, rows, "traffic_delta").await
}

pub(super) async fn insert_late_deltas<C: ConnectionTrait>(
    db: &C,
    rows: &[Audit<'_>],
) -> Result<u64, DbErr> {
    write_deltas(db, rows, "late_traffic_delta").await
}

async fn write_deltas<C: ConnectionTrait>(
    db: &C,
    rows: &[Audit<'_>],
    table: &'static str,
) -> Result<u64, DbErr> {
    let mut inserted = 0_u64;
    let backend = db.get_database_backend();
    for chunk in rows.chunks(MAX_ROWS_PER_STMT) {
        // Keep the common single-rate page on the typed-array path.
        let (extra, source, values) = if chunk.iter().all(|r| !r.mixed()) {
            let (source, values) = insert_source(backend, chunk, Audit::values);
            ("", source, values)
        } else {
            let (source, values) = insert_source(backend, chunk, Audit::segmented);
            (",rate_segments", source, values)
        };
        let sql = format!("INSERT INTO {table} (node_id,seq_id,route_id,leg_role,raw_in_bytes,raw_out_bytes,
            wire_rx_bytes,wire_tx_bytes,diag_bytes,applied_multiplier_bps,applied_overhead_bps,billed_bytes{extra})
            {source}");
        inserted += db
            .execute_raw(Statement::from_sql_and_values(backend, sql, values))
            .await?
            .rows_affected();
    }
    Ok(inserted)
}

// Update existing locked rows in groups. Unlike an INSERT containing only
// counters this does not need defaults for the other NOT NULL fields.
const COUNTER_BATCH: usize = 250;

pub(super) async fn update_grant_used<C: ConnectionTrait>(
    db: &C,
    changes: &[(Uuid, i64)],
) -> Result<(), DbErr> {
    use quota_grant::Column as G;
    use sea_orm::{
        ColumnTrait, QueryFilter,
        sea_query::{CaseStatement, Expr},
    };
    for chunk in changes.chunks(COUNTER_BATCH) {
        let mut amount = CaseStatement::new();
        for &(id, used) in chunk {
            amount = amount.case(G::Id.eq(id), used);
        }
        let n = quota_grant::Entity::update_many()
            .col_expr(G::UsedBytes, amount.finally(Expr::col(G::UsedBytes)).into())
            .filter(G::Id.is_in(chunk.iter().map(|(id, _)| *id)))
            .exec(db)
            .await?
            .rows_affected;
        if n != chunk.len() as u64 {
            return Err(DbErr::Custom("incomplete grant update".to_owned()));
        }
    }
    Ok(())
}

pub(super) async fn update_route_counters<C: ConnectionTrait>(
    db: &C,
    changes: &[(Uuid, i64)],
    exhausted: bool,
) -> Result<(), DbErr> {
    use route::Column as R;
    use sea_orm::{
        ColumnTrait, QueryFilter,
        sea_query::{CaseStatement, Expr},
    };
    for chunk in changes.chunks(COUNTER_BATCH) {
        let mut amount = CaseStatement::new();
        for &(id, used) in chunk {
            amount = amount.case(R::Id.eq(id), used);
        }
        let mut q = route::Entity::update_many()
            .col_expr(
                R::TrafficUsedBytes,
                amount.finally(Expr::col(R::TrafficUsedBytes)).into(),
            )
            .filter(R::Id.is_in(chunk.iter().map(|(id, _)| *id)));
        if exhausted {
            q = q.col_expr(R::LifecycleState, Expr::val("quota_exceeded"));
        }
        let n = q.exec(db).await?.rows_affected;
        if n != chunk.len() as u64 {
            return Err(DbErr::Custom("incomplete route update".to_owned()));
        }
    }
    Ok(())
}

/// Atomic `config_version + 1` bump for a node whose lifecycle state
/// changed during this flush (status itself unchanged here — fuse
/// status writes go through `lifecycle::sweep`).
pub async fn bump_node_config<C: ConnectionTrait>(
    db: &C,
    node_meta: &NodeMeta,
) -> Result<(), DbErr> {
    let next = node_meta
        .config_version
        .checked_add(1)
        .unwrap_or(node_meta.config_version);
    let mut active: node::ActiveModel = node_meta.row.clone().into();
    active.config_version = Set(next);
    active.update(db).await?;
    Ok(())
}
