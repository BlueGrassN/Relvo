//! Batched writes inside the flush transaction: multi-row batch /
//! delta inserts (chunked at 500 rows per statement, `ON CONFLICT
//! DO NOTHING` on the composite PKs as a concurrency belt-and-braces
//! over the flush-time replay check), and the per-route / per-grant /
//! per-node counter updates that quota enforcement needs.

use sea_orm::{ActiveModelTrait, ConnectionTrait, DbErr, EntityTrait, Set, TryInsertResult};
use uuid::Uuid;

use crate::entity::{late_traffic_delta, node, quota_grant, route, traffic_batch, traffic_delta};

use super::meta::NodeMeta;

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

pub(super) async fn insert_batches<C: ConnectionTrait>(
    db: &C,
    batches: &[super::build::Accepted],
) -> Result<u64, DbErr> {
    let mut inserted = 0_u64;
    for chunk in batches.chunks(MAX_ROWS_PER_STMT) {
        if chunk.is_empty() {
            continue;
        }
        let models = chunk
            .iter()
            .map(|batch| traffic_batch::ActiveModel {
                node_id: Set(batch.node_id),
                seq_id: Set(batch.seq_id),
                reported_at: Set(batch.reported_at),
                period_receipt_v1: Set(batch.receipt.to_vec()),
                quarantined_items: Set(batch.quarantined_items.clone()),
            })
            .collect::<Vec<_>>();
        match traffic_batch::Entity::insert_many(models)
            .on_conflict_do_nothing()
            .exec_without_returning(db)
            .await?
        {
            TryInsertResult::Inserted(n) => inserted += n,
            TryInsertResult::Conflicted | TryInsertResult::Empty => {}
        }
    }
    Ok(inserted)
}

// Both tables have identical counter and PK columns. Bind the same
// signed values and check the affected row count on both paths.
macro_rules! delta_writer {
    ($visibility:vis $name:ident, $entity:ident) => {
        $visibility async fn $name<C: ConnectionTrait>(db: &C, rows: &[DeltaRow]) -> Result<u64, DbErr> {
            let mut inserted = 0_u64;
            for chunk in rows.chunks(MAX_ROWS_PER_STMT) {
                if chunk.is_empty() {
                    continue;
                }
                let models = chunk
                    .iter()
                    .map(|row| $entity::ActiveModel {
                        node_id: Set(row.node_id),
                        seq_id: Set(row.seq_id),
                        route_id: Set(row.route_id),
                        leg_role: Set(row.leg_role.clone()),
                        raw_in_bytes: Set(row.raw_in_bytes),
                        raw_out_bytes: Set(row.raw_out_bytes),
                        wire_rx_bytes: Set(row.wire_rx_bytes),
                        wire_tx_bytes: Set(row.wire_tx_bytes),
                        diag_bytes: Set(row.diag_bytes),
                        applied_multiplier_bps: Set(row.applied_multiplier_bps),
                        applied_overhead_bps: Set(row.applied_overhead_bps),
                        billed_bytes: Set(row.billed_bytes),
                    })
                    .collect::<Vec<_>>();
                match $entity::Entity::insert_many(models)
                    .on_conflict_do_nothing()
                    .exec_without_returning(db)
                    .await?
                {
                    TryInsertResult::Inserted(n) => inserted += n,
                    TryInsertResult::Conflicted | TryInsertResult::Empty => {}
                }
            }
            Ok(inserted)
        }
    };
}

delta_writer!(pub insert_deltas, traffic_delta);
delta_writer!(pub(super) insert_late_deltas, late_traffic_delta);

pub async fn update_grant_used<C: ConnectionTrait>(
    db: &C,
    grant_id: Uuid,
    used_bytes: i64,
) -> Result<(), DbErr> {
    let active = quota_grant::ActiveModel {
        id: Set(grant_id),
        used_bytes: Set(used_bytes),
        ..Default::default()
    };
    active.update(db).await?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct RouteCounterUpdate {
    pub route_id: Uuid,
    pub traffic_used_bytes: Option<i64>,
    pub lifecycle_state: Option<crate::dto::enums::RouteLifecycleState>,
}

pub async fn update_route_counters<C: ConnectionTrait>(
    db: &C,
    update: &RouteCounterUpdate,
) -> Result<(), DbErr> {
    let mut active = route::ActiveModel {
        id: Set(update.route_id),
        ..Default::default()
    };
    if let Some(used) = update.traffic_used_bytes {
        active.traffic_used_bytes = Set(used);
    }
    if let Some(state) = update.lifecycle_state {
        active.lifecycle_state = Set(state);
    }
    active.update(db).await?;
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
