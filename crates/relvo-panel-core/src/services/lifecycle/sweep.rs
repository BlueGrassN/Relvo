//! Lifecycle sweep applicators (generic over the connection so the
//! billing flush can reuse node-fuse evaluation inside its txn).
//!
//! Transitions:
//! - route expiry: `expires_at <= now` and `lifecycle_state =
//!   'active'` (or previously stopped for quota) -> `'expired_suspended'` (ports retained, never
//!   deleted here).
//! - resets: due routes/grants zero their used counters and advance
//!   `reset_at` (see `period`).
//! - node fuse: current-period counted bytes (day rollups in the
//!   node's billing period) at/over `monthly_traffic_limit_bytes`
//!   apply `over_limit_action` (`alert`/`no_new` are event-only —
//!   there is no ER status for `no_new`; the hub refuses new routes
//!   while the event state holds. `drain` -> `status='drain'`,
//!   `pause` -> `status='paused_quota'`). A `paused_quota` node
//!   under its limit again (new period) is restored to `online`;
//!   `no_new` nodes carry no status to flip, so their restore is
//!   the `node_quota_restored` event republished (level-triggered,
//!   like `node_quota_no_new` itself) whenever evaluation finds them
//!   under the limit or their limit cleared — the hub pump re-pushes
//!   the now-ungated snapshot on that event.
//!   `drain` is never auto-restored (indistinguishable from an admin
//!   drain).
//!
//! `config_version` bumps atomically (+1, same write) only when a
//! node status change must reach agents; pure counter increments
//! never bump. Invalid stored node config (tz/reset day/direction)
//! fails evaluation for that node; the sweep logs and skips it,
//! billing ingest rejects the batch (see `billing::meta`).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect,
};
use uuid::Uuid;

use crate::dto::enums::ResetCycle;
use crate::entity::{node, quota_grant, quota_policy, route};
use crate::error::ApiError;
use crate::traits::PanelEvent;

use super::rollover;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub routes_expired: u64,
    pub routes_reset: u64,
    pub grants_reset: u64,
    pub routes_reactivated: u64,
    pub nodes_fused: u64,
    pub nodes_restored: u64,
}

mod fuse;
pub use fuse::{NodeFuseOutcome, evaluate_node_fuse, period_counted_bytes};
pub(crate) use fuse::{evaluate_metered_node, node_fuse};

pub(crate) fn panel_event(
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

async fn expire_routes<C: ConnectionTrait>(
    db: &C,
    now: DateTime<Utc>,
    events: &mut Vec<PanelEvent>,
) -> Result<u64, DbErr> {
    let res = route::Entity::update_many()
        .col_expr(
            route::Column::LifecycleState,
            sea_orm::sea_query::Expr::val("expired_suspended"),
        )
        .filter(route::Column::ExpiresAt.lte(now))
        .filter(route::Column::LifecycleState.is_in(["active", "quota_exceeded"]))
        .exec_with_returning(db)
        .await?;
    for row in &res {
        events.push(panel_event(
            "route_expired",
            serde_json::json!({"route_id": row.id}),
            now,
        ));
    }
    Ok(res.len() as u64)
}

// Writers persist the next reset when the route or policy cycle changes.
// A missing anchor means the row is not scheduled.
async fn reset_routes<C: ConnectionTrait>(
    db: &C,
    now: DateTime<Utc>,
    events: &mut Vec<PanelEvent>,
) -> Result<u64, DbErr> {
    let mut query = route::Entity::find()
        .filter(route::Column::TrafficResetAt.lte(now))
        .filter(route::Column::TrafficResetCycle.is_in(["monthly", "rolling_30d"]))
        .order_by_asc(route::Column::Id);
    if db.get_database_backend() == sea_orm::DbBackend::Postgres {
        query = query.lock_exclusive();
    }
    let due = query.all(db).await?;
    let mut count = 0_u64;
    for row in due {
        let Some(reset_at) = row.traffic_reset_at else {
            continue;
        };
        let cycle = crate::services::quota::model::parse_enum(
            &row.traffic_reset_cycle,
            "traffic_reset_cycle",
            row.id,
        )
        .map_err(|e| DbErr::Custom(e.message))?;
        let next =
            rollover::close_route(db, row.id, row.traffic_used_bytes, cycle, reset_at, now).await?;
        events.push(rollover::route_reset(
            row.id,
            row.traffic_used_bytes,
            next,
            now,
        ));
        count += 1;
    }
    Ok(count)
}

async fn reset_grants<C: ConnectionTrait>(
    db: &C,
    now: DateTime<Utc>,
    events: &mut Vec<PanelEvent>,
) -> Result<u64, DbErr> {
    let mut query = quota_grant::Entity::find()
        .filter(quota_grant::Column::ResetAt.lte(now))
        .order_by_asc(quota_grant::Column::Id);
    if db.get_database_backend() == sea_orm::DbBackend::Postgres {
        query = query.lock_exclusive();
    }
    let due = query.all(db).await?;
    if due.is_empty() {
        return Ok(0);
    }
    let policy_ids: Vec<Uuid> = due.iter().map(|g| g.policy_id).collect();
    let policies = quota_policy::Entity::find()
        .filter(quota_policy::Column::Id.is_in(policy_ids))
        .all(db)
        .await?;
    let cycle_by_policy: HashMap<Uuid, ResetCycle> = policies
        .iter()
        .map(|p| {
            crate::services::quota::model::parse_enum(&p.reset_cycle, "reset_cycle", p.id)
                .map(|cycle| (p.id, cycle))
                .map_err(|e| DbErr::Custom(e.message))
        })
        .collect::<Result<_, _>>()?;
    let mut count = 0_u64;
    for row in due {
        let Some(reset_at) = row.reset_at else {
            continue;
        };
        let Some(cycle) = cycle_by_policy.get(&row.policy_id).copied() else {
            continue;
        };
        if cycle == ResetCycle::None {
            continue;
        }
        let next = rollover::close_grant(db, &row, cycle, reset_at, now).await?;
        events.push(rollover::grant_reset(row.id, Some(next), now));
        count += 1;
    }
    Ok(count)
}

/// Full sweep inside the caller's transaction scope: expiry, resets,
/// then per-node fuse evaluation. Events are returned for the caller
/// to publish after commit.
pub async fn run_sweep_in_txn(
    db: &sea_orm::DatabaseTransaction,
    now: DateTime<Utc>,
    events: &mut Vec<PanelEvent>,
) -> Result<SweepReport, ApiError> {
    sweep_db(db, now, events, None, None)
        .await
        .map_err(ApiError::from)
}

pub(super) async fn sweep_db(
    db: &sea_orm::DatabaseTransaction,
    now: DateTime<Utc>,
    events: &mut Vec<PanelEvent>,
    gate: Option<&dyn crate::services::route::RouteActivationGate>,
    flow: Option<&dyn crate::hub::flow::FlowCoordinator>,
) -> Result<SweepReport, DbErr> {
    let mut report = SweepReport {
        routes_expired: expire_routes(db, now, events).await?,
        routes_reset: reset_routes(db, now, events).await?,
        grants_reset: reset_grants(db, now, events).await?,
        routes_reactivated: super::reactivate::reconcile_capacity(
            db, None, now, events, gate, flow,
        )
        .await?,
        ..Default::default()
    };

    let mut query = node::Entity::find()
        .filter(
            Condition::any()
                .add(node::Column::MonthlyTrafficLimitBytes.is_not_null())
                .add(node::Column::Status.eq("paused_quota"))
                // `no_new` nodes are selected even with no limit
                // set, so a limit-cleared `no_new` node still gets
                // evaluated (and restored) instead of falling out
                // of the sweep entirely.
                .add(node::Column::OverLimitAction.eq("no_new")),
        )
        .order_by_asc(node::Column::Id);
    if db.get_database_backend() == sea_orm::DbBackend::Postgres {
        query = query.lock_exclusive();
    }
    let nodes = query.all(db).await?;
    for node_row in &nodes {
        match evaluate_node_fuse(db, node_row, now, false, events).await {
            Ok(NodeFuseOutcome::Fused) => report.nodes_fused += 1,
            Ok(NodeFuseOutcome::Restored) => report.nodes_restored += 1,
            Ok(NodeFuseOutcome::Unchanged | NodeFuseOutcome::AlertOnly) => {}
            Err(err) if err.code == crate::error::ErrorCode::InternalError => {
                // A failed database statement may have aborted this transaction.
                return Err(DbErr::Custom("node fuse database operation failed".into()));
            }
            Err(err) => {
                tracing::warn!(node_id = %node_row.id, error = %err, "node fuse evaluation skipped");
            }
        }
    }
    Ok(report)
}
