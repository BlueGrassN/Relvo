//! Reconcile route traffic state at expiry, after resets and after a grant
//! change. Manual suspensions and independently expired routes stay closed.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use sea_orm::sea_query::{Expr, ExprTrait, Query};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbBackend, DbErr, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect,
};
use uuid::Uuid;

use crate::entity::{node, node_group_member, quota_grant, route};
use crate::services::quota::cutoff;
use crate::traits::PanelEvent;

use super::sweep::panel_event;

/// Within the caller's write transaction. Publish the returned events only
/// after commit. A workspace without any grants is in per-route mode.
pub async fn reconcile_capacity(
    db: &sea_orm::DatabaseTransaction,
    workspace: Option<Uuid>,
    now: DateTime<Utc>,
    events: &mut Vec<PanelEvent>,
    gate: Option<&dyn crate::services::route::RouteActivationGate>,
    flow: Option<&dyn crate::hub::flow::FlowCoordinator>,
) -> Result<u64, DbErr> {
    use route::Column as R;
    let changed =
        capacity_changes(db, workspace, now, gate.map(|g| g.eligible_routes(now))).await?;
    let workspaces = changed
        .iter()
        .filter(|row| row.lifecycle_state == crate::dto::enums::RouteLifecycleState::Active)
        .map(|row| row.workspace_id)
        .collect();
    let cutoffs = cutoff::load(db, workspaces, now).await?;
    // Consult the same transactional decision as usage ingestion and signed
    // snapshots. A decision can only keep an already active rule. It can
    // never activate a suspended or expired rule or create an entitlement.
    let mut continued = HashSet::new();
    if let Some(provider) = flow {
        let eligible = cutoff::exhausted(changed.iter(), &cutoffs);
        for batch in eligible.chunks(512) {
            let decisions = provider
                .quota_overrides(db, batch, now)
                .await
                .map_err(|_| DbErr::Custom("route quota decision unavailable".into()))?;
            continued.extend(
                batch
                    .iter()
                    .map(|row| (row.workspace, row.route))
                    .filter(|key| decisions.contains(key)),
            );
        }
    }
    let mut groups = HashSet::new();
    let mut nodes = HashSet::new();
    let mut resumed = Vec::new();
    let mut suspended = Vec::new();
    for row in changed {
        if row.lifecycle_state == crate::dto::enums::RouteLifecycleState::Active {
            if continued.contains(&(row.workspace_id, row.id)) {
                continue;
            }
            suspended.push(row.id);
            events.push(panel_event(
                "quota_exceeded",
                serde_json::json!({
                    "route_id": row.id, "grant_exhausted": cutoffs.get(&row.workspace_id).is_some_and(|ws| !ws.has_capacity),
                    "cutoff_mode": cutoff::mode(row.cutoff_mode_override,
                        cutoffs.get(&row.workspace_id)),
                    "traffic_used_bytes": row.traffic_used_bytes,
                    "traffic_limit_bytes": row.traffic_limit_bytes,
                }),
                now,
            ));
        } else {
            resumed.push(row.id);
            events.push(panel_event(
                "route_reactivated",
                serde_json::json!({"route_id": row.id}),
                now,
            ));
        }
        groups.insert(row.ingress_group_id);
        nodes.extend(row.pinned_ingress_node_id);
    }
    for (ids, state) in [(&suspended, "quota_exceeded"), (&resumed, "active")] {
        for chunk in ids.chunks(500) {
            route::Entity::update_many()
                .col_expr(R::LifecycleState, Expr::val(state))
                .filter(R::Id.is_in(chunk.iter().copied()))
                .exec(db)
                .await?;
        }
    }
    for chunk in groups.into_iter().collect::<Vec<_>>().chunks(500) {
        let members = node_group_member::Entity::find()
            .filter(node_group_member::Column::GroupId.is_in(chunk.iter().copied()))
            .all(db)
            .await?;
        nodes.extend(members.into_iter().map(|row| row.node_id));
    }
    for chunk in nodes.into_iter().collect::<Vec<_>>().chunks(500) {
        node::Entity::update_many()
            .col_expr(
                node::Column::ConfigVersion,
                Expr::col(node::Column::ConfigVersion).add(1),
            )
            .filter(node::Column::ConfigVersion.lt(i64::MAX))
            .filter(node::Column::Id.is_in(chunk.iter().copied()))
            .exec(db)
            .await?;
    }
    Ok(resumed.len() as u64)
}

async fn capacity_changes<C: ConnectionTrait>(
    db: &C,
    workspace: Option<Uuid>,
    now: DateTime<Utc>,
    eligible: Option<Condition>,
) -> Result<Vec<route::Model>, DbErr> {
    use quota_grant::Column as G;
    use route::Column as R;
    let all = Query::select()
        .column(G::WorkspaceId)
        .from(quota_grant::Entity)
        .to_owned();
    let live = all
        .clone()
        .and_where(Expr::col(G::UsedBytes).lt(Expr::col(G::TotalBytes)))
        .cond_where(
            Condition::any()
                .add(G::ExpiresAt.is_null())
                .add(G::ExpiresAt.gt(now)),
        )
        .to_owned();
    let exhausted = Condition::all()
        .add(R::WorkspaceId.in_subquery(all.clone()))
        .add(R::WorkspaceId.not_in_subquery(live.clone()));
    let restored = Condition::any()
        .add(R::WorkspaceId.not_in_subquery(all))
        .add(R::WorkspaceId.in_subquery(live));
    let resume = Condition::all()
        .add(R::LifecycleState.eq("quota_exceeded"))
        .add(
            Condition::any()
                .add(R::ExpiresAt.is_null())
                .add(R::ExpiresAt.gt(now)),
        )
        .add(
            Condition::any()
                .add(R::TrafficLimitBytes.is_null())
                .add(Expr::col(R::TrafficUsedBytes).lt(Expr::col(R::TrafficLimitBytes))),
        )
        .add(restored)
        .add_option(eligible);
    let suspend = Condition::all().add(R::LifecycleState.eq("active")).add(
        Condition::any()
            .add(exhausted)
            .add(Expr::col(R::TrafficUsedBytes).gte(Expr::col(R::TrafficLimitBytes))),
    );
    let mut query = route::Entity::find()
        .filter(Condition::any().add(suspend).add(resume))
        .order_by_asc(R::Id);
    if let Some(ws) = workspace {
        query = query.filter(R::WorkspaceId.eq(ws));
    }
    if db.get_database_backend() == DbBackend::Postgres {
        query = query.lock_exclusive();
    }
    query.all(db).await
}
