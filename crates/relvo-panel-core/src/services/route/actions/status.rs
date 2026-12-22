//! A removed node must receive the withdrawal, but cannot acknowledge a
//! rule missing from its new snapshot. Keep the last applied version for
//! quota admission without including history in the current delivery set.
use crate::{
    entity::{
        node_group_member,
        route_node_status::{Column as C, Entity, WITHDRAWN},
    },
    error::ApiError,
    services::route::helpers::insert_status_rows,
};
use chrono::Utc;
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect, sea_query::Expr,
};
use std::collections::HashSet;
use uuid::Uuid;

/// A direct rule has no dependencies across ingress members. Preserve
/// healthy members' acknowledgements when another member leaves.
pub(crate) async fn sync_direct(
    txn: &DatabaseTransaction,
    group: Uuid,
    direct: &[Uuid],
) -> Result<(), ApiError> {
    if direct.is_empty() {
        return Ok(());
    }
    let members: Vec<Uuid> = node_group_member::Entity::find()
        .select_only()
        .column(node_group_member::Column::NodeId)
        .filter(node_group_member::Column::GroupId.eq(group))
        .into_tuple()
        .all(txn)
        .await?;
    for batch in direct.chunks(400) {
        reconcile(txn, batch, &members, false).await?;
    }
    Ok(())
}

/// A different path invalidates every previous ACK, including a returning
/// node which has already applied this exact route in the past.
pub(crate) async fn retain_status_rows(
    txn: &DatabaseTransaction,
    route_id: Uuid,
    current: &[Uuid],
) -> Result<(), ApiError> {
    reconcile(txn, &[route_id], current, true).await
}

async fn reconcile(
    txn: &DatabaseTransaction,
    routes: &[Uuid],
    current: &[Uuid],
    refresh_all: bool,
) -> Result<(), ApiError> {
    let update = |state: &str| {
        Entity::update_many()
            .col_expr(C::ActualListenPort, Expr::val(None::<i32>))
            .col_expr(C::State, Expr::val(state))
            .col_expr(C::LastError, Expr::val(""))
            .col_expr(C::UpdatedAt, Expr::val(Utc::now()))
            .filter(C::RouteId.is_in(routes.iter().copied()))
    };
    update(WITHDRAWN)
        .filter(C::NodeId.is_not_in(current.iter().copied()))
        .filter(C::State.ne(WITHDRAWN))
        .exec(txn)
        .await?;
    if current.is_empty() {
        return Ok(());
    }
    let mut pending = update("pending").filter(C::NodeId.is_in(current.iter().copied()));
    if !refresh_all {
        pending = pending.filter(C::State.eq(WITHDRAWN));
    }
    pending.exec(txn).await?;
    let existing: HashSet<(Uuid, Uuid)> = Entity::find()
        .select_only()
        .columns([C::RouteId, C::NodeId])
        .filter(C::RouteId.is_in(routes.iter().copied()))
        .filter(C::State.ne(WITHDRAWN))
        .into_tuple()
        .all(txn)
        .await?
        .into_iter()
        .collect();
    for &id in routes {
        let missing: Vec<_> = current
            .iter()
            .copied()
            .filter(|node| !existing.contains(&(id, *node)))
            .collect();
        insert_status_rows(txn, id, &missing).await?;
    }
    Ok(())
}
