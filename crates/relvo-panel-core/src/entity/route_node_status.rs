//! `route_node_status` table entity (migration `m0021_route_node_status`).
//! Composite PK `(route_id, node_id)`.

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use sea_orm::{QuerySelect, Select, sea_query::Expr};

/// Internal history only. These nodes no longer participate in delivery or
/// status totals, but their applied version informs a later `no_new` check.
pub const WITHDRAWN: &str = "withdrawn";

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "route_node_status")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub route_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub node_id: Uuid,
    pub state: String,
    pub last_error: String,
    pub reported_version: i64,
    pub applied_version: i64,
    pub actual_listen_port: Option<i32>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::route::Entity",
        from = "Column::RouteId",
        to = "super::route::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Route,
    #[sea_orm(
        belongs_to = "super::node::Entity",
        from = "Column::NodeId",
        to = "super::node::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Node,
}

related!(route, Route);
related!(node, Node);

impl ActiveModelBehavior for ActiveModel {}

/// A prior signed view can establish delivery history, never a live bind.
/// Keep the projection in the same SQL statement as its consumers so a
/// replacement session cannot interleave between reading the mask and a port.
pub(crate) const UNVERIFIED: &str = "EXISTS (SELECT 1 FROM node_snapshot_view v JOIN node n ON n.id = v.node_id \
             WHERE v.node_id = route_node_status.node_id AND (v.status_pending \
                OR v.version <> route_node_status.reported_version \
                OR n.config_version <> route_node_status.reported_version))";

pub(crate) fn current_state() -> String {
    format!(
        "CASE WHEN state IN ('received','bound','synced') AND {UNVERIFIED} \
         THEN 'pending' ELSE state END"
    )
}

/// Application reads must project live state. Use the raw entity only for
/// persistence and historical delivery checks (including `no_new` and resume).
#[must_use]
pub fn current() -> Select<Entity> {
    Entity::find()
        .select_only()
        .columns([
            Column::RouteId,
            Column::NodeId,
            Column::LastError,
            Column::ReportedVersion,
            Column::AppliedVersion,
            Column::UpdatedAt,
        ])
        .expr_as(Expr::cust(current_state()), "state")
        .expr_as(
            Expr::cust(format!(
                "CASE WHEN {UNVERIFIED} THEN NULL ELSE actual_listen_port END"
            )),
            "actual_listen_port",
        )
}

#[must_use]
pub fn current_by_id(route: Uuid, node: Uuid) -> Select<Entity> {
    current()
        .filter(Column::RouteId.eq(route))
        .filter(Column::NodeId.eq(node))
}
