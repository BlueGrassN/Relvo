//! Immutable billing data captured in the transaction removing a route.
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "retired_route")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub route_id: Uuid,
    pub workspace_id: Uuid,
    pub retired_at: DateTimeUtc,
    pub billing_direction: String,
    pub applied_multiplier_bps: i32,
    pub applied_overhead_bps: i32,
    pub reporters: Json,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::workspace::Entity",
        from = "Column::WorkspaceId",
        to = "super::workspace::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Workspace,
    #[sea_orm(has_many = "super::late_traffic_delta::Entity")]
    LateTrafficDelta,
}

related!(workspace, Workspace);
related!(late_traffic_delta, LateTrafficDelta);

impl ActiveModelBehavior for ActiveModel {}
