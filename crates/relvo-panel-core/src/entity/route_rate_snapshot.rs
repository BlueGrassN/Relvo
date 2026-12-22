//! Durable base charge terms. Delayed reports can outlive the live rule.
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "route_rate_snapshot")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub route_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub effective_from: i64,
    /// The price may predate this reference. Editing an identifier must
    /// never reset cumulative direction or rounding counters.
    pub rate_from: i64,
    pub external_ref: Option<String>,
    pub workspace_id: Uuid,
    pub billing_direction: String,
    pub applied_multiplier_bps: i32,
    pub applied_overhead_bps: i32,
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
}

related!(workspace, Workspace);
impl ActiveModelBehavior for ActiveModel {}
