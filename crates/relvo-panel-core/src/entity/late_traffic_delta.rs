//! Archived and in-flight deltas share the original batch receipt and retention.
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "late_traffic_delta")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub node_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub seq_id: i64,
    #[sea_orm(primary_key, auto_increment = false)]
    pub route_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub leg_role: String,
    pub raw_in_bytes: i64,
    pub raw_out_bytes: i64,
    pub wire_rx_bytes: i64,
    pub wire_tx_bytes: i64,
    pub diag_bytes: i64,
    /// Scalars for a single base price. Across a price change the
    /// segment list carries both coefficients for each original sample.
    pub applied_multiplier_bps: Option<i32>,
    pub applied_overhead_bps: Option<i32>,
    pub rate_segments: Option<Json>,
    pub billed_bytes: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::retired_route::Entity",
        from = "Column::RouteId",
        to = "super::retired_route::Column::RouteId",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    RetiredRoute,
    #[sea_orm(
        belongs_to = "super::traffic_batch::Entity",
        from = "(Column::NodeId, Column::SeqId)",
        to = "(super::traffic_batch::Column::NodeId, super::traffic_batch::Column::SeqId)",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    TrafficBatch,
}

related!(retired_route, RetiredRoute);
related!(traffic_batch, TrafficBatch);

impl ActiveModelBehavior for ActiveModel {}
