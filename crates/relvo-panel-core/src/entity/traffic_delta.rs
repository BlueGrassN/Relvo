//! `traffic_delta` table entity (migration `m0030_traffic`).
//! Composite PK `(node_id, seq_id, route_id, leg_role)` is the
//! ingest idempotency key.
//! `(node_id, seq_id)` is also a composite FK to `traffic_batch`.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "traffic_delta")]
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
    pub applied_multiplier_bps: i32,
    pub applied_overhead_bps: i32,
    pub billed_bytes: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::node::Entity",
        from = "Column::NodeId",
        to = "super::node::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Node,
    #[sea_orm(
        belongs_to = "super::route::Entity",
        from = "Column::RouteId",
        to = "super::route::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Route,
    #[sea_orm(
        belongs_to = "super::traffic_batch::Entity",
        from = "(Column::NodeId, Column::SeqId)",
        to = "(super::traffic_batch::Column::NodeId, super::traffic_batch::Column::SeqId)",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    TrafficBatch,
}

related!(node, Node);
related!(route, Route);
related!(traffic_batch, TrafficBatch);

impl ActiveModelBehavior for ActiveModel {}
