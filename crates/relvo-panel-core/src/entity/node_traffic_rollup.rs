//! `node_traffic_rollup` table entity (migration `m0031_rollups`).
//! Composite PK `(node_id, bucket_type, bucket_start)`.

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "node_traffic_rollup")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub node_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub bucket_type: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub bucket_start: DateTime<Utc>,
    pub nic_rx_bytes: i64,
    pub nic_tx_bytes: i64,
    pub counted_quota_bytes: i64,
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
}

related!(node, Node);

impl ActiveModelBehavior for ActiveModel {}
