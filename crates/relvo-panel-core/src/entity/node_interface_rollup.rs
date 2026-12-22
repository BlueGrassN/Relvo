//! UTC network namespace observations, independent of all billed usage.
use chrono::{DateTime, Utc};
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "node_interface_rollup")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub node_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub bucket_type: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub bucket_start: DateTime<Utc>,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub observed_seconds: i64,
    pub first_sample: i64,
    pub last_sample: i64,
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
