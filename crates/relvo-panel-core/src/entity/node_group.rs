//! `node_group` table entity (migration `m0010_node_groups`).

use sea_orm::entity::prelude::*;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "node_group")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub name: String,
    pub role: String,
    pub public_addrs: Option<Value>,
    pub billing_direction: String,
    pub multiplier_mode: String,
    pub multiplier_bps: i32,
    pub overhead_factor_bps: i32,
    pub allow_private_targets: bool,
    pub source_policy: Option<Value>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::node_group_member::Entity")]
    NodeGroupMember,
    #[sea_orm(has_many = "super::route::Entity")]
    Route,
}

related!(node_group_member, NodeGroupMember);
related!(route, Route);

impl ActiveModelBehavior for ActiveModel {}
