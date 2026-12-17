//! `quota_policy` table entity (migration `m0002_quota`).

use sea_orm::entity::prelude::*;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "quota_policy")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub name: String,
    pub traffic_limit_bytes: i64,
    pub max_rules: i32,
    pub max_ports: i32,
    pub allowed_ingress_group_ids: Value,
    pub allowed_egress_group_ids: Value,
    pub allow_direct: bool,
    pub allow_udp: bool,
    pub reset_cycle: String,
    pub cutoff_mode: crate::dto::enums::CutoffMode,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::quota_grant::Entity")]
    QuotaGrant,
}

related!(quota_grant, QuotaGrant);

impl ActiveModelBehavior for ActiveModel {}
