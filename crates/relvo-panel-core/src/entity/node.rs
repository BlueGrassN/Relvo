//! `node` table entity (migration `m0010_node_groups`).

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "node")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub origin: String,
    pub peer_grant_id: Option<Uuid>,
    pub name: String,
    pub status: String,
    pub port_pool_spec: String,
    pub reserved_ports: String,
    pub nat_port_map: Option<Value>,
    pub listen_ips: Value,
    pub public_addrs: Value,
    pub tunnel_endpoint: Value,
    pub ed25519_pubkey: String,
    pub monthly_traffic_limit_bytes: Option<i64>,
    pub billing_reset_day: i32,
    pub billing_timezone: String,
    pub node_billing_direction: String,
    pub over_limit_action: String,
    pub provider: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_offline_secs: Option<i32>,
    pub min_retained_seq_id: i64,
    pub config_version: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::node_group_member::Entity")]
    NodeGroupMember,
    #[sea_orm(has_many = "super::route_node_status::Entity")]
    RouteNodeStatus,
    #[sea_orm(has_many = "super::traffic_batch::Entity")]
    TrafficBatch,
    #[sea_orm(has_many = "super::node_traffic_rollup::Entity")]
    NodeTrafficRollup,
}

related!(node_group_member, NodeGroupMember);
related!(route_node_status, RouteNodeStatus);
related!(traffic_batch, TrafficBatch);
related!(node_traffic_rollup, NodeTrafficRollup);

impl ActiveModelBehavior for ActiveModel {}
