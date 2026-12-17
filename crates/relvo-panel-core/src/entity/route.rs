//! `route` table entity (migration `m0020_routes`).

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "route")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub ingress_group_id: Uuid,
    pub pinned_ingress_node_id: Option<Uuid>,
    pub external_ref: Option<String>,
    pub metadata: Option<Value>,
    pub remark: String,
    pub tags: Value,
    pub sort_order: i32,
    pub lifecycle_state: crate::dto::enums::RouteLifecycleState,
    pub protocol: String,
    pub matcher_type: String,
    pub matcher_value: String,
    pub port_map_mode: String,
    pub direction: String,
    pub hops_json: Value,
    pub target_pool_json: Value,
    pub dns_policy: String,
    pub listen_ip_override: Option<String>,
    pub egress_bind_ip_override: Option<String>,
    pub tcp_idle_timeout_secs: Option<i32>,
    pub udp_idle_timeout_secs: Option<i32>,
    pub inbound_proxy_protocol: String,
    pub outbound_proxy_protocol: String,
    pub guard_policy_json: crate::services::route::model::PersistedGuard,
    pub multiplier_override_bps: Option<i32>,
    pub traffic_limit_bytes: Option<i64>,
    pub traffic_used_bytes: i64,
    pub traffic_reset_cycle: String,
    pub traffic_reset_at: Option<DateTime<Utc>>,
    pub traffic_alert_pct: Option<i32>,
    pub bandwidth_up_bps: Option<i64>,
    pub bandwidth_down_bps: Option<i64>,
    pub cutoff_mode_override: Option<crate::dto::enums::CutoffMode>,
    pub max_concurrent_conns_override: Option<i32>,
    pub max_concurrent_per_ip_override: Option<i32>,
    pub expires_at: Option<DateTime<Utc>>,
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
    #[sea_orm(
        belongs_to = "super::node_group::Entity",
        from = "Column::IngressGroupId",
        to = "super::node_group::Column::Id",
        on_update = "Cascade",
        on_delete = "Restrict"
    )]
    IngressGroup,
    #[sea_orm(
        belongs_to = "super::node::Entity",
        from = "Column::PinnedIngressNodeId",
        to = "super::node::Column::Id",
        on_update = "Cascade",
        on_delete = "SetNull"
    )]
    PinnedIngressNode,
    #[sea_orm(has_many = "super::route_node_status::Entity")]
    RouteNodeStatus,
    #[sea_orm(has_many = "super::traffic_delta::Entity")]
    TrafficDelta,
    #[sea_orm(has_many = "super::traffic_rollup::Entity")]
    TrafficRollup,
}

related!(workspace, Workspace);
related!(node_group, IngressGroup);
related!(route_node_status, RouteNodeStatus);
related!(traffic_delta, TrafficDelta);
related!(traffic_rollup, TrafficRollup);

impl ActiveModelBehavior for ActiveModel {}
