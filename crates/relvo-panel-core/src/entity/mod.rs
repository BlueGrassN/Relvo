//! Sea-ORM 2.0 entities mirror the panel database tables.
//! Table and column names use lowercase `snake_case`. Services consume
//! `Uuid`, `String`, `i32`/`i64`, `bool`, `serde_json::Value` and
//! `DateTime<Utc>` fields, with `Option<T>` for nullable columns.

// Each exposed Related implementation forwards to a named SeaORM relation.
// Keep the mapping explicit: some foreign keys intentionally have no impl.
macro_rules! related {
    ($target:ident, $relation:ident) => {
        impl Related<super::$target::Entity> for Entity {
            fn to() -> RelationDef {
                Relation::$relation.def()
            }
        }
    };
}

pub mod announcement;
pub mod backup_config;
pub mod enroll_token;

pub mod ca_store;
pub mod grant_usage_period;
pub mod late_traffic_delta;
pub mod login_attempt;
pub mod node;
pub mod node_group;
pub mod node_group_member;
pub mod node_interface_rollup;
pub(crate) mod node_snapshot_view;
pub mod node_traffic_rollup;
pub mod node_user_rate;
pub mod quota_grant;
pub mod quota_policy;
pub mod retired_leg;
pub mod retired_route;
pub mod route;
pub mod route_node_status;
pub mod route_rate_snapshot;
pub mod route_usage_period;
pub mod session;
pub mod system_meta;
pub mod traffic_batch;
pub mod traffic_delta;
pub mod traffic_receipt_gap;
pub mod traffic_receipt_segment;
pub mod traffic_rollup;
pub mod tunnel_template;
pub mod user;
pub mod workspace;
pub mod workspace_member;
