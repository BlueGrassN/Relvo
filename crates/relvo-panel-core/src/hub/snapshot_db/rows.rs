//! Read the route table once per view, in the same transaction as membership
//! and version assignment. SQLite's row driver allocates a value per column.
//! Keep scalar fields in two typed tuples to reduce that cost on large views.

use sea_orm::{
    ActiveEnum, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    FromQueryResult, QueryFilter, QueryTrait, Statement,
};
use uuid::Uuid;

use crate::dto::enums::RouteLifecycleState;
use crate::entity::route;
use crate::error::ApiError;
use crate::services::quota::map_db;

pub(super) async fn load(db: &DatabaseTransaction) -> Result<Vec<route::Model>, ApiError> {
    let backend = db.get_database_backend();
    let withheld = RouteLifecycleState::SuspendedExtension;
    if backend == DbBackend::Sqlite {
        let query = Statement::from_sql_and_values(backend, SQL, [withheld.to_value().into()]);
        let rows = db.query_all_raw(query).await.map_err(map_db)?;
        if let Some(routes) = rows.iter().map(unpack).collect::<Option<Vec<_>>>() {
            return Ok(routes);
        }
    }

    // PostgreSQL and unexpected SQLite field types use the original typed
    // query. Isolate a bad record only if its primary key can be decoded.
    // Query failures always abort the view, never publish a partial read.
    let query = route::Entity::find()
        .filter(route::Column::LifecycleState.ne(withheld))
        .build(backend);
    let mut routes = Vec::new();
    for row in db.query_all_raw(query).await.map_err(map_db)? {
        let id: Uuid = row.try_get("", "id").map_err(map_db)?;
        match route::Model::from_query_result(&row, "") {
            Ok(route) => routes.push(route),
            Err(error) => {
                tracing::warn!(route_id = %id, %error, "withholding undecodable stored route");
            }
        }
    }
    Ok(routes)
}

// Keep the ordered SQL projection and typed destructuring together. Fields
// that depend on driver-specific or custom decoding always use try_get.
// SQLite cannot encode a BLOB in json_array. Leave the group empty on any
// such malformed scalar and let the ordinary decoder isolate the bad row.
macro_rules! columns {
    (direct: $($raw:ident),+; rule: $($rule:ident),+; limits: $($limit:ident),+;) => {
        const SQL: &str = concat!(
            "SELECT ", stringify!($($raw),+), ", CASE WHEN ",
            $("typeof(", stringify!($rule), ")='blob' OR ",)+
            "0 THEN NULL ELSE json_array(", stringify!($($rule),+), ") END AS settings, CASE WHEN ",
            $("typeof(", stringify!($limit), ")='blob' OR ",)+
            "0 THEN NULL ELSE json_array(", stringify!($($limit),+), ") END AS limits ",
            "FROM route WHERE lifecycle_state != ?"
        );

        fn unpack(row: &sea_orm::QueryResult) -> Option<route::Model> {
            let settings: String = row.try_get("", "settings").ok()?;
            let limits: String = row.try_get("", "limits").ok()?;
            let ($($rule,)+) = serde_json::from_str(&settings).ok()?;
            let ($($limit,)+) = serde_json::from_str(&limits).ok()?;
            Some(route::Model {
                $($raw: row.try_get("", stringify!($raw)).ok()?,)+
                $($rule,)+
                $($limit,)+
            })
        }
    };
}

columns! {
    direct: id, workspace_id, ingress_group_id, pinned_ingress_node_id, metadata, tags,
        hops_json, target_pool_json, guard_policy_json, traffic_reset_at, expires_at;
    rule: external_ref, remark, sort_order, lifecycle_state, protocol, matcher_type,
        matcher_value, port_map_mode, direction, dns_policy, listen_ip_override,
        egress_bind_ip_override, inbound_proxy_protocol, outbound_proxy_protocol;
    limits: tcp_idle_timeout_secs, udp_idle_timeout_secs, multiplier_override_bps,
        traffic_limit_bytes, traffic_used_bytes, traffic_reset_cycle, traffic_alert_pct,
        bandwidth_up_bps, bandwidth_down_bps, cutoff_mode_override,
        max_concurrent_conns_override, max_concurrent_per_ip_override;
}
