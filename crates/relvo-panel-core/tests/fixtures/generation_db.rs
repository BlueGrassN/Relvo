//! Small, deliberately schema-era fixtures shared by snapshot migration tests.
use relvo_panel_core::migration::{Migrator, connect};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement, Value};
use sea_orm_migration::MigratorTrait;
use serde_json::json;
use uuid::Uuid;

pub(super) async fn database_through(count: u32) -> DatabaseConnection {
    let db = connect("sqlite::memory:")
        .await
        .expect("open test database");
    Migrator::up(&db, Some(count))
        .await
        .expect("create requested schema tables");
    db
}

pub(super) async fn exec(db: &DatabaseConnection, sql: &str, params: Vec<Value>) {
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        sql,
        params,
    ))
    .await
    .expect("test fixture SQL");
}

pub(super) async fn node(db: &DatabaseConnection, name: &str, version: i64) -> Uuid {
    let id = Uuid::new_v4();
    exec(
        db,
        "INSERT INTO node (
            id, origin, name, status, port_pool_spec, reserved_ports,
            listen_ips, public_addrs, tunnel_endpoint, ed25519_pubkey,
            billing_reset_day, node_billing_direction, over_limit_action, config_version
        ) VALUES (?, 'local', ?, 'online', '18100-18105', '', '[]', '[]', '{}', '',
                  1, 'nic_bidir_rx_plus_tx', 'alert', ?)",
        vec![id.into(), name.into(), version.into()],
    )
    .await;
    id
}

pub(super) async fn group(db: &DatabaseConnection, name: &str, members: &[Uuid]) -> Uuid {
    let id = Uuid::new_v4();
    exec(
        db,
        "INSERT INTO node_group (
            id, name, role, billing_direction, multiplier_mode, allow_private_targets
        ) VALUES (?, ?, 'ingress', 'both_sum', 'ingress_only', FALSE)",
        vec![id.into(), name.into()],
    )
    .await;
    for member in members {
        exec(
            db,
            "INSERT INTO node_group_member (group_id, node_id, weight, priority, is_backup)
             VALUES (?, ?, 100, 0, FALSE)",
            vec![id.into(), (*member).into()],
        )
        .await;
    }
    id
}

pub(super) async fn route(
    db: &DatabaseConnection,
    workspace: Uuid,
    group: Uuid,
    pinned: Option<Uuid>,
    mode: &str,
    matcher: &str,
    hop_ids: &[Uuid],
) {
    let port = matcher.parse::<u16>().expect("single test listener");
    let hops = hop_ids
        .iter()
        .enumerate()
        .map(|(index, node_id)| {
            json!({"hop_index": index, "node_id": node_id, "scheme": "tls", "endpoint": "relay.example.test:18000"})
        })
        .collect::<Vec<_>>();
    exec(
        db,
        "INSERT INTO route (
            id, workspace_id, ingress_group_id, pinned_ingress_node_id, remark, tags,
            lifecycle_state, protocol, matcher_type, matcher_value, port_map_mode,
            direction, hops_json, target_pool_json, dns_policy, inbound_proxy_protocol,
            outbound_proxy_protocol, guard_policy_json, traffic_reset_cycle
        ) VALUES (?, ?, ?, ?, '', '[]', 'active', 'tcp', 'port', ?, ?,
                  'forward', ?, '[{\"host\":\"203.0.113.9\",\"port\":8443}]',
                  'prefer_v4', 'off', 'off', ?, 'none')",
        vec![
            Uuid::new_v4().into(),
            workspace.into(),
            group.into(),
            pinned.into(),
            matcher.into(),
            mode.into(),
            json!(hops).into(),
            json!({"listen_port_start":port, "listen_port_end":port}).into(),
        ],
    )
    .await;
}

pub(super) async fn assert_versions(db: &DatabaseConnection, expected: &[(Uuid, u64)]) {
    for &(id, expected_version) in expected {
        let raw = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "SELECT config_version FROM node WHERE id = ?",
                [id.into()],
            ))
            .await
            .expect("read durable generation")
            .expect("existing node");
        assert_eq!(
            i64::try_from(expected_version).unwrap(),
            raw.try_get::<i64>("", "config_version").unwrap(),
            "node {id}"
        );
    }
}
