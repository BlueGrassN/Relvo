//! Initial community schema. PostgreSQL and SQLite use the same migration list.

pub mod m0001_workspace_user;
pub mod m0002_quota;
pub mod m0003_auth_sessions;
pub mod m0004_ca_storage;
pub mod m0010_node_groups;
pub mod m0011_node_group_member;
pub mod m0012_enroll_token;
pub mod m0020_routes;
pub mod m0021_route_node_status;
pub mod m0030_traffic;
pub mod m0031_rollups;
pub mod m0040_security;
pub mod m0041_ops;
pub mod m0042_backup_config;
mod m0045_signed_tunnel_views;
mod m0047_tunnel_templates;
mod m0048_retired_billing;
mod m0049_agent_control;
mod m0050_alert_outbox;

pub use relvo_schema::Schema;
use sea_orm_migration::prelude::*;
use std::time::Duration;

/// SQLite `busy_timeout` applied to every pooled connection
/// (`docs/deps-lock-notes.md`: SQLite WAL + `busy_timeout = 5000ms`).
pub const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

/// Apply the initial schema in table dependency order.
pub struct Migrator;

impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m0001_workspace_user::M0001WorkspaceUser),
            Box::new(m0002_quota::M0002Quota),
            Box::new(m0003_auth_sessions::M0003AuthSessions),
            Box::new(m0004_ca_storage::M0004CaStorage),
            Box::new(m0010_node_groups::M0010NodeGroups),
            Box::new(m0011_node_group_member::M0011NodeGroupMember),
            Box::new(m0012_enroll_token::M0012EnrollToken),
            Box::new(m0020_routes::M0020Routes),
            Box::new(m0021_route_node_status::M0021RouteNodeStatus),
            Box::new(m0030_traffic::M0030Traffic),
            Box::new(m0031_rollups::M0031Rollups),
            Box::new(m0040_security::M0040Security),
            Box::new(m0041_ops::M0041OpsMigration),
            Box::new(m0042_backup_config::M0042BackupConfig),
            Box::new(m0045_signed_tunnel_views::M0045SignedTunnelViews),
            Box::new(m0047_tunnel_templates::M0047TunnelTemplates),
            Box::new(m0048_retired_billing::M0048RetiredBilling),
            Box::new(m0049_agent_control::M0049AgentControl),
            Box::new(m0050_alert_outbox::M0050AlertOutbox),
        ]
    }
}

/// The exact predecessor for the v0.2.1 additive alert outbox migration.
pub struct MigratorV020;

impl MigratorTrait for MigratorV020 {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        Migrator::migrations()
            .into_iter()
            .take_while(|migration| migration.name() != "m0050_alert_outbox")
            .collect()
    }
}

#[must_use]
pub fn community_schema() -> Schema {
    Schema::new(Migrator).with_predecessor(MigratorV020)
}

/// Connect to a database, applying the SQLite pragmas (`journal_mode=WAL`,
/// `busy_timeout=5000ms`, `foreign_keys=ON`, create-if-missing) through
/// sqlx connect options so they hold for every pooled connection, not just
/// the first. The sqlite options are ignored for Postgres URLs.
pub async fn connect(db_url: &str) -> Result<sea_orm::DatabaseConnection, DbErr> {
    let mut opt = sea_orm::ConnectOptions::new(db_url.to_owned());
    opt.map_sqlx_sqlite_opts(|o| {
        o.pragma("journal_mode", "WAL")
            .busy_timeout(SQLITE_BUSY_TIMEOUT)
            .foreign_keys(true)
            .create_if_missing(true)
    });
    sea_orm::Database::connect(opt).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::{
        node_group_member, route_node_status, system_meta, traffic_batch, user, workspace,
        workspace_member,
    };
    use chrono::{TimeZone, Utc};
    use sea_orm::{ActiveModelTrait, DbBackend, EntityTrait, Set, Statement, Value};
    use std::path::{Path, PathBuf};
    use uuid::Uuid;

    const CORE_TABLES: [&str; 40] = [
        "agent_control",
        "alert_outbox",
        "workspace",
        "user",
        "workspace_member",
        "tunnel_template",
        "system_meta",
        "quota_policy",
        "quota_grant",
        "session",
        "login_attempt",
        "ca_store",
        "node_group",
        "node",
        "node_user_rate",
        "node_group_member",
        "enroll_token",
        "node_snapshot_view",
        "route",
        "route_node_status",
        "traffic_batch",
        "traffic_receipt_gap",
        "traffic_receipt_segment",
        "route_rate_snapshot",
        "route_usage_period",
        "grant_usage_period",
        "traffic_delta",
        "traffic_rollup",
        "retired_leg",
        "retired_route",
        "late_traffic_delta",
        "node_traffic_rollup",
        "node_interface_rollup",
        "announcement",
        "expiry_notices",
        "login_lockout",
        "security_event",
        "invite_code",
        "security_setting",
        "backup_config",
    ];

    fn temp_db_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "relvo-migration-test-{}-{}.db",
            std::process::id(),
            Uuid::new_v4()
        ))
    }

    fn cleanup(path: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{suffix}", path.display()));
            let _ = std::fs::remove_file(p);
        }
    }

    async fn migrated_db() -> (sea_orm::DatabaseConnection, PathBuf) {
        let path = temp_db_path();
        let url = format!("sqlite://{}", path.display());
        let db = connect(&url).await.expect("connect temp sqlite");
        Migrator::up(&db, None).await.expect("migration up");
        (db, path)
    }

    async fn table_names(db: &sea_orm::DatabaseConnection) -> Vec<String> {
        let rows = db
            .query_all_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT name FROM sqlite_master WHERE type = 'table'",
            ))
            .await
            .expect("list tables");
        rows.iter()
            .map(|r| r.try_get::<String>("", "name").expect("name column"))
            .collect()
    }

    async fn exec(db: &sea_orm::DatabaseConnection, sql: &str, vals: Vec<Value>) {
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite, sql, vals))
            .await
            .expect("exec insert");
    }

    async fn exec_err(db: &sea_orm::DatabaseConnection, sql: &str, vals: Vec<Value>) {
        let res = db
            .execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite, sql, vals))
            .await;
        assert!(res.is_err(), "expected constraint error for: {sql}");
    }

    fn s(v: &str) -> Value {
        Value::String(Some(v.to_owned()))
    }

    fn u(v: Uuid) -> Value {
        Value::Uuid(Some(v))
    }

    #[tokio::test]
    async fn migration_up_creates_all_core_tables_in_wal_mode() {
        let (db, path) = migrated_db().await;

        let names = table_names(&db).await;
        for t in CORE_TABLES {
            assert!(names.iter().any(|n| n == t), "missing table {t}");
        }
        assert!(names.iter().any(|n| n == "seaql_migrations"));
        for name in &names {
            assert!(
                name.starts_with("sqlite_")
                    || name == "seaql_migrations"
                    || CORE_TABLES.contains(&name.as_str()),
                "unexpected table {name}"
            );
        }

        let applied = Migrator::get_applied_migrations(&db)
            .await
            .expect("applied migrations");
        assert_eq!(applied.len(), Migrator::migrations().len());
        let schema = sea_orm_migration::SchemaManager::new(&db);
        assert!(
            schema
                .has_column("traffic_batch", "period_receipt_v1")
                .await
                .unwrap()
        );
        assert!(schema.has_table("node_snapshot_view").await.unwrap());
        for (table, column) in [
            ("expiry_notices", "deadline"),
            ("grant_usage_period", "expires_at"),
            ("route_rate_snapshot", "rate_from"),
            ("route_rate_snapshot", "external_ref"),
        ] {
            assert!(schema.has_column(table, column).await.unwrap());
        }

        let mode = db
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "PRAGMA journal_mode",
            ))
            .await
            .expect("pragma journal_mode")
            .expect("journal_mode row")
            .try_get::<String>("", "journal_mode")
            .expect("journal_mode value");
        assert_eq!(mode, "wal");

        let busy = db
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "PRAGMA busy_timeout",
            ))
            .await
            .expect("pragma busy_timeout")
            .expect("busy_timeout row")
            .try_get_by_index::<i64>(0)
            .expect("busy_timeout value");
        assert_eq!(busy, 5000);

        // Re-running `up` is a no-op (all migrations already applied).
        Migrator::up(&db, None).await.expect("migration up again");
        let applied_again = Migrator::get_applied_migrations(&db)
            .await
            .expect("applied migrations after re-run");
        assert_eq!(applied_again.len(), applied.len());
        assert_eq!(
            applied_again.last().map(sea_orm_migration::Migration::name),
            Some("m0050_alert_outbox"),
        );

        db.close().await.expect("close db");
        cleanup(&path);
    }

    #[tokio::test]
    async fn migration_constraints_defaults_and_entity_roundtrip() {
        let (db, path) = migrated_db().await;

        // user::Model Debug must redact the password hash.
        let debug_model = user::Model {
            id: Uuid::new_v4(),
            email: "a@example.com".to_owned(),
            password_hash: "argon2id-secret-hash".to_owned(),
            role: "user".to_owned(),
            tg_chat_id: String::new(),
            external_ref: None,
            metadata: None,
        };
        let dbg = format!("{debug_model:?}");
        assert!(dbg.contains("[REDACTED]"), "debug redacts hash: {dbg}");
        assert!(!dbg.contains("argon2id-secret-hash"));

        let (ws_id, other_ws_id) = seed_workspaces(&db).await;
        seed_user(&db).await;
        let (group_id, node_id) = seed_group_and_node(&db).await;
        seed_member(&db, group_id, node_id).await;
        seed_policy_and_grant(&db, ws_id).await;
        let route_id = seed_routes(&db, ws_id, other_ws_id, group_id).await;
        seed_traffic(&db, node_id, route_id).await;
        seed_rollups(&db, node_id, route_id).await;
        seed_workspace_member(&db, ws_id).await;
        seed_system_meta(&db).await;
        seed_route_node_status(&db, route_id, node_id).await;

        db.close().await.expect("close db");
        cleanup(&path);
    }

    async fn seed_workspaces(db: &sea_orm::DatabaseConnection) -> (Uuid, Uuid) {
        let ws_id = Uuid::new_v4();
        workspace::ActiveModel {
            id: Set(ws_id),
            kind: Set("team".to_owned()),
            name: Set("acme".to_owned()),
            status: Set("active".to_owned()),
            external_ref: Set(Some("ws-acme".to_owned())),
            metadata: Set(None),
        }
        .insert(db)
        .await
        .expect("insert workspace via entity");
        let other_ws_id = Uuid::new_v4();
        exec(
            db,
            "INSERT INTO workspace (id, kind, name, status, external_ref, metadata) \
             VALUES (?, ?, ?, ?, ?, ?)",
            vec![
                u(other_ws_id),
                s("personal"),
                s("bob"),
                s("active"),
                s("ws-bob"),
                Value::Json(None),
            ],
        )
        .await;
        (ws_id, other_ws_id)
    }

    async fn seed_user(db: &sea_orm::DatabaseConnection) {
        // USER.email UK.
        let user_sql = "INSERT INTO \"user\" \
             (id, email, password_hash, role, tg_chat_id, external_ref, metadata) \
             VALUES (?, ?, ?, ?, ?, ?, ?)";
        let user_vals = |hash: &str| {
            vec![
                u(Uuid::new_v4()),
                s("a@example.com"),
                s(hash),
                s("user"),
                s(""),
                Value::String(None),
                Value::Json(None),
            ]
        };
        exec(db, user_sql, user_vals("hash-1")).await;
        exec_err(db, user_sql, user_vals("hash-2")).await;
    }

    async fn seed_group_and_node(db: &sea_orm::DatabaseConnection) -> (Uuid, Uuid) {
        // NODE_GROUP defaults: multiplier_bps / overhead_factor_bps = 10000.
        let group_id = Uuid::new_v4();
        exec(
            db,
            "INSERT INTO node_group \
             (id, name, role, public_addrs, billing_direction, multiplier_mode, \
              allow_private_targets) VALUES (?, ?, ?, ?, ?, ?, ?)",
            vec![
                u(group_id),
                s("ingress-g"),
                s("ingress"),
                Value::Json(None),
                s("both_sum"),
                s("ingress_only"),
                Value::Bool(Some(false)),
            ],
        )
        .await;
        let grow = db
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT multiplier_bps, overhead_factor_bps FROM node_group",
            ))
            .await
            .expect("select group defaults")
            .expect("group row");
        assert_eq!(
            grow.try_get::<i32>("", "multiplier_bps")
                .expect("multiplier_bps"),
            10_000
        );
        assert_eq!(
            grow.try_get::<i32>("", "overhead_factor_bps")
                .expect("overhead_factor_bps"),
            10_000
        );

        // NODE defaults: billing_timezone='UTC', min_retained_seq_id=0, config_version=0.
        let node_id = Uuid::new_v4();
        exec(
            db,
            "INSERT INTO node \
             (id, origin, name, status, port_pool_spec, reserved_ports, listen_ips, \
              public_addrs, tunnel_endpoint, ed25519_pubkey, billing_reset_day, \
              node_billing_direction, over_limit_action) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                u(node_id),
                s("local"),
                s("n1"),
                s("online"),
                s("10000-10099"),
                s(""),
                s("[]"),
                s("[]"),
                s("{}"),
                s("aabbcc"),
                Value::Int(Some(1)),
                s("nic_bidir_rx_plus_tx"),
                s("alert"),
            ],
        )
        .await;
        let nrow = db
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT billing_timezone, min_retained_seq_id, config_version FROM node",
            ))
            .await
            .expect("select node defaults")
            .expect("node row");
        assert_eq!(
            nrow.try_get::<String>("", "billing_timezone")
                .expect("billing_timezone"),
            "UTC"
        );
        assert_eq!(
            nrow.try_get::<i64>("", "min_retained_seq_id")
                .expect("min_retained_seq_id"),
            0
        );
        assert_eq!(
            nrow.try_get::<i64>("", "config_version")
                .expect("config_version"),
            0
        );
        (group_id, node_id)
    }

    async fn seed_member(db: &sea_orm::DatabaseConnection, group_id: Uuid, node_id: Uuid) {
        // NODE_GROUP_MEMBER via entity; composite PK rejects a duplicate,
        // and find_by_id round-trips the composite key.
        node_group_member::ActiveModel {
            group_id: Set(group_id),
            node_id: Set(node_id),
            weight: Set(100),
            priority: Set(0),
            is_backup: Set(false),
        }
        .insert(db)
        .await
        .expect("insert node_group_member via entity");
        exec_err(
            db,
            "INSERT INTO node_group_member (group_id, node_id, weight, priority, is_backup) \
             VALUES (?, ?, ?, ?, ?)",
            vec![
                u(group_id),
                u(node_id),
                Value::Int(Some(50)),
                Value::Int(Some(1)),
                Value::Bool(Some(true)),
            ],
        )
        .await;
        let found = node_group_member::Entity::find_by_id((group_id, node_id))
            .one(db)
            .await
            .expect("find member by composite id")
            .expect("member row");
        assert_eq!(found.weight, 100);
        assert!(!found.is_backup);
    }

    async fn seed_policy_and_grant(db: &sea_orm::DatabaseConnection, ws_id: Uuid) {
        // QUOTA_POLICY + QUOTA_GRANT; grant FK to a missing workspace fails.
        let policy_id = Uuid::new_v4();
        exec(
            db,
            "INSERT INTO quota_policy \
             (id, name, traffic_limit_bytes, \
              max_rules, max_ports, \
              allowed_ingress_group_ids, allowed_egress_group_ids, allow_direct, \
              allow_udp, reset_cycle, cutoff_mode) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                u(policy_id),
                s("basic"),
                Value::BigInt(Some(1_000_000)),
                Value::Int(Some(10)),
                Value::Int(Some(20)),
                s("[]"),
                s("[]"),
                Value::Bool(Some(true)),
                Value::Bool(Some(true)),
                s("monthly"),
                s("hard_cut"),
            ],
        )
        .await;
        exec_err(
            db,
            "INSERT INTO quota_grant (id, workspace_id, policy_id, total_bytes) \
             VALUES (?, ?, ?, ?)",
            vec![
                u(Uuid::new_v4()),
                u(Uuid::new_v4()),
                u(policy_id),
                Value::BigInt(Some(100)),
            ],
        )
        .await;
        // Successful grant: used_bytes defaults to 0, reset_at stays null.
        let grant_id = Uuid::new_v4();
        exec(
            db,
            "INSERT INTO quota_grant (id, workspace_id, policy_id, total_bytes) \
             VALUES (?, ?, ?, ?)",
            vec![
                u(grant_id),
                u(ws_id),
                u(policy_id),
                Value::BigInt(Some(500)),
            ],
        )
        .await;
        let grant_row = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "SELECT used_bytes, reset_at FROM quota_grant WHERE id = ?",
                vec![u(grant_id)],
            ))
            .await
            .expect("select grant")
            .expect("grant row");
        assert_eq!(
            grant_row
                .try_get::<i64>("", "used_bytes")
                .expect("used_bytes"),
            0
        );
        assert!(
            grant_row
                .try_get::<Option<String>>("", "reset_at")
                .expect("reset_at")
                .is_none()
        );
    }

    async fn seed_routes(
        db: &sea_orm::DatabaseConnection,
        ws_id: Uuid,
        other_ws_id: Uuid,
        group_id: Uuid,
    ) -> Uuid {
        // ROUTE: composite UK (workspace_id, external_ref).
        let route_sql = "INSERT INTO route \
             (id, workspace_id, ingress_group_id, external_ref, remark, tags, \
              lifecycle_state, protocol, matcher_type, matcher_value, port_map_mode, \
              direction, hops_json, target_pool_json, dns_policy, \
              inbound_proxy_protocol, outbound_proxy_protocol, guard_policy_json, \
              traffic_reset_cycle) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        let route_vals = |ws: Uuid| {
            vec![
                u(Uuid::new_v4()),
                u(ws),
                u(group_id),
                s("route-ext-1"),
                s(""),
                s("[]"),
                s("active"),
                s("tcp"),
                s("port"),
                s("443"),
                s("one_to_one"),
                s("forward"),
                s("[]"),
                s("[]"),
                s("prefer_v4"),
                s("off"),
                s("off"),
                s(r#"{"listen_port_start":443,"listen_port_end":443}"#),
                s("none"),
            ]
        };
        exec(db, route_sql, route_vals(ws_id)).await;
        exec_err(db, route_sql, route_vals(ws_id)).await;
        // Same external_ref under a different workspace is allowed.
        exec(db, route_sql, route_vals(other_ws_id)).await;

        db.query_one_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT id FROM route WHERE workspace_id = ?",
            vec![u(ws_id)],
        ))
        .await
        .expect("select route")
        .expect("route row")
        .try_get::<Uuid>("", "id")
        .expect("route id uuid")
    }

    async fn seed_traffic(db: &sea_orm::DatabaseConnection, node_id: Uuid, route_id: Uuid) {
        // TRAFFIC_BATCH via entity: DateTime<Utc> reported_at round-trips.
        let reported_at = Utc
            .timestamp_opt(1_767_225_600, 0)
            .single()
            .expect("fixed instant");
        traffic_batch::ActiveModel {
            node_id: Set(node_id),
            seq_id: Set(7_i64),
            reported_at: Set(reported_at),
            period_receipt_v1: Set(vec![0; 32]),
            quarantined_items: Set(None),
        }
        .insert(db)
        .await
        .expect("insert traffic_batch via entity");
        let batch_row = traffic_batch::Entity::find_by_id((node_id, 7_i64))
            .one(db)
            .await
            .expect("find batch by composite id")
            .expect("batch row");
        assert_eq!(batch_row.seq_id, 7);
        assert_eq!(batch_row.reported_at, reported_at);
        let delta_sql = "INSERT INTO traffic_delta \
             (node_id, seq_id, route_id, leg_role, raw_in_bytes, raw_out_bytes, \
              wire_rx_bytes, wire_tx_bytes, diag_bytes, applied_multiplier_bps, \
              applied_overhead_bps, billed_bytes) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        let delta_vals = |seq: i64| {
            vec![
                u(node_id),
                Value::BigInt(Some(seq)),
                u(route_id),
                s("ingress"),
                Value::BigInt(Some(10)),
                Value::BigInt(Some(20)),
                Value::BigInt(Some(11)),
                Value::BigInt(Some(21)),
                Value::BigInt(Some(0)),
                Value::Int(Some(10_000)),
                Value::Int(Some(10_000)),
                Value::BigInt(Some(30)),
            ]
        };
        exec(db, delta_sql, delta_vals(7)).await;
        exec_err(db, delta_sql, delta_vals(7)).await;
        // seq 8 has no traffic_batch row: composite FK rejects it.
        exec_err(db, delta_sql, delta_vals(8)).await;
    }

    async fn seed_rollups(db: &sea_orm::DatabaseConnection, node_id: Uuid, route_id: Uuid) {
        // Rollups insert cleanly.
        exec(
            db,
            "INSERT INTO traffic_rollup \
             (route_id, bucket_type, bucket_start, raw_in_bytes, raw_out_bytes, \
              wire_bytes, billed_bytes) VALUES (?, ?, ?, ?, ?, ?, ?)",
            vec![
                u(route_id),
                s("hour"),
                s("2026-01-01 00:00:00+00:00"),
                Value::BigInt(Some(10)),
                Value::BigInt(Some(20)),
                Value::BigInt(Some(32)),
                Value::BigInt(Some(30)),
            ],
        )
        .await;
        exec(
            db,
            "INSERT INTO node_traffic_rollup \
             (node_id, bucket_type, bucket_start, nic_rx_bytes, nic_tx_bytes, \
              counted_quota_bytes) VALUES (?, ?, ?, ?, ?, ?)",
            vec![
                u(node_id),
                s("day"),
                s("2026-01-01 00:00:00+00:00"),
                Value::BigInt(Some(100)),
                Value::BigInt(Some(200)),
                Value::BigInt(Some(300)),
            ],
        )
        .await;
    }

    async fn seed_workspace_member(db: &sea_orm::DatabaseConnection, ws_id: Uuid) {
        let member_user_id = Uuid::new_v4();
        exec(
            db,
            "INSERT INTO \"user\" (id, email, password_hash, role, tg_chat_id) \
             VALUES (?, ?, ?, ?, ?)",
            vec![
                u(member_user_id),
                s("member@example.com"),
                s("hash-m"),
                s("user"),
                s(""),
            ],
        )
        .await;
        workspace_member::ActiveModel {
            workspace_id: Set(ws_id),
            user_id: Set(member_user_id),
        }
        .insert(db)
        .await
        .expect("insert workspace_member via entity");
        let membership = workspace_member::Entity::find_by_id((ws_id, member_user_id))
            .one(db)
            .await
            .expect("find workspace_member")
            .expect("membership row");
        assert_eq!(membership.workspace_id, ws_id);
        assert_eq!(membership.user_id, member_user_id);
        exec_err(
            db,
            "INSERT INTO workspace_member (workspace_id, user_id) VALUES (?, ?)",
            vec![u(ws_id), u(Uuid::new_v4())],
        )
        .await;
    }

    async fn seed_system_meta(db: &sea_orm::DatabaseConnection) {
        // Singleton row id=1 enforced by CHECK (ck_system_meta_singleton).
        let meta_at = Utc
            .timestamp_opt(1_767_225_600, 0)
            .single()
            .expect("fixed instant");
        system_meta::ActiveModel {
            id: Set(1),
            cluster_epoch: Set("epoch-2026-01".to_owned()),
            updated_at: Set(meta_at),
        }
        .insert(db)
        .await
        .expect("insert system_meta singleton");
        let meta_row = system_meta::Entity::find_by_id(1)
            .one(db)
            .await
            .expect("find system_meta")
            .expect("meta row");
        assert_eq!(meta_row.cluster_epoch, "epoch-2026-01");
        assert_eq!(meta_row.updated_at, meta_at);
        exec_err(
            db,
            "INSERT INTO system_meta (id, cluster_epoch) VALUES (?, ?)",
            vec![Value::Int(Some(2)), s("epoch-bogus")],
        )
        .await;
        system_meta::ActiveModel {
            id: Set(1),
            cluster_epoch: Set("epoch-2026-02".to_owned()),
            ..Default::default()
        }
        .update(db)
        .await
        .expect("update system_meta singleton");
        let updated_row = system_meta::Entity::find_by_id(1)
            .one(db)
            .await
            .expect("refind system_meta")
            .expect("meta row after update");
        assert_eq!(updated_row.cluster_epoch, "epoch-2026-02");
    }

    async fn seed_route_node_status(
        db: &sea_orm::DatabaseConnection,
        route_id: Uuid,
        node_id: Uuid,
    ) {
        let status_at = Utc
            .timestamp_opt(1_767_225_600, 0)
            .single()
            .expect("fixed instant");
        route_node_status::ActiveModel {
            route_id: Set(route_id),
            node_id: Set(node_id),
            state: Set("synced".to_owned()),
            last_error: Set(String::new()),
            reported_version: Set(42),
            applied_version: Set(42),
            actual_listen_port: Set(None),
            updated_at: Set(status_at),
        }
        .insert(db)
        .await
        .expect("insert route_node_status via entity");
        let status_row = route_node_status::Entity::find_by_id((route_id, node_id))
            .one(db)
            .await
            .expect("find route_node_status")
            .expect("status row");
        assert_eq!(status_row.state, "synced");
        assert_eq!(status_row.applied_version, 42);
        assert_eq!(status_row.updated_at, status_at);
        assert_eq!(status_row.last_error, "");
    }

    #[tokio::test]
    async fn migration_down_drops_all_core_tables() {
        let (db, path) = migrated_db().await;
        Migrator::down(&db, None).await.expect("migration down");
        let names = table_names(&db).await;
        for t in CORE_TABLES {
            assert!(!names.iter().any(|n| n == t), "table {t} still present");
        }
        db.close().await.expect("close db");
        cleanup(&path);
    }
}
