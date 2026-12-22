//! Billing batch tests cover deduplication, conflicts, watermarks,
//! leg split, NIC modes, grant waterfall, take-strict limits,
//! micro-batch queue bounds, TTL prune, lifecycle sweep, hub ingest and HTTP reads.
#![allow(clippy::too_many_lines)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, TimeZone, Utc};
use dashmap::DashMap;
use relvo_panel_core::dto::billing::TrafficRollupQuery;
use relvo_panel_core::dto::enums::BucketType;
use relvo_panel_core::entity::{node, quota_grant, route, traffic_rollup};
use relvo_panel_core::error::ErrorCode;
use relvo_panel_core::migration::Migrator;
use relvo_panel_core::services::billing::queue::QueueConfig;
use relvo_panel_core::services::billing::{
    BillingService, IngestBatch, IngestItem, types::IngestBatch as CoreBatch,
};
use relvo_panel_core::services::lifecycle::LifecycleService;
use relvo_panel_core::services::rollup::{RollupService, buckets::utc_bucket_start};
use relvo_panel_core::state::{AppState, RuleBillingMeta, connect_sqlite};
use relvo_panel_core::traits::{
    AuthAction, AuthResource, AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential,
    PanelEvent, PolicyAuthorizer,
};
use relvo_proto::v1::{LegRole, TrafficBatchReport, TrafficDeltaItem};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter, Statement, Value,
};
use sea_orm_migration::MigratorTrait;
use tokio::sync::broadcast;
use tower::ServiceExt;
use uuid::Uuid;

#[path = "billing/access.rs"]
mod access;
#[path = "billing/gaps.rs"]
mod gaps;
#[path = "billing/periods.rs"]
mod periods;
#[path = "billing/receipt_keys.rs"]
mod receipt_keys;
#[path = "billing/replay.rs"]
mod replay;
#[path = "billing/reporting.rs"]
mod reporting;
#[path = "billing/retention.rs"]
mod retention;
#[path = "billing/retirement.rs"]
mod retirement;
#[path = "billing/shutdown.rs"]
mod shutdown;

const PERIOD: i64 = 1_700_000_000;

fn dt(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().expect("fixed ts")
}
fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}
fn u(v: Uuid) -> Value {
    Value::Uuid(Some(v))
}
fn s(v: &str) -> Value {
    Value::String(Some(v.to_owned()))
}
fn bi(v: i64) -> Value {
    Value::BigInt(Some(v))
}
fn i32v(v: i32) -> Value {
    Value::Int(Some(v))
}
fn bv(v: bool) -> Value {
    Value::Bool(Some(v))
}
fn tv(v: i64) -> Value {
    Value::ChronoDateTimeUtc(Some(dt(v)))
}

async fn exec(db: &DatabaseConnection, sql: &str, vals: Vec<Value>) {
    db.execute_raw(Statement::from_sql_and_values(
        db.get_database_backend(),
        sql,
        vals,
    ))
    .await
    .expect("exec seed");
}

#[derive(Clone)]
struct CaptureBus {
    events: Arc<Mutex<Vec<PanelEvent>>>,
}
#[async_trait::async_trait]
impl EventBus for CaptureBus {
    async fn publish(&self, event: PanelEvent) -> Result<(), relvo_panel_core::ApiError> {
        self.events.lock().expect("lock").push(event);
        Ok(())
    }
    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        broadcast::channel(64).1
    }
}

struct AllowAuthorizer;
#[async_trait::async_trait]
impl PolicyAuthorizer for AllowAuthorizer {
    async fn authorize(
        &self,
        _subject: &AuthSubject,
        _action: AuthAction,
        _resource: AuthResource,
        _owner_id: Option<Uuid>,
    ) -> Result<(), relvo_panel_core::ApiError> {
        Ok(())
    }
}
struct DenyAuthorizer;
#[async_trait::async_trait]
impl PolicyAuthorizer for DenyAuthorizer {
    async fn authorize(
        &self,
        _subject: &AuthSubject,
        _action: AuthAction,
        _resource: AuthResource,
        _owner_id: Option<Uuid>,
    ) -> Result<(), relvo_panel_core::ApiError> {
        Err(relvo_panel_core::ApiError::forbidden("denied"))
    }
}
struct NullExternal;
#[async_trait::async_trait]
impl ExternalAuthenticator for NullExternal {
    async fn authenticate(
        &self,
        _cred: &ExternalCredential,
    ) -> Result<Option<AuthSubject>, relvo_panel_core::ApiError> {
        Ok(None)
    }
}

struct Fixture {
    db: DatabaseConnection,
    svc: BillingService,
    cache: Arc<DashMap<Uuid, RuleBillingMeta>>,
    bus: CaptureBus,
    workspace: Uuid,
    policy: Uuid,
    group: Uuid,
    node: Uuid,
    route: Uuid,
    // Drop the service and its pool handles before removing SQLite's files.
    sqlite: Option<SqliteFiles>,
}

/// Keep ownership across pool reopens. SQLite can leave a WAL, shared memory
/// and a rollback journal alongside the database, including on test failure.
struct SqliteFiles(PathBuf);

impl SqliteFiles {
    fn create() -> Self {
        let dir = std::env::temp_dir().join(format!("relvo-billing-{}", Uuid::new_v4()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&dir)
            .expect("private billing test directory");
        Self(dir)
    }

    fn url(&self) -> String {
        format!("sqlite://{}", self.0.join("billing.db").display())
    }
}

impl Drop for SqliteFiles {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0)
            && !std::thread::panicking()
        {
            panic!("cannot remove billing fixture: {error}");
        }
    }
}

async fn migrated_db() -> (DatabaseConnection, SqliteFiles) {
    let files = SqliteFiles::create();
    let db = connect_sqlite(&files.url()).await.expect("connect");
    Migrator::up(&db, None).await.expect("migrate");
    (db, files)
}

#[tokio::test]
async fn sqlite_fixture_removes_database_and_sidecars() {
    let (db, files) = migrated_db().await;
    let root = files.0.clone();
    assert!(root.join("billing.db").is_file());
    db.close().await.unwrap();
    for suffix in ["-wal", "-shm", "-journal"] {
        std::fs::write(root.join(format!("billing.db{suffix}")), b"test").unwrap();
    }
    drop(files);
    assert!(!root.try_exists().unwrap());
}

async fn seed_base(
    db: &DatabaseConnection,
    ws: Uuid,
    policy: Uuid,
    group: Uuid,
    node: Uuid,
    route: Uuid,
) {
    exec(
        db,
        "INSERT INTO workspace (id, kind, name, status) VALUES ($1, $2, $3, $4)",
        vec![u(ws), s("personal"), s("ws"), s("active")],
    )
    .await;
    exec(db, "INSERT INTO quota_policy (id, name, traffic_limit_bytes, max_rules, max_ports, allowed_ingress_group_ids, allowed_egress_group_ids, allow_direct, allow_udp, reset_cycle, cutoff_mode) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        vec![u(policy), s("p"), bi(0), i32v(10), i32v(10), serde_json::json!([]).into(), serde_json::json!([]).into(), bv(true), bv(true), s("none"), s("hard_cut")]).await;
    exec(db, "INSERT INTO node_group (id, name, role, billing_direction, multiplier_mode, multiplier_bps, overhead_factor_bps, allow_private_targets) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        vec![u(group), s("g"), s("ingress"), s("both_sum"), s("ingress_only"), i32v(10_000), i32v(10_000), bv(false)]).await;
    exec(db, "INSERT INTO node (id, origin, name, status, port_pool_spec, reserved_ports, listen_ips, public_addrs, tunnel_endpoint, ed25519_pubkey, billing_reset_day, billing_timezone, node_billing_direction, over_limit_action, min_retained_seq_id, config_version) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        vec![u(node), s("local"), s("n1"), s("online"), s(""), s(""), serde_json::json!([]).into(), serde_json::json!([]).into(), serde_json::Value::Null.into(), s("pk"), i32v(1), s("UTC"), s("nic_bidir_rx_plus_tx"), s("alert"), bi(0), bi(0)]).await;
    exec(db, "INSERT INTO route (id, workspace_id, ingress_group_id, remark, tags, lifecycle_state, protocol, matcher_type, matcher_value, port_map_mode, direction, hops_json, target_pool_json, dns_policy, inbound_proxy_protocol, outbound_proxy_protocol, guard_policy_json, traffic_used_bytes, traffic_reset_cycle) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)",
        vec![u(route), u(ws), u(group), s(""), serde_json::json!([]).into(), s("active"), s("tcp"), s("port"), s("443"), s("one_to_one"), s("forward"), serde_json::json!([]).into(), serde_json::json!([]).into(), s("prefer_v4"), s("off"), s("off"), serde_json::json!({"listen_port_start":443,"listen_port_end":443}).into(), bi(0), s("none")]).await;
    // The seeded node is a member of the seeded ingress group
    // (fail-closed binding: empty member set rejects everyone).
    exec(db, "INSERT INTO node_group_member (group_id, node_id, weight, priority, is_backup) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        vec![u(group), u(node), i32v(1), i32v(1), bv(false)]).await;
}

async fn seed_grant(
    db: &DatabaseConnection,
    gid: Uuid,
    ws: Uuid,
    policy: Uuid,
    total: i64,
    reset: Option<i64>,
    expires: Option<i64>,
) {
    exec(db, "INSERT INTO quota_grant (id, workspace_id, policy_id, total_bytes, used_bytes, reset_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        vec![u(gid), u(ws), u(policy), bi(total), bi(0),
            reset.map_or(Value::ChronoDateTimeUtc(None), tv),
            expires.map_or(Value::ChronoDateTimeUtc(None), tv)]).await;
}

async fn fixture() -> Fixture {
    fixture_with(None, None).await
}

async fn fixture_with(
    config: Option<QueueConfig>,
    event_bus: Option<Arc<dyn EventBus>>,
) -> Fixture {
    let (db, files) = migrated_db().await;
    seed_fixture(db, Some(files), config, event_bus).await
}

async fn fixture_on(db: &DatabaseConnection) -> Fixture {
    seed_fixture(db.clone(), None, None, None).await
}

async fn seed_fixture(
    db: DatabaseConnection,
    sqlite: Option<SqliteFiles>,
    config: Option<QueueConfig>,
    event_bus: Option<Arc<dyn EventBus>>,
) -> Fixture {
    let (ws, policy, group, node, route) = (id(1), id(2), id(3), id(4), id(5));
    seed_base(&db, ws, policy, group, node, route).await;
    let cache = Arc::new(DashMap::new());
    let bus = CaptureBus {
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let bus_dyn: Arc<dyn EventBus> = event_bus.unwrap_or_else(|| Arc::new(bus.clone()));
    let svc = match config {
        Some(cfg) => {
            BillingService::with_parts(db.clone(), cfg, Some(cache.clone()), Some(bus_dyn))
        }
        None => BillingService::with_parts(
            db.clone(),
            QueueConfig::default(),
            Some(cache.clone()),
            Some(bus_dyn),
        ),
    };
    Fixture {
        db,
        sqlite,
        svc,
        cache,
        bus,
        workspace: ws,
        policy,
        group,
        node,
        route,
    }
}

fn item(
    route: Uuid,
    leg: &str,
    raw_in: i64,
    raw_out: i64,
    rx: i64,
    tx: i64,
    diag: i64,
) -> IngestItem {
    IngestItem {
        route_id: route,
        leg_role: leg.to_owned(),
        raw_in_bytes: raw_in,
        raw_out_bytes: raw_out,
        wire_rx_bytes: rx,
        wire_tx_bytes: tx,
        diag_bytes: diag,
        period_hour_unix: PERIOD,
    }
}
fn batch(node: Uuid, seq: i64, items: Vec<IngestItem>) -> IngestBatch {
    IngestBatch {
        node_id: node,
        seq_id: seq,
        reported_at_unix: PERIOD,
        items,
    }
}

async fn route_used(db: &DatabaseConnection, route: Uuid) -> i64 {
    route::Entity::find_by_id(route)
        .one(db)
        .await
        .expect("route")
        .expect("row")
        .traffic_used_bytes
}
async fn route_state(db: &DatabaseConnection, route: Uuid) -> String {
    use sea_orm::ActiveEnum;
    route::Entity::find_by_id(route)
        .one(db)
        .await
        .expect("route")
        .expect("row")
        .lifecycle_state
        .to_value()
}
async fn grant_used(db: &DatabaseConnection, gid: Uuid) -> i64 {
    quota_grant::Entity::find_by_id(gid)
        .one(db)
        .await
        .expect("grant")
        .expect("row")
        .used_bytes
}
async fn update(db: &DatabaseConnection, sql: &str, vals: Vec<Value>) {
    exec(db, sql, vals).await;
}

#[tokio::test]
async fn direct_route_only_accepts_ingress_with_explicit_sample_time() {
    let f = fixture().await;
    for leg in ["relay", "egress", "diag"] {
        let bad = batch(f.node, 1, vec![item(f.route, leg, 0, 0, 1, 1, 0)]);
        let err = f.svc.ingest_and_flush(f.node, bad).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);
    }
    let mut missing = item(f.route, "ingress", 1000, 2000, 100, 300, 7);
    missing.period_hour_unix = 0;
    let bad = batch(f.node, 1, vec![missing]);
    let err = f.svc.ingest_and_flush(f.node, bad).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    let mut current = item(f.route, "ingress", 1000, 2000, 100, 300, 7);
    current.period_hour_unix = Utc::now().timestamp();
    let items = vec![current];
    let ack = f
        .svc
        .ingest_and_flush(f.node, batch(f.node, 1, items))
        .await
        .expect("ack");
    assert_eq!(ack.accepted_items, 1);
    assert_eq!(route_used(&f.db, f.route).await, 3000);
    let svc = RollupService::new(f.db.clone());
    let q = TrafficRollupQuery {
        bucket_type: Some(BucketType::Hour),
        from: None,
        to: None,
    };
    let rows = svc.route_rollups(f.route, &q).await.expect("rollups");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].billed_bytes, 3000);
    assert_eq!(rows[0].raw_in_bytes, 1000);
    assert_eq!(rows[0].raw_out_bytes, 2000);
    assert_eq!(rows[0].wire_bytes, 400);
    let node_rows = svc.node_rollups(f.node, &q).await.expect("node rollups");
    assert_eq!(node_rows.len(), 1);
    assert_eq!(node_rows[0].nic_rx_bytes, 100);
    assert_eq!(node_rows[0].nic_tx_bytes, 300);
    assert_eq!(node_rows[0].counted_quota_bytes, 400);
    // Day + minute route buckets sum the same ingress delta.
    for bucket in [BucketType::Minute, BucketType::Day] {
        let q2 = TrafficRollupQuery {
            bucket_type: Some(bucket),
            from: None,
            to: None,
        };
        let r = svc.route_rollups(f.route, &q2).await.expect("rollups");
        assert_eq!(r[0].billed_bytes, 3000, "{bucket:?}");
    }
    assert!(f.cache.contains_key(&f.route));
}

#[tokio::test]
async fn billing_batch_dedup_conflict_watermark() {
    let f = fixture().await;
    let mk = || batch(f.node, 7, vec![item(f.route, "ingress", 600, 400, 0, 0, 0)]);
    f.svc.ingest_and_flush(f.node, mk()).await.expect("first");
    assert_eq!(route_used(&f.db, f.route).await, 1000);
    f.svc
        .ingest_and_flush(f.node, mk())
        .await
        .expect("replay ack");
    assert_eq!(route_used(&f.db, f.route).await, 1000, "no double count");
    let conflict = f
        .svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 7, vec![item(f.route, "ingress", 1, 0, 0, 0, 0)]),
        )
        .await;
    assert_eq!(conflict.err().map(|e| e.code), Some(ErrorCode::Conflict));
    assert_eq!(route_used(&f.db, f.route).await, 1000);
    // Watermark: seq <= min_retained ack-drops with no insert.
    update(
        &f.db,
        "UPDATE node SET min_retained_seq_id = ? WHERE id = ?",
        vec![bi(10), u(f.node)],
    )
    .await;
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 5, vec![item(f.route, "ingress", 500, 0, 0, 0, 0)]),
        )
        .await
        .expect("watermark ack");
    assert_eq!(route_used(&f.db, f.route).await, 1000);
}

#[tokio::test]
async fn billing_batch_negative_atomic() {
    let f = fixture().await;
    let bad = batch(
        f.node,
        1,
        vec![
            item(f.route, "ingress", 100, 0, 0, 0, 0),
            item(f.route, "ingress", 0, 0, -1, 0, 0),
        ],
    );
    let err = f.svc.ingest_and_flush(f.node, bad).await.expect_err("err");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    let bad_leg = batch(f.node, 2, vec![item(f.route, "sideways", 1, 0, 0, 0, 0)]);
    assert!(f.svc.ingest_and_flush(f.node, bad_leg).await.is_err());
    assert_eq!(route_used(&f.db, f.route).await, 0);
    let count = relvo_panel_core::entity::traffic_delta::Entity::find()
        .filter(relvo_panel_core::entity::traffic_delta::Column::RouteId.eq(f.route))
        .all(&f.db)
        .await
        .expect("deltas")
        .len();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn billing_batch_grant_waterfall() {
    let f = fixture().await;
    let (g_exp, g_month, g_perm) = (id(11), id(12), id(13));
    seed_grant(&f.db, g_perm, f.workspace, f.policy, 1000, None, None).await;
    seed_grant(
        &f.db,
        g_month,
        f.workspace,
        f.policy,
        1000,
        Some(PERIOD + 864_000),
        None,
    )
    .await;
    seed_grant(
        &f.db,
        g_exp,
        f.workspace,
        f.policy,
        300,
        None,
        Some(PERIOD + 100_000),
    )
    .await;
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 1500, 0, 0, 0, 0)]),
        )
        .await
        .expect("ack");
    assert_eq!(grant_used(&f.db, g_exp).await, 300);
    assert_eq!(grant_used(&f.db, g_month).await, 1000);
    assert_eq!(grant_used(&f.db, g_perm).await, 200);
    assert_eq!(route_state(&f.db, f.route).await, "active");
}

#[tokio::test]
async fn ordinary_workspace_alerts_cross_each_threshold_once_even_on_replay() {
    let f = fixture().await;
    seed_grant(&f.db, id(11), f.workspace, f.policy, 100, None, None).await;
    seed_grant(&f.db, id(12), f.workspace, f.policy, 1, None, None).await;
    for (seq, bytes, expected) in [(1, 80, 0), (2, 1, 1), (3, 19, 1), (4, 1, 2)] {
        for _ in 0..2 {
            f.svc
                .ingest_and_flush(
                    f.node,
                    batch(
                        f.node,
                        seq,
                        vec![item(f.route, "ingress", bytes, 0, 0, 0, 0)],
                    ),
                )
                .await
                .expect("ack");
            let seen = f.bus.events.lock().unwrap();
            let messages = seen
                .iter()
                .filter(|event| event.event_type == "workspace_quota_alert")
                .map(|event| {
                    relvo_panel_core::security::notify::alert_event_from_panel(event)
                        .unwrap()
                        .message
                })
                .collect::<Vec<_>>();
            let expected_messages = [80, 100].map(|pct| {
                format!(
                    "workspace_quota_alert\nworkspace_id={} usage={pct}%",
                    f.workspace
                )
            });
            assert_eq!(messages, expected_messages[..expected]);
        }
    }
}

#[tokio::test]
async fn usage_observer_sees_one_committed_change_per_workspace() {
    let f = fixture().await;
    seed_grant(&f.db, id(11), f.workspace, f.policy, 1000, None, None).await;
    seed_grant(&f.db, id(12), f.workspace, f.policy, 2000, None, None).await;
    seed_grant(
        &f.db,
        id(13),
        f.workspace,
        f.policy,
        500,
        None,
        Some(PERIOD - 10),
    )
    .await;
    assert!(f.svc.set_usage_observer(|usage| vec![PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: "usage_observed".to_owned(),
        actor_id: None,
        payload: serde_json::json!({
            "workspace":usage.workspace_id, "total":usage.total_bytes,
            "before":usage.before_bytes, "after":usage.after_bytes, "read_only":usage.has_read_only
        }),
        occurred_at_unix: usage.at_unix,
    }]));
    assert!(!f.svc.set_usage_observer(|_| vec![]));
    // Untrusted manual grant metadata cannot change metering.
    let metadata = serde_json::json!({"read_only": true, "hint":"example"});
    update(
        &f.db,
        "UPDATE quota_grant SET metadata = ? WHERE id = ?",
        vec![metadata.clone().into(), u(id(11))],
    )
    .await;
    for seq in [1, 1, 2] {
        let bytes = if seq == 1 { 1500 } else { 300 };
        f.svc
            .ingest_and_flush(
                f.node,
                batch(
                    f.node,
                    seq,
                    vec![item(f.route, "ingress", bytes, 0, 0, 0, 0)],
                ),
            )
            .await
            .expect("ack");
    }
    // A read-only row is still metered without a registered authority.
    seed_grant(
        &f.db,
        f.policy,
        f.workspace,
        f.policy,
        1000,
        None,
        Some(Utc::now().timestamp() + 86400),
    )
    .await;
    update(
        &f.db,
        "UPDATE quota_grant SET read_only = TRUE, metadata = ? WHERE id = ?",
        vec![metadata.into(), u(f.policy)],
    )
    .await;
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 3, vec![item(f.route, "ingress", 1, 0, 0, 0, 0)]),
        )
        .await
        .expect("ack");
    let events = f.bus.events.lock().expect("lock");
    let changes: Vec<_> = events
        .iter()
        .filter(|e| e.event_type == "usage_observed")
        .collect();
    assert_eq!(changes.len(), 3);
    assert_eq!(changes[2].payload["total"], 4000);
    assert_eq!(changes[2].payload["read_only"], true);
    assert_eq!(
        changes[0].payload,
        serde_json::json!({"workspace":f.workspace,"total":3000,"before":0,"after":1500,"read_only":false})
    );
    assert_eq!(changes[1].payload["before"], 1500);
    assert_eq!(changes[1].payload["after"], 1800);
}

#[tokio::test]
async fn fractional_alert_threshold_waits_for_the_first_whole_byte_above_it() {
    let f = fixture().await;
    seed_grant(&f.db, id(11), f.workspace, f.policy, 100_000, None, None).await;
    update(
        &f.db,
        "UPDATE route SET traffic_limit_bytes = ?, traffic_alert_pct = ? WHERE id = ?",
        vec![bi(7), i32v(80), u(f.route)],
    )
    .await;
    for (seq, bytes, count) in [(1, 5, 0), (2, 1, 1), (3, 1, 1)] {
        f.svc
            .ingest_and_flush(
                f.node,
                batch(
                    f.node,
                    seq,
                    vec![item(f.route, "ingress", bytes, 0, 0, 0, 0)],
                ),
            )
            .await
            .expect("traffic committed");
        let events = f.bus.events.lock().expect("lock");
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event_type == "quota_alert")
                .count(),
            count
        );
    }
}

#[tokio::test]
async fn billing_batch_route_limit_and_alert() {
    let f = fixture().await;
    seed_grant(&f.db, id(11), f.workspace, f.policy, 100_000, None, None).await;
    update(
        &f.db,
        "UPDATE route SET traffic_limit_bytes = ?, traffic_alert_pct = ? WHERE id = ?",
        vec![bi(1000), i32v(80), u(f.route)],
    )
    .await;
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 900, 0, 0, 0, 0)]),
        )
        .await
        .expect("ack1");
    assert_eq!(route_state(&f.db, f.route).await, "active");
    {
        let events = f.bus.events.lock().expect("lock");
        assert!(
            events.iter().any(|e| e.event_type == "quota_alert"),
            "alert event"
        );
    }
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 2, vec![item(f.route, "ingress", 200, 0, 0, 0, 0)]),
        )
        .await
        .expect("ack2");
    assert_eq!(route_state(&f.db, f.route).await, "quota_exceeded");
    let events = f.bus.events.lock().expect("lock");
    let exceeded = events
        .iter()
        .find(|e| e.event_type == "quota_exceeded")
        .expect("exceeded event");
    assert!(exceeded.payload.to_string().contains("hard_cut"));
}

#[tokio::test]
async fn billing_batch_nic_modes_and_override() {
    for (direction, expected) in [
        ("nic_tx_only", 300_i64),
        ("nic_max_rx_tx", 500),
        ("nic_bidir_rx_plus_tx", 800),
    ] {
        let f = fixture().await;
        update(
            &f.db,
            "UPDATE node SET node_billing_direction = ? WHERE id = ?",
            vec![s(direction), u(f.node)],
        )
        .await;
        let mut sample = item(f.route, "ingress", 10, 0, 500, 300, 0);
        sample.period_hour_unix = Utc::now().timestamp();
        f.svc
            .ingest_and_flush(f.node, batch(f.node, 1, vec![sample]))
            .await
            .expect("ack");
        let svc = RollupService::new(f.db.clone());
        let rows = svc
            .node_rollups(f.node, &TrafficRollupQuery::default())
            .await
            .expect("rows");
        assert_eq!(rows.len(), 3);
        for bucket in [BucketType::Minute, BucketType::Hour, BucketType::Day] {
            let row = rows
                .iter()
                .find(|row| row.bucket_type == bucket)
                .expect("all resolutions");
            assert_eq!(
                (row.nic_rx_bytes, row.nic_tx_bytes, row.counted_quota_bytes),
                (500, 300, expected),
                "{direction} {bucket:?}"
            );
        }
    }
    // Route multiplier override replaces group M.
    let f = fixture().await;
    update(
        &f.db,
        "UPDATE route SET multiplier_override_bps = ? WHERE id = ?",
        vec![i32v(20_000), u(f.route)],
    )
    .await;
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 1000, 0, 0, 0, 0)]),
        )
        .await
        .expect("ack");
    assert_eq!(route_used(&f.db, f.route).await, 2000);
    let deltas = relvo_panel_core::entity::traffic_delta::Entity::find()
        .filter(relvo_panel_core::entity::traffic_delta::Column::RouteId.eq(f.route))
        .all(&f.db)
        .await
        .expect("deltas");
    assert_eq!(deltas[0].applied_multiplier_bps, Some(20_000));
    assert_eq!(deltas[0].applied_overhead_bps, Some(10_000));
    assert!(deltas[0].rate_segments.is_none());
}

#[tokio::test]
async fn billing_batch_queue_bound_coalescing() {
    let cfg = QueueConfig {
        global_max_batches: 10,
        per_node_max_batches: 2,
        global_max_items: 100,
        flush_interval: std::time::Duration::from_millis(150),
    };
    let f = fixture_with(Some(cfg), None).await;
    let r1 = f
        .svc
        .enqueue(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await
        .expect("e1");
    let r2 = f
        .svc
        .enqueue(
            f.node,
            batch(f.node, 2, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await
        .expect("e2");
    let shed = f
        .svc
        .enqueue(
            f.node,
            batch(f.node, 3, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await;
    assert_eq!(shed.err().map(|e| e.code), Some(ErrorCode::RateLimited));
    assert_eq!(f.svc.flush_pending().await.expect("flush"), 2);
    assert!(r1.await.expect("r1").is_ok());
    assert!(r2.await.expect("r2").is_ok());
    assert_eq!(route_used(&f.db, f.route).await, 200);
}

#[tokio::test]
async fn billing_batch_ttl_prune() {
    use relvo_panel_core::entity::node_traffic_rollup;
    let f = fixture().await;
    let now = PERIOD + 9 * 86_400;
    let old_reported = now - 8 * 86_400;
    let mut old_item = item(f.route, "ingress", 100, 0, 0, 0, 0);
    old_item.period_hour_unix = old_reported - 3600;
    let old_batch = IngestBatch {
        node_id: f.node,
        seq_id: 3,
        reported_at_unix: old_reported,
        items: vec![old_item],
    };
    f.svc
        .ingest_and_flush(f.node, old_batch)
        .await
        .expect("old ack");
    // Synthetic aged rollups.
    for (bucket, start) in [
        ("minute", now - 8 * 86_400),
        ("hour", now - 91 * 86_400),
        ("day", now - 91 * 86_400),
    ] {
        exec(&f.db, "INSERT INTO traffic_rollup (route_id, bucket_type, bucket_start, raw_in_bytes, raw_out_bytes, wire_bytes, billed_bytes) VALUES (?, ?, ?, ?, ?, ?, ?)",
            vec![u(f.route), s(bucket), tv(start), bi(1), bi(1), bi(2), bi(1)]).await;
        exec(&f.db,"INSERT INTO node_traffic_rollup(node_id,bucket_type,bucket_start,nic_rx_bytes,nic_tx_bytes,counted_quota_bytes) VALUES (?,?,?,1,1,2)",
            vec![u(f.node),s(bucket),tv(start)]).await;
    }
    let report = RollupService::new(f.db.clone())
        .run_ttl_cleanup(dt(now))
        .await
        .expect("prune");
    assert!(report.batches_deleted >= 1 && report.deltas_deleted >= 1);
    assert!(report.node_rollups_deleted >= 2 && report.route_rollups_deleted >= 2);
    let nic = node_traffic_rollup::Entity::find()
        .filter(node_traffic_rollup::Column::NodeId.eq(f.node))
        .all(&f.db)
        .await
        .unwrap();
    assert!(
        nic.iter()
            .any(|row| row.bucket_type == "day" && row.bucket_start == dt(now - 91 * 86_400))
    );
    assert!(nic.iter().all(|row| match row.bucket_type.as_str() {
        "minute" => row.bucket_start >= dt(now - 7 * 86_400),
        "hour" => row.bucket_start >= dt(now - 90 * 86_400),
        "day" => true,
        _ => false,
    }));
    let remaining = traffic_rollup::Entity::find()
        .filter(traffic_rollup::Column::RouteId.eq(f.route))
        .all(&f.db)
        .await
        .expect("rollups");
    assert!(
        remaining
            .iter()
            .all(|r| r.bucket_type == "day" || r.bucket_start >= dt(now - 90 * 86_400)),
        "aged minute/hour pruned: {remaining:?}"
    );
    let node_row = node::Entity::find_by_id(f.node)
        .one(&f.db)
        .await
        .expect("node")
        .expect("row");
    assert!(node_row.min_retained_seq_id >= 3);
    let replay = batch(f.node, 3, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]);
    f.svc
        .ingest_and_flush(f.node, replay)
        .await
        .expect("pruned receipt acknowledged");
    assert_eq!(route_used(&f.db, f.route).await, 100);
}

#[tokio::test]
async fn billing_batch_lifecycle_sweep() {
    let f = fixture().await;
    let now = PERIOD;
    update(
        &f.db,
        "UPDATE route SET expires_at = ? WHERE id = ?",
        vec![tv(now - 10), u(f.route)],
    )
    .await;
    // Second route due for monthly reset.
    let route2 = id(21);
    exec(&f.db, "INSERT INTO route (id, workspace_id, ingress_group_id, remark, tags, lifecycle_state, protocol, matcher_type, matcher_value, port_map_mode, direction, hops_json, target_pool_json, dns_policy, inbound_proxy_protocol, outbound_proxy_protocol, guard_policy_json, traffic_used_bytes, traffic_reset_cycle, traffic_reset_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![u(route2), u(f.workspace), u(f.group), s(""), s("[]"), s("active"), s("tcp"), s("port"), s("443"), s("one_to_one"), s("forward"), s("[]"), s("[]"), s("prefer_v4"), s("off"), s("off"), s(r#"{"listen_port_start":443,"listen_port_end":443}"#), bi(500), s("monthly"), tv(now - 100)]).await;
    // Node fuse: monthly limit 100, day rollup counted 150 in period.
    update(
        &f.db,
        "UPDATE node SET monthly_traffic_limit_bytes = ?, over_limit_action = ? WHERE id = ?",
        vec![bi(100), s("pause"), u(f.node)],
    )
    .await;
    let day_start = utc_bucket_start(now, BucketType::Day)
        .expect("day")
        .timestamp();
    exec(&f.db, "INSERT INTO node_traffic_rollup (node_id, bucket_type, bucket_start, nic_rx_bytes, nic_tx_bytes, counted_quota_bytes) VALUES (?, ?, ?, ?, ?, ?)",
        vec![u(f.node), s("day"), tv(day_start), bi(0), bi(150), bi(150)]).await;
    let report = LifecycleService::with_event_bus(f.db.clone(), Some(Arc::new(f.bus.clone())))
        .run_sweep(dt(now))
        .await
        .expect("sweep");
    assert_eq!(report.routes_expired, 1);
    assert!(
        f.bus
            .events
            .lock()
            .expect("lock")
            .iter()
            .any(|e| e.event_type == "routes_expired" && e.payload["count"] == 1)
    );
    assert_eq!(report.routes_reset, 1);
    assert_eq!(report.nodes_fused, 1);
    assert_eq!(route_state(&f.db, f.route).await, "expired_suspended");
    let r2 = route::Entity::find_by_id(route2)
        .one(&f.db)
        .await
        .expect("r2")
        .expect("row");
    assert_eq!(r2.traffic_used_bytes, 0);
    assert!(r2.traffic_reset_at.expect("reset") > dt(now));
    let node_row = node::Entity::find_by_id(f.node)
        .one(&f.db)
        .await
        .expect("node")
        .expect("row");
    assert_eq!(node_row.status, "paused_quota");
    assert_eq!(node_row.config_version, 1);
}

#[tokio::test]
async fn billing_batch_proto_and_identity() {
    let f = fixture().await;
    let report = TrafficBatchReport {
        node_id: f.node.to_string(),
        seq_id: 1,
        reported_at_unix: PERIOD,
        items: vec![TrafficDeltaItem {
            rule_id: f.route.to_string(),
            user_id: id(99).to_string(),
            leg_role: LegRole::Ingress as i32,
            raw_in: 10,
            raw_out: 20,
            wire_rx: 1,
            wire_tx: 2,
            diag_bytes: 0,
            period_hour_unix: PERIOD,
        }],
    };
    let core = CoreBatch::from_proto(&report).expect("proto");
    assert_eq!(core.items[0].leg_role, "ingress");
    assert_eq!(core.items[0].raw_out_bytes, 20);
    let mismatch = f.svc.ingest(id(77), core).await;
    assert_eq!(mismatch.err().map(|e| e.code), Some(ErrorCode::Forbidden));
    let bad_leg = TrafficBatchReport {
        node_id: f.node.to_string(),
        seq_id: 2,
        reported_at_unix: PERIOD,
        items: vec![TrafficDeltaItem {
            leg_role: 99,
            ..report.items[0].clone()
        }],
    };
    assert!(CoreBatch::from_proto(&bad_leg).is_err());
}

#[tokio::test]
async fn billing_batch_hub_ingest_and_http_read_only() {
    use relvo_panel_core::hub::{TrafficSink, db::DbTrafficSink};

    let f = fixture().await;
    let sink = DbTrafficSink::with_service(Arc::new(f.svc.clone()));
    let state = AppState::new(
        f.db.clone(),
        Arc::new(AllowAuthorizer),
        Arc::new(NullExternal),
        Arc::new(f.bus.clone()),
        "/tmp",
    );
    let subject = AuthSubject {
        user_id: id(42),
        role: "super_admin".to_owned(),
        tenant_id: None,
        scopes: vec![],
        auth_method: "test".to_owned(),
    };
    let router = relvo_panel_core::routes::traffic::router()
        .with_state(state.clone())
        .layer(axum::Extension(subject.clone()));
    let body = serde_json::json!({
        "node_id": f.node, "seq_id": 1, "reported_at_unix": PERIOD,
        "items": [{"route_id": f.route, "leg_role": "ingress", "raw_in_bytes": 100, "raw_out_bytes": 50, "wire_rx_bytes": 1, "wire_tx_bytes": 2, "diag_bytes": 0, "period_hour_unix": PERIOD}]
    });
    let req = Request::builder()
        .method("POST")
        .uri("/traffic/batches")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let mut report = replay::report(&f, 1);
    report.items[0].period_hour_unix = report.reported_at_unix;
    report.items[0].raw_in = 100;
    report.items[0].raw_out = 50;
    let mismatch = sink.ingest(id(77), &report).await.unwrap_err();
    assert_eq!(mismatch.code, ErrorCode::Forbidden);
    for _ in 0..2 {
        let ack = sink
            .ingest(f.node, &report)
            .await
            .expect("committed receipt");
        assert_eq!((ack.seq_id, ack.accepted_items), (1, 1));
    }
    let req = Request::builder()
        .uri(format!(
            "/traffic/routes/{}/rollups?bucket_type=hour",
            f.route
        ))
        .body(Body::empty())
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("resp");
    let get_status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8(bytes.to_vec()).expect("utf8");
    assert_eq!(get_status, StatusCode::OK, "{text}");
    assert!(text.contains("\"billed_bytes\":150"), "{text}");
    // Unauthenticated router fails closed.
    let bare = relvo_panel_core::routes::traffic::router().with_state(state.clone());
    let req = Request::builder()
        .uri(format!("/traffic/routes/{}/rollups", f.route))
        .body(Body::empty())
        .expect("req");
    let resp = bare.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    // Denied authorizer -> 403.
    let deny_state = AppState {
        authorizer: Arc::new(DenyAuthorizer),
        ..state
    };
    let deny_router = relvo_panel_core::routes::traffic::router()
        .with_state(deny_state)
        .layer(axum::Extension(subject));
    let req = Request::builder()
        .uri(format!("/traffic/routes/{}/rollups", f.route))
        .body(Body::empty())
        .expect("req");
    let resp = deny_router.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

struct OwnerRecorder {
    seen: Arc<Mutex<Vec<Option<Uuid>>>>,
}
#[async_trait::async_trait]
impl PolicyAuthorizer for OwnerRecorder {
    async fn authorize(
        &self,
        _subject: &AuthSubject,
        _action: AuthAction,
        _resource: AuthResource,
        owner_id: Option<Uuid>,
    ) -> Result<(), relvo_panel_core::ApiError> {
        self.seen.lock().expect("lock").push(owner_id);
        Ok(())
    }
}

#[tokio::test]
async fn billing_batch_intraflush_dup_unknown_route() {
    let f = fixture().await;
    let unknown = id(999);
    let mk = || batch(f.node, 42, vec![item(unknown, "ingress", 10, 0, 0, 0, 0)]);
    let r1 = f.svc.enqueue(f.node, mk()).await.expect("e1");
    let r2 = f.svc.enqueue(f.node, mk()).await.expect("e2");
    f.svc.flush_pending().await.expect("flush");
    let e1 = r1.await.expect("r1 channel");
    let e2 = r2.await.expect("r2 channel");
    assert!(e1.is_err(), "primary must error: {e1:?}");
    assert!(
        e2.is_err(),
        "deferred duplicate must mirror primary error: {e2:?}"
    );
    let deltas = relvo_panel_core::entity::traffic_delta::Entity::find()
        .filter(relvo_panel_core::entity::traffic_delta::Column::RouteId.eq(unknown))
        .all(&f.db)
        .await
        .expect("deltas");
    assert_eq!(
        deltas,
        [] as [relvo_panel_core::entity::traffic_delta::Model; 0]
    );
    assert_eq!(route_used(&f.db, f.route).await, 0);
}

#[tokio::test]
async fn billing_batch_concurrent_same_seq_single_counting() {
    let f = fixture().await;
    let svc1 = f.svc.clone();
    let svc2 = f.svc.clone();
    let (node, route) = (f.node, f.route);
    let mk = move || batch(node, 9, vec![item(route, "ingress", 700, 300, 0, 0, 0)]);
    let b1 = mk();
    let b2 = mk();
    // Barrier rendezvous makes the two flushes overlap deterministically.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let barrier1 = barrier.clone();
    let h1 = tokio::spawn(async move {
        barrier1.wait().await;
        svc1.ingest_and_flush(node, b1).await
    });
    let barrier2 = barrier.clone();
    let h2 = tokio::spawn(async move {
        barrier2.wait().await;
        svc2.ingest_and_flush(node, b2).await
    });
    let r1 = h1.await.expect("join1");
    let r2 = h2.await.expect("join2");
    assert!(r1.is_ok() && r2.is_ok(), "{r1:?} {r2:?}");
    assert_eq!(route_used(&f.db, f.route).await, 1000, "single counting");
}

#[tokio::test]
async fn billing_batch_paused_limit_cleared_restores() {
    let f = fixture().await;
    update(
        &f.db,
        "UPDATE node SET status = ?, config_version = ? WHERE id = ?",
        vec![s("paused_quota"), bi(5), u(f.node)],
    )
    .await;
    let report = LifecycleService::new(f.db.clone())
        .run_sweep(dt(PERIOD))
        .await
        .expect("sweep");
    assert_eq!(report.nodes_restored, 1);
    let row = node::Entity::find_by_id(f.node)
        .one(&f.db)
        .await
        .expect("node")
        .expect("row");
    assert_eq!(row.status, "online");
    assert_eq!(row.config_version, 6);
}

#[tokio::test]
async fn billing_batch_reactivation_after_reset() {
    let f = fixture().await;
    seed_grant(&f.db, id(11), f.workspace, f.policy, 100_000, None, None).await;
    update(
        &f.db,
        "UPDATE route SET lifecycle_state = ?, traffic_used_bytes = ?, traffic_limit_bytes = ?, traffic_reset_cycle = ?, traffic_reset_at = ? WHERE id = ?",
        vec![s("quota_exceeded"), bi(1500), bi(1000), s("monthly"), tv(PERIOD - 100), u(f.route)],
    )
    .await;
    exec(
        &f.db,
        "INSERT OR IGNORE INTO node_group_member (group_id, node_id, weight, priority, is_backup) VALUES (?, ?, ?, ?, ?)",
        vec![u(f.group), u(f.node), i32v(1), i32v(1), bv(false)],
    )
    .await;
    let bus: Arc<dyn EventBus> = Arc::new(f.bus.clone());
    let report = LifecycleService::with_event_bus(f.db.clone(), Some(bus))
        .run_sweep(dt(PERIOD))
        .await
        .expect("sweep");
    assert_eq!(report.routes_reset, 1);
    assert_eq!(report.routes_reactivated, 1);
    assert_eq!(route_state(&f.db, f.route).await, "active");
    assert_eq!(route_used(&f.db, f.route).await, 0);
    let row = node::Entity::find_by_id(f.node)
        .one(&f.db)
        .await
        .expect("node")
        .expect("row");
    assert_eq!(row.config_version, 1, "member node bumped once");
    let events = f.bus.events.lock().expect("lock");
    assert!(events.iter().any(|e| e.event_type == "route_reactivated"));
}

#[tokio::test]
async fn billing_batch_forged_ingress_rejected() {
    let f = fixture().await;
    let other = id(99);
    exec(
        &f.db,
        "INSERT INTO node (id, origin, name, status, port_pool_spec, reserved_ports, listen_ips, public_addrs, tunnel_endpoint, ed25519_pubkey, billing_reset_day, billing_timezone, node_billing_direction, over_limit_action, min_retained_seq_id, config_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![u(other), s("local"), s("other"), s("online"), s("{}"), s("{}"), s("[]"), s("[]"), s("null"), s("pk"), i32v(1), s("UTC"), s("nic_bidir_rx_plus_tx"), s("alert"), bi(0), bi(0)],
    )
    .await;
    update(
        &f.db,
        "UPDATE route SET pinned_ingress_node_id = ? WHERE id = ?",
        vec![u(other), u(f.route)],
    )
    .await;
    let forged = f
        .svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await;
    assert_eq!(forged.err().map(|e| e.code), Some(ErrorCode::Forbidden));
    assert_eq!(route_used(&f.db, f.route).await, 0);
    // The pinned node itself (reporting as itself) is accepted.
    f.svc
        .ingest_and_flush(
            other,
            batch(other, 1, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await
        .expect("pinned ack");
    assert_eq!(route_used(&f.db, f.route).await, 100);
}

#[tokio::test]
async fn billing_batch_bad_node_config_isolated() {
    let f = fixture().await;
    let bad_node = id(31);
    exec(
        &f.db,
        "INSERT INTO node (id, origin, name, status, port_pool_spec, reserved_ports, listen_ips, public_addrs, tunnel_endpoint, ed25519_pubkey, billing_reset_day, billing_timezone, node_billing_direction, over_limit_action, min_retained_seq_id, config_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![u(bad_node), s("local"), s("bad"), s("online"), s("{}"), s("{}"), s("[]"), s("[]"), s("null"), s("pk"), i32v(1), s("Bogus/Zone"), s("nic_bidir_rx_plus_tx"), s("alert"), bi(0), bi(0)],
    )
    .await;
    let route2 = id(32);
    exec(
        &f.db,
        "INSERT INTO route (id, workspace_id, ingress_group_id, remark, tags, lifecycle_state, protocol, matcher_type, matcher_value, port_map_mode, direction, hops_json, target_pool_json, dns_policy, inbound_proxy_protocol, outbound_proxy_protocol, guard_policy_json, traffic_used_bytes, traffic_reset_cycle) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![u(route2), u(f.workspace), u(f.group), s(""), s("[]"), s("active"), s("tcp"), s("port"), s("443"), s("one_to_one"), s("forward"), s("[]"), s("[]"), s("prefer_v4"), s("off"), s("off"), s(r#"{"listen_port_start":443,"listen_port_end":443}"#), bi(0), s("none")],
    )
    .await;
    let r_good = f
        .svc
        .enqueue(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await
        .expect("enqueue good");
    let r_bad = f
        .svc
        .enqueue(
            bad_node,
            batch(bad_node, 1, vec![item(route2, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await
        .expect("enqueue bad");
    f.svc.flush_pending().await.expect("flush");
    assert!(
        r_good.await.expect("channel").is_ok(),
        "sibling must survive"
    );
    let bad_outcome = r_bad.await.expect("channel");
    assert_eq!(
        bad_outcome.err().map(|e| e.code),
        Some(ErrorCode::ValidationFailed)
    );
    assert_eq!(route_used(&f.db, f.route).await, 100);
    assert_eq!(route_used(&f.db, route2).await, 0);
}

#[tokio::test]
async fn billing_batch_cache_user_preserved_and_sweep_retain() {
    let f = fixture().await;
    f.cache.insert(
        f.route,
        RuleBillingMeta {
            route_id: f.route,
            workspace_id: f.workspace,
            user_id: Some(id(55)),
            applied_multiplier_bps: 10_000,
            applied_overhead_bps: 10_000,
            traffic_limit_bytes: None,
            traffic_reset_cycle: relvo_panel_core::dto::enums::ResetCycle::None,
            traffic_reset_at: None,
        },
    );
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 10, 0, 0, 0, 0)]),
        )
        .await
        .expect("ack");
    let preserved = f.cache.get(&f.route).expect("entry").value().user_id;
    assert_eq!(preserved, Some(id(55)), "05b owner preserved on refresh");
    // Stale entry evicted by sweep retain.
    f.cache.insert(
        id(888),
        RuleBillingMeta {
            route_id: id(888),
            workspace_id: f.workspace,
            user_id: None,
            applied_multiplier_bps: 10_000,
            applied_overhead_bps: 10_000,
            traffic_limit_bytes: None,
            traffic_reset_cycle: relvo_panel_core::dto::enums::ResetCycle::None,
            traffic_reset_at: None,
        },
    );
    LifecycleService::new(f.db.clone())
        .with_rule_cache(f.cache.clone())
        .run_sweep(dt(PERIOD))
        .await
        .expect("sweep");
    assert!(!f.cache.contains_key(&id(888)), "stale evicted");
    assert!(f.cache.contains_key(&f.route), "live retained");
}

#[tokio::test]
async fn billing_batch_http_owner_scoping() {
    let f = fixture().await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = OwnerRecorder { seen: seen.clone() };
    let state = AppState::new(
        f.db.clone(),
        Arc::new(recorder),
        Arc::new(NullExternal),
        Arc::new(f.bus.clone()),
        "/tmp",
    );
    let user = AuthSubject {
        user_id: id(42),
        role: "user".to_owned(),
        tenant_id: None,
        scopes: vec![],
        auth_method: "test".to_owned(),
    };
    let router = relvo_panel_core::routes::traffic::router()
        .with_state(state.clone())
        .layer(axum::Extension(user));
    let req = Request::builder()
        .uri(format!("/traffic/routes/{}/rollups", f.route))
        .body(Body::empty())
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    {
        let seen = seen.lock().expect("lock");
        assert!(
            seen.contains(&Some(f.workspace)),
            "workspace owner: {seen:?}"
        );
        assert!(!seen.contains(&Some(f.route)), "route id must not be owner");
    }
    // Non-operator node rollups denied before authorizer.
    let before = seen.lock().expect("lock").len();
    let req = Request::builder()
        .uri(format!("/traffic/nodes/{}/rollups", f.node))
        .body(Body::empty())
        .expect("req");
    let resp = router.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(seen.lock().expect("lock").len(), before);
    // Operator succeeds with owner None.
    let operator = AuthSubject {
        user_id: id(1),
        role: "super_admin".to_owned(),
        tenant_id: None,
        scopes: vec![],
        auth_method: "test".to_owned(),
    };
    let op_router = relvo_panel_core::routes::traffic::router()
        .with_state(state)
        .layer(axum::Extension(operator));
    let req = Request::builder()
        .uri(format!("/traffic/nodes/{}/rollups", f.node))
        .body(Body::empty())
        .expect("req");
    let resp = op_router.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let seen = seen.lock().expect("lock");
    assert_eq!(
        seen.last(),
        Some(&None),
        "operator authorized with owner None: {seen:?}"
    );
}

#[tokio::test]
async fn billing_batch_expired_quota_route_not_reactivated() {
    let f = fixture().await;
    seed_grant(&f.db, id(11), f.workspace, f.policy, 100_000, None, None).await;
    update(
        &f.db,
        "UPDATE route SET lifecycle_state = ?, traffic_used_bytes = ?, traffic_limit_bytes = ?, traffic_reset_cycle = ?, traffic_reset_at = ?, expires_at = ? WHERE id = ?",
        vec![s("quota_exceeded"), bi(1500), bi(1000), s("monthly"), tv(PERIOD - 100), tv(PERIOD - 10), u(f.route)],
    )
    .await;
    exec(
        &f.db,
        "INSERT OR IGNORE INTO node_group_member (group_id, node_id, weight, priority, is_backup) VALUES (?, ?, ?, ?, ?)",
        vec![u(f.group), u(f.node), i32v(1), i32v(1), bv(false)],
    )
    .await;
    let bus: Arc<dyn EventBus> = Arc::new(f.bus.clone());
    let report = LifecycleService::with_event_bus(f.db.clone(), Some(bus))
        .run_sweep(dt(PERIOD))
        .await
        .expect("sweep");
    assert_eq!(report.routes_reset, 1, "reset still applies");
    assert_eq!(
        report.routes_reactivated, 0,
        "expired route must not reactivate"
    );
    // A quota-only lock would leave a reset rule permanently outside
    // the expiry/renewal lifecycle, with its reserved port stranded.
    assert_eq!(route_state(&f.db, f.route).await, "expired_suspended");
    assert_eq!(report.routes_expired, 1);
    let repeat = LifecycleService::with_event_bus(f.db.clone(), Some(Arc::new(f.bus.clone())))
        .run_sweep(dt(PERIOD + 1))
        .await
        .expect("repeat sweep");
    assert_eq!(
        (
            repeat.routes_reset,
            repeat.routes_expired,
            repeat.routes_reactivated
        ),
        (0, 0, 0)
    );
    let row = node::Entity::find_by_id(f.node)
        .one(&f.db)
        .await
        .expect("node")
        .expect("row");
    assert_eq!(row.config_version, 0, "no node bumps for expired route");
    let events = f.bus.events.lock().expect("lock");
    assert!(!events.iter().any(|e| e.event_type == "route_reactivated"));
    for kind in ["route_expired", "route_counter_reset"] {
        assert_eq!(
            events
                .iter()
                .filter(|e| e.event_type == kind && e.payload["route_id"] == f.route.to_string())
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn billing_batch_scheduled_anchors_fire_only_when_due() {
    let f = fixture().await;
    let scheduled = PERIOD + 86_400;
    update(
        &f.db,
        "UPDATE quota_policy SET reset_cycle = ? WHERE id = ?",
        vec![s("monthly"), u(f.policy)],
    )
    .await;
    update(
        &f.db,
        "UPDATE route SET traffic_reset_cycle = ?, traffic_reset_at = ?, traffic_used_bytes = ? WHERE id = ?",
        vec![s("monthly"), tv(scheduled), bi(500), u(f.route)],
    )
    .await;
    let gid = id(41);
    seed_grant(
        &f.db,
        gid,
        f.workspace,
        f.policy,
        100_000,
        Some(scheduled),
        None,
    )
    .await;
    update(
        &f.db,
        "UPDATE quota_grant SET used_bytes = ? WHERE id = ?",
        vec![bi(400), u(gid)],
    )
    .await;
    // A sweep before the scheduled reset preserves both counters.
    let report = LifecycleService::new(f.db.clone())
        .run_sweep(dt(PERIOD))
        .await
        .expect("sweep1");
    assert_eq!(report.routes_reset, 0, "premature reset");
    assert_eq!(report.grants_reset, 0, "premature reset");
    let route_row = route::Entity::find_by_id(f.route)
        .one(&f.db)
        .await
        .expect("route")
        .expect("row");
    let route_anchor = route_row.traffic_reset_at.expect("route anchor retained");
    assert!(route_anchor > dt(PERIOD), "anchor strictly future");
    assert_eq!(route_row.traffic_used_bytes, 500, "usage untouched");
    let grant_row = quota_grant::Entity::find_by_id(gid)
        .one(&f.db)
        .await
        .expect("grant")
        .expect("row");
    let grant_anchor = grant_row.reset_at.expect("grant anchor retained");
    assert!(grant_anchor > dt(PERIOD), "anchor strictly future");
    assert_eq!(grant_row.used_bytes, 400, "usage untouched");
    // Second sweep at the anchor fires both resets normally.
    let report = LifecycleService::new(f.db.clone())
        .run_sweep(route_anchor)
        .await
        .expect("sweep2");
    assert_eq!(report.routes_reset, 1);
    assert_eq!(report.grants_reset, 1);
    let route_row = route::Entity::find_by_id(f.route)
        .one(&f.db)
        .await
        .expect("route")
        .expect("row");
    assert_eq!(route_row.traffic_used_bytes, 0);
    assert!(route_row.traffic_reset_at.expect("next anchor") > route_anchor);
    let grant_row = quota_grant::Entity::find_by_id(gid)
        .one(&f.db)
        .await
        .expect("grant")
        .expect("row");
    assert_eq!(grant_row.used_bytes, 0);
    assert!(grant_row.reset_at.expect("next anchor") > grant_anchor);
}

#[tokio::test]
async fn billing_batch_all_expired_grants_exhaust_route() {
    let f = fixture().await;
    // Workspace's only grant is already expired at flush time.
    seed_grant(
        &f.db,
        id(51),
        f.workspace,
        f.policy,
        1000,
        None,
        Some(PERIOD - 100),
    )
    .await;
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await
        .expect("ack");
    assert_eq!(
        route_state(&f.db, f.route).await,
        "quota_exceeded",
        "all-expired workspace must transition, not run forever"
    );
    assert_eq!(route_used(&f.db, f.route).await, 100);
    let events = f.bus.events.lock().expect("lock");
    let exceeded = events
        .iter()
        .find(|e| e.event_type == "quota_exceeded")
        .expect("exceeded event");
    assert!(
        exceeded.payload.to_string().contains("hard_cut"),
        "default cutoff semantics: {}",
        exceeded.payload
    );
}

#[tokio::test]
async fn billing_batch_live_grant_not_exhausted_by_expired_sibling() {
    // Regression: workspace has BOTH a live grant (seeded first,
    // so the grant loop visits it before the expired sibling)
    // and an expired grant. The expired sibling must NOT mark
    // the workspace all-expired — order-independent retain.
    let f = fixture().await;
    seed_grant(&f.db, id(52), f.workspace, f.policy, 100_000, None, None).await;
    seed_grant(
        &f.db,
        id(53),
        f.workspace,
        f.policy,
        1000,
        None,
        Some(PERIOD - 100),
    )
    .await;
    f.svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await
        .expect("ack");
    assert_eq!(
        route_state(&f.db, f.route).await,
        "active",
        "live grant present: expired sibling must not exhaust the route"
    );
    assert_eq!(route_used(&f.db, f.route).await, 100);
    let events = f.bus.events.lock().expect("lock");
    assert!(
        !events.iter().any(|e| e.event_type == "quota_exceeded"),
        "no exceeded event expected: {:?}",
        events.iter().map(|e| &e.event_type).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn billing_batch_empty_ingress_members_forbidden() {
    let f = fixture().await;
    // Fail-closed binding: with no ingress members bound, any
    // node's ingress report is Forbidden.
    update(
        &f.db,
        "DELETE FROM node_group_member WHERE group_id = ?",
        vec![u(f.group)],
    )
    .await;
    let forged = f
        .svc
        .ingest_and_flush(
            f.node,
            batch(f.node, 1, vec![item(f.route, "ingress", 100, 0, 0, 0, 0)]),
        )
        .await;
    assert_eq!(forged.err().map(|e| e.code), Some(ErrorCode::Forbidden));
    assert_eq!(route_used(&f.db, f.route).await, 0);
}

#[tokio::test]
async fn reaudit_cycle_usage_is_independent_of_sweep_order() {
    use relvo_panel_core::entity::{grant_usage_period, route_usage_period};
    let mut observed = Vec::new();
    for delayed_old in [true, false] {
        let f = fixture().await;
        let anchor = Utc::now().timestamp() - 5;
        let gid = id(41);
        update(
            &f.db,
            "UPDATE quota_policy SET reset_cycle='monthly' WHERE id=?",
            vec![u(f.policy)],
        )
        .await;
        update(&f.db, "UPDATE route SET traffic_reset_cycle='monthly',traffic_reset_at=?,traffic_limit_bytes=40 WHERE id=?", vec![tv(anchor), u(f.route)]).await;
        seed_grant(&f.db, gid, f.workspace, f.policy, 40, Some(anchor), None).await;
        let samples_at = if delayed_old { anchor - 1 } else { anchor + 1 };
        let mut report = batch(f.node, 1, vec![item(f.route, "ingress", 40, 0, 40, 0, 0)]);
        report.reported_at_unix = samples_at;
        report.items[0].period_hour_unix = samples_at;
        let lifecycle = LifecycleService::new(f.db.clone());
        if delayed_old {
            let sweep = lifecycle.run_sweep(dt(anchor + 2)).await.unwrap();
            assert_eq!((sweep.routes_reset, sweep.grants_reset), (1, 1));
        }
        for _ in 0..2 {
            f.svc
                .ingest_and_flush(f.node, report.clone())
                .await
                .unwrap();
        }
        // If the report arrived before the sweep, its flush already
        // advanced the anchors. Neither order permits another reset.
        let sweep = lifecycle.run_sweep(dt(anchor + 2)).await.unwrap();
        assert_eq!((sweep.routes_reset, sweep.grants_reset), (0, 0));
        let old = if delayed_old { 40 } else { 0 };
        assert_eq!(
            route_usage_period::Entity::find_by_id((f.route, anchor))
                .one(&f.db)
                .await
                .unwrap()
                .unwrap()
                .used_bytes,
            old
        );
        assert_eq!(
            grant_usage_period::Entity::find_by_id((gid, anchor))
                .one(&f.db)
                .await
                .unwrap()
                .unwrap()
                .used_bytes,
            old
        );
        let result = (
            route_used(&f.db, f.route).await,
            grant_used(&f.db, gid).await,
            route_state(&f.db, f.route).await,
        );
        observed.push(result);
    }
    assert_eq!(
        observed,
        vec![
            (0, 0, "active".to_owned()),
            (40, 40, "quota_exceeded".to_owned())
        ]
    );
}
