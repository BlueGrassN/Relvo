//! E2E-21: NIC billing directions (`nic_tx_only`,
//! `nic_bidir_rx_plus_tx` = 2x) + `billing_timezone` period bounds
//! trigger `alert`/`no_new`/`drain`/`pause`; multi-ingress
//! `ROUTE_NODE_STATUS` rows record per-machine conflicts (one
//! scenario over the real hub WS on the spawned panel).
//!
//! Seeding note: SQL fixtures retained — these scenarios need
//! predetermined node UUIDs and direct column arranging
//! (billing timezone/reset day, limits) for service-level
//! asserts; REST node-create server-assigns ids (see the REST
//! coverage map in the W4 follow-up report).
#![allow(clippy::too_many_lines)]
#[path = "common/mod.rs"]
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use relvo_panel_core::entity::node;
use relvo_panel_core::services::billing::BillingService;
use relvo_panel_core::services::billing::queue::QueueConfig;
use relvo_panel_core::services::lifecycle::LifecycleService;
use relvo_panel_core::services::lifecycle::sweep::period_counted_bytes;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    ErrorDetail, ResumeCheck, RouteNodeStatusReport, RuleDeltaOp, rule_delta_op::Op,
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

const PERIOD: i64 = 1_700_000_000;

async fn node_status(db: &sea_orm::DatabaseConnection, id: Uuid) -> String {
    node::Entity::find_by_id(id)
        .one(db)
        .await
        .expect("node row")
        .expect("node exists")
        .status
}

#[tokio::test]
async fn nic_modes_times_four_fuse_actions() {
    let dir = temp_dir("e2e21");
    let db = migrated_db(&dir.path).await;
    let (ws, policy, group, route) = (uid(51), uid(52), uid(53), uid(58));
    seed_workspace(&db, ws).await;
    seed_policy(&db, policy, 10, 100, 0).await;
    seed_group(
        &db,
        group,
        "ingress",
        "both_sum",
        "ingress_only",
        10_000,
        10_000,
    )
    .await;
    seed_route(&db, route, ws, group, None).await;
    seed_grant(&db, uid(59), ws, policy, 1_000_000_000, 0, None, None).await;

    // (node, nic_mode, action, wire_rx, wire_tx) — limit 1000 each.
    let specs: [(Uuid, &str, &str, i64, i64); 4] = [
        (uid(54), "nic_tx_only", "alert", 9000, 1200),
        (uid(55), "nic_bidir_rx_plus_tx", "pause", 600, 600),
        (uid(56), "nic_tx_only", "no_new", 9000, 1200),
        (uid(57), "nic_bidir_rx_plus_tx", "drain", 700, 700),
    ];
    for (node, nic, action, _rx, _tx) in &specs {
        seed_node(
            &db,
            *node,
            &format!("n-{node}"),
            "aabbcc",
            nic,
            action,
            Some(1000),
            "UTC",
            "{}",
            "{}",
        )
        .await;
        seed_member(&db, group, *node).await;
    }

    let bus = CaptureBus::default();
    let bus_dyn: Arc<dyn relvo_panel_core::traits::EventBus> = Arc::new(bus.clone());
    let svc = BillingService::with_parts(
        db.clone(),
        QueueConfig::default(),
        None,
        Some(bus_dyn.clone()),
    );
    for (node, _nic, _action, rx, tx) in &specs {
        svc.ingest_and_flush(
            *node,
            ingest_batch(
                *node,
                1,
                PERIOD,
                vec![ingest_item(route, "ingress", *rx, *tx, *rx, *tx, 0, PERIOD)],
            ),
        )
        .await
        .expect("ingest");
    }
    // Ingest already evaluates the fuse; the sweep re-evaluates with
    // an injected now and must leave the fused state stable.
    let lifecycle = LifecycleService::with_event_bus(db.clone(), Some(bus_dyn));
    let _report = lifecycle.run_sweep(dt(PERIOD)).await.expect("sweep");

    let (alert_n, pause_n, nonew_n, drain_n) = (specs[0].0, specs[1].0, specs[2].0, specs[3].0);
    assert_eq!(
        node_status(&db, alert_n).await,
        "online",
        "alert keeps online"
    );
    assert_eq!(
        node_status(&db, pause_n).await,
        "paused_quota",
        "bidir 2x pause fires (600+600>1000)"
    );
    assert_eq!(
        node_status(&db, nonew_n).await,
        "online",
        "no_new is event-only"
    );
    assert_eq!(
        node_status(&db, drain_n).await,
        "drain",
        "drain status applied"
    );

    let types = bus.types();
    assert!(
        types.iter().any(|t| t == "node_quota_alert"),
        "alert event: {types:?}"
    );
    assert!(
        types.iter().any(|t| t == "node_quota_no_new"),
        "no_new event: {types:?}"
    );
    assert!(
        types.iter().any(|t| t == "node_quota_fused"),
        "fused event: {types:?}"
    );
    drop(svc);
}

#[tokio::test]
async fn billing_timezone_period_bounds_differ() {
    let dir = temp_dir("e2e21tz");
    let db = migrated_db(&dir.path).await;
    // now = 2023-11-15T12:00:00Z; reset_day = 15.
    let now = dt(1_700_049_600);
    let (utc_node, tokyo_node) = (uid(61), uid(62));
    for (node, tz) in [(utc_node, "UTC"), (tokyo_node, "Asia/Tokyo")] {
        seed_node(
            &db,
            node,
            &format!("n-{tz}"),
            "aabbcc",
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            tz,
            "{}",
            "{}",
        )
        .await;
        exec(
            &db,
            "UPDATE node SET billing_reset_day = 15 WHERE id = ?",
            vec![vu(node)],
        )
        .await;
        // Tokyo Nov-15 day bucket (Nov14 15:00Z) and UTC Nov-15 bucket.
        for (bucket_start, counted) in [
            (1_700_049_600 - 21 * 3600, 700),
            (1_700_049_600 - 12 * 3600, 700),
        ] {
            exec(
                &db,
                "INSERT INTO node_traffic_rollup (node_id, bucket_type, bucket_start, nic_rx_bytes, nic_tx_bytes, counted_quota_bytes) VALUES (?, ?, ?, ?, ?, ?)",
                vec![vu(node), vs("day"), sea_orm::Value::ChronoDateTimeUtc(Some(dt(bucket_start))), vbi(0), vbi(0), vbi(counted)],
            )
            .await;
        }
    }
    let utc_row = node::Entity::find_by_id(utc_node)
        .one(&db)
        .await
        .expect("utc node")
        .expect("row");
    let tokyo_row = node::Entity::find_by_id(tokyo_node)
        .one(&db)
        .await
        .expect("tokyo node")
        .expect("row");
    let utc_counted = period_counted_bytes(&db, &utc_row, now)
        .await
        .expect("utc period");
    let tokyo_counted = period_counted_bytes(&db, &tokyo_row, now)
        .await
        .expect("tokyo period");
    // UTC period starts Nov15 00:00Z (only the 2nd bucket counts);
    // Tokyo period starts Nov14 15:00Z (both buckets count).
    assert_eq!(utc_counted, 700);
    assert_eq!(tokyo_counted, 1400);
}

#[tokio::test]
async fn multi_ingress_status_rows_record_conflicts_over_ws() {
    let dir = temp_dir("e2e21ws");
    let dir_path = dir.path.clone();
    let (key_a, pub_a) = node_keypair();
    let (key_b, pub_b) = node_keypair();
    let (ws, policy, group, n_a, n_b, route) =
        (uid(71), uid(72), uid(73), uid(74), uid(75), uid(76));
    {
        let db = migrated_db(&dir_path).await;
        seed_workspace(&db, ws).await;
        seed_policy(&db, policy, 10, 100, 0).await;
        seed_group(
            &db,
            group,
            "ingress",
            "both_sum",
            "ingress_only",
            10_000,
            10_000,
        )
        .await;
        seed_node(
            &db,
            n_a,
            "n-a",
            &pub_a,
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
        seed_node(
            &db,
            n_b,
            "n-b",
            &pub_b,
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
        seed_member(&db, group, n_a).await;
        seed_member(&db, group, n_b).await;
        seed_route(&db, route, ws, group, None).await;
        drop(db);
    }
    let mut panel = Panel::spawn(dir, SECRET, "").await;

    // Node A applies cleanly; node B reports a single-machine
    // AddrInUse conflict. Both rows must coexist per (route,node).
    let mut sessions = Vec::new();
    for (key, node, state, err) in [
        (
            &key_a,
            n_a,
            relvo_proto::v1::SyncState::Applied,
            ErrorDetail {
                code: "ok".into(),
                message: String::new(),
                params: std::collections::HashMap::new(),
            },
        ),
        (
            &key_b,
            n_b,
            relvo_proto::v1::SyncState::Failed,
            ErrorDetail {
                code: "AddrInUse".into(),
                message: "port taken on this machine".into(),
                params: std::collections::HashMap::new(),
            },
        ),
    ] {
        let mut agent = WsAgent::connect(&panel, node, key).await;
        let auth = agent.authenticate(node, key, 0).await;
        assert!(auth.accepted, "auth {node}");
        // An authenticated socket alone does not establish a generation.
        // Bind each report to the version and port the panel actually sent.
        agent
            .send_envelope(&WsAgent::envelope(Payload::ResumeCheck(ResumeCheck {
                protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
                cluster_epoch: auth.cluster_epoch,
                ..Default::default()
            })))
            .await;
        let first = agent.recv_envelope(Duration::from_secs(5)).await;
        let Some(Payload::FullSnapshot(snapshot)) = first.payload else {
            panic!("expected the initial snapshot");
        };
        let rule = snapshot
            .rules
            .iter()
            .find(|r| r.rule_id == route.to_string())
            .expect("assigned ingress");
        assert_eq!(rule.version, snapshot.config_version);
        agent
            .send_envelope(&WsAgent::envelope(Payload::RouteStatusReport(
                RouteNodeStatusReport {
                    node_id: node.to_string(),
                    rule_id: route.to_string(),
                    version: rule.version,
                    sync_state: i32::from(state),
                    actual_listen_port: rule.listen_port_start,
                    error: (state == relvo_proto::v1::SyncState::Failed).then_some(err),
                    reported_at_unix: chrono::Utc::now().timestamp(),
                },
            )))
            .await;
        sessions.push(agent);
    }

    let db = open_db(&dir_path).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let rows = relvo_panel_core::entity::route_node_status::Entity::find()
            .filter(relvo_panel_core::entity::route_node_status::Column::RouteId.eq(route))
            .all(&db)
            .await
            .expect("status rows");
        let a_row = rows.iter().find(|r| r.node_id == n_a);
        let b_row = rows.iter().find(|r| r.node_id == n_b);
        if let (Some(a), Some(b)) = (a_row, b_row)
            && a.state == "synced"
            && b.state == "failed"
        {
            assert!(
                b.last_error.contains("AddrInUse"),
                "conflict recorded: {}",
                b.last_error
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "status rows not persisted: {rows:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(sessions);
    panel.stop().await;
}

#[tokio::test]
async fn no_new_restore_published_on_new_period_and_limit_clear() {
    use sea_orm::{ActiveModelTrait, Set};

    let dir = temp_dir("e2e21-nonew-restore");
    let db = migrated_db(&dir.path).await;
    let (ws, policy, group, node, route) = (uid(61), uid(62), uid(63), uid(64), uid(68));
    seed_workspace(&db, ws).await;
    seed_policy(&db, policy, 10, 100, 0).await;
    seed_group(
        &db,
        group,
        "ingress",
        "both_sum",
        "ingress_only",
        10_000,
        10_000,
    )
    .await;
    seed_route(&db, route, ws, group, None).await;
    seed_grant(&db, uid(69), ws, policy, 1_000_000_000, 0, None, None).await;
    seed_node(
        &db,
        node,
        "n-nonew",
        "aabbcc",
        "nic_tx_only",
        "no_new",
        Some(1000),
        "UTC",
        "{}",
        "{}",
    )
    .await;
    seed_member(&db, group, node).await;

    let restored_count = |bus: &CaptureBus| {
        bus.events
            .lock()
            .expect("bus lock")
            .iter()
            .filter(|e| e.event_type == "node_quota_restored")
            .count()
    };
    let bus = CaptureBus::default();
    let bus_dyn: Arc<dyn relvo_panel_core::traits::EventBus> = Arc::new(bus.clone());
    let svc = BillingService::with_parts(
        db.clone(),
        QueueConfig::default(),
        None,
        Some(bus_dyn.clone()),
    );
    // Ingest evaluates live node limits in the panel's current billing period.
    let period = chrono::Utc::now().timestamp();
    // Over the limit: ingest evaluates the fuse -> no_new, no restore.
    svc.ingest_and_flush(
        node,
        ingest_batch(
            node,
            1,
            period,
            vec![ingest_item(route, "ingress", 0, 1200, 0, 1200, 0, period)],
        ),
    )
    .await
    .expect("ingest over limit");
    let types = bus.types();
    assert!(
        types.iter().any(|t| t == "node_quota_no_new"),
        "no_new event expected: {types:?}"
    );
    assert_eq!(restored_count(&bus), 0, "no restore while over limit");

    // After 40 days the rollup is outside the current monthly period.
    // The sweep must publish the restore the hub pump consumes.
    let lifecycle = LifecycleService::with_event_bus(db.clone(), Some(bus_dyn.clone()));
    lifecycle
        .run_sweep(dt(period + 40 * 86_400))
        .await
        .expect("sweep under limit");
    assert!(
        restored_count(&bus) > 0,
        "restore must be published when counted traffic falls under the limit: {:?}",
        bus.types()
    );
    let restored_after_period = restored_count(&bus);

    // Limit cleared entirely: the node is still selected
    // (over_limit_action = no_new) and the restore fires again
    // rather than the node falling out of the sweep.
    let row = node::Entity::find_by_id(node)
        .one(&db)
        .await
        .expect("node row")
        .expect("node exists");
    let mut active: node::ActiveModel = row.into();
    active.monthly_traffic_limit_bytes = Set(None);
    active.update(&db).await.expect("clear limit");
    lifecycle
        .run_sweep(dt(period + 40 * 86_400))
        .await
        .expect("sweep after limit clear");
    assert!(
        restored_count(&bus) > restored_after_period,
        "limit-cleared no_new node must still be swept and restored: {:?}",
        bus.types()
    );
    drop(svc);
}

#[tokio::test]
async fn serve_pump_pushes_route_created_after_agent_connect() {
    // Boot-level pump regression (serve wiring): with the pump
    // running in the spawned panel, a route created over REST
    // after the agent's baseline resume is pushed over the SAME
    // WebSocket without reconnecting. Without `start_pump` in
    // `run_serve` this recv times out.
    let dir = temp_dir("e2e-pump-boot");
    let (key, pubhex) = node_keypair();
    let (ws, policy, group, node) = (uid(81), uid(82), uid(83), uid(84));
    {
        let db = migrated_db(&dir.path).await;
        seed_workspace(&db, ws).await;
        seed_policy(&db, policy, 10, 100, 0).await;
        seed_group(
            &db,
            group,
            "ingress",
            "both_sum",
            "ingress_only",
            10_000,
            10_000,
        )
        .await;
        seed_node(
            &db,
            node,
            "pump-node",
            &pubhex,
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "18000-18999",
            "18080",
        )
        .await;
        seed_member(&db, group, node).await;
        drop(db);
    }
    let mut panel = Panel::spawn(dir, SECRET, "").await;
    let auth = panel.login().await;

    // Agent connects and takes its baseline (empty) snapshot.
    let mut agent = WsAgent::connect(&panel, node, &key).await;
    let auth_result = agent.authenticate(node, &key, 0).await;
    assert!(auth_result.accepted, "auth accepted");
    agent
        .send_envelope(&WsAgent::envelope(Payload::ResumeCheck(ResumeCheck {
            cluster_epoch: auth_result.cluster_epoch.clone(),
            config_version: 0,
            snapshot_hash: vec![],
            crl_version: 0,
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
        })))
        .await;
    let baseline = agent.recv_envelope(Duration::from_secs(5)).await;
    match baseline.payload {
        Some(Payload::FullSnapshot(_)) => {}
        other => panic!("expected baseline FullSnapshot, got {other:?}"),
    }

    // Every new control session receives the authenticated CRL, including v0.
    let crl = agent.recv_envelope(Duration::from_secs(5)).await;
    assert!(matches!(crl.payload, Some(Payload::CrlUpdate(update)) if update.crl_version == 0));

    // Route created over REST while the agent stays connected.
    let (status, value) = rest_post_authed(
        &panel,
        &auth,
        "/api/v1/routes",
        serde_json::json!({
            "workspace_id": ws,
            "ingress_group_id": group,
            "protocol": "tcp",
            "matcher_type": "port",
            "matcher_value": "18090",
            "targets": [{"host": "origin.example", "port": 443}]
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{value}");
    let created_id = envelope_data(&value)["id"]
        .as_str()
        .expect("created route id")
        .to_owned();

    // Pump debounce -> push on the same socket.
    let pushed = agent.recv_envelope(Duration::from_secs(5)).await;
    match pushed.payload {
        Some(Payload::FullSnapshot(full)) => {
            assert!(
                full.rules.iter().any(|r| r.rule_id == created_id),
                "pump push must carry new rule {created_id}: {:?}",
                full.rules.iter().map(|r| &r.rule_id).collect::<Vec<_>>()
            );
        }
        Some(Payload::SignedDeltaBatch(batch)) => {
            assert!(
                batch.ops.iter().any(|op| {
                    matches!(&op.op, Some(Op::Rule(rule)) if rule.rule_id == created_id)
                }),
                "pump delta must upsert new rule {created_id}: {:?}",
                batch
                    .ops
                    .iter()
                    .filter_map(RuleDeltaOp::rule_id)
                    .collect::<Vec<_>>()
            );
        }
        other => panic!("expected pump snapshot push, got {other:?}"),
    }
    drop(agent);
    panel.stop().await;
}

#[path = "node_quota_status/changes.rs"]
mod changes;
