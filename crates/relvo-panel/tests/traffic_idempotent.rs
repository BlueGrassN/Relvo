//! E2E-18: 100x duplicate `(node_id, seq_id)` idempotence,
//! `leg_role` zero double-charge with independent per-node NIC
//! rollups, negative-increment rejection, tiered TTL cleanup.
//! One scenario additionally drives the real panel binary over
//! the agent WS hub (real loopback socket, real proto envelopes).
//!
//! Seeding note: SQL fixtures retained — fixed node/route UUIDs
//! are shared across the service-level and WS scenarios;
//! REST node-create server-assigns ids (see the REST coverage
//! map in the W4 follow-up report).
#![allow(clippy::too_many_lines)]
#[path = "common/mod.rs"]
mod common;

use std::time::Duration;

use common::*;
use relvo_panel_core::dto::billing::{NodeTrafficRollupResponse, TrafficRollupResponse};
use relvo_panel_core::dto::envelope::PageResponse;
use relvo_panel_core::error::ErrorCode;
use relvo_panel_core::services::billing::BillingService;
use relvo_panel_core::services::rollup::RollupService;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{TrafficBatchReport, TrafficDeltaItem};
use uuid::Uuid;

const PERIOD: i64 = 1_700_000_000;
const WS: u128 = 1;
const POLICY: u128 = 2;
const GROUP: u128 = 3;
const N_IN: u128 = 4;
const N_RELAY: u128 = 5;
const N_EGRESS: u128 = 6;
const ROUTE: u128 = 7;
const GRANT: u128 = 8;
const RELAY_GROUP: u128 = 9;
const EGRESS_GROUP: u128 = 10;

async fn seed_world(dir: &TempDir) -> (sea_orm::DatabaseConnection, Uuid, Uuid, Uuid, Uuid) {
    let db = migrated_db(&dir.path).await;
    let (ws, policy, group) = (uid(WS), uid(POLICY), uid(GROUP));
    let (n_in, n_relay, n_egress, route) = (uid(N_IN), uid(N_RELAY), uid(N_EGRESS), uid(ROUTE));
    let (relay_group, egress_group) = (uid(RELAY_GROUP), uid(EGRESS_GROUP));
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
    // Eligible leg groups for the seeded hops below (flush derives
    // per-leg factors and rejects hops with no eligible group;
    // ingress_only/10000 keeps prior billing expectations).
    seed_group(
        &db,
        relay_group,
        "relay",
        "both_sum",
        "ingress_only",
        10_000,
        10_000,
    )
    .await;
    seed_group(
        &db,
        egress_group,
        "egress",
        "both_sum",
        "ingress_only",
        10_000,
        10_000,
    )
    .await;
    for (node, name) in [(n_in, "n-in"), (n_relay, "n-relay"), (n_egress, "n-egress")] {
        seed_node(
            &db,
            node,
            name,
            "aabbcc",
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
    }
    seed_member(&db, group, n_in).await;
    seed_member(&db, relay_group, n_relay).await;
    seed_member(&db, egress_group, n_egress).await;
    seed_grant(&db, uid(GRANT), ws, policy, 100_000_000, 0, None, None).await;
    seed_route(&db, route, ws, group, None).await;
    // Record relay/egress hop binding so their legs are accepted.
    exec(
        &db,
        "UPDATE route SET hops_json = ? WHERE id = ?",
        vec![
            vs(&format!(
                "[{{\"hop_index\":0,\"node_id\":\"{n_relay}\",\"scheme\":\"tls\",\"endpoint\":\"relay.example:9000\"}},{{\"hop_index\":1,\"node_id\":\"{n_egress}\",\"scheme\":\"tls\",\"endpoint\":\"egress.example:9000\"}}]"
            )),
            vu(route),
        ],
    )
    .await;
    (db, ws, group, n_in, route)
}

async fn route_used(db: &sea_orm::DatabaseConnection, route: Uuid) -> i64 {
    query_i64(
        db,
        "SELECT traffic_used_bytes AS v FROM route WHERE id = ?",
        vec![vu(route)],
    )
    .await
}

#[tokio::test]
async fn hundredfold_dup_and_leg_role_zero_double_charge() {
    let dir = temp_dir("e2e18");
    let (db, _ws, _g, n_in, route) = seed_world(&dir).await;
    let (n_relay, n_egress) = (uid(N_RELAY), uid(N_EGRESS));
    let svc = BillingService::new(db.clone());

    // 100x identical (node, seq) replay: acked every time, counted once.
    let batch = |node: Uuid, leg: &str, rx: i64, tx: i64| {
        ingest_batch(
            node,
            1,
            PERIOD,
            vec![ingest_item(route, leg, 1000, 500, rx, tx, 0, PERIOD)],
        )
    };
    for _ in 0..100 {
        let ack = svc
            .ingest_and_flush(n_in, batch(n_in, "ingress", 800, 700))
            .await
            .expect("dup ingress ack");
        assert_eq!(ack.seq_id, 1);
    }
    assert_eq!(route_used(&db, route).await, 1500, "100x dup counted once");

    // Relay + egress report the same route under their own legs.
    svc.ingest_and_flush(n_relay, batch(n_relay, "relay", 900, 950))
        .await
        .expect("relay ack");
    svc.ingest_and_flush(n_egress, batch(n_egress, "egress", 1000, 1100))
        .await
        .expect("egress ack");
    assert_eq!(
        route_used(&db, route).await,
        1500,
        "leg_role zero double-charge: only ingress bills"
    );

    // Per-node NIC rollups accumulate independently (bidir rx+tx).
    for (node, expected) in [(n_in, 1500_i64), (n_relay, 1850), (n_egress, 2100)] {
        let counted = query_i64(
            &db,
            "SELECT COALESCE(SUM(counted_quota_bytes),0) AS v FROM node_traffic_rollup WHERE node_id = ? AND bucket_type = 'day'",
            vec![vu(node)],
        )
        .await;
        assert_eq!(counted, expected, "node rollup for {node}");
    }
    // Exactly one stored batch per (node, seq).
    let batches = query_i64(&db, "SELECT COUNT(*) AS v FROM traffic_batch", vec![]).await;
    assert_eq!(batches, 3);
    drop(svc);
}

#[tokio::test]
async fn negative_increment_rejected_and_ttl_cleanup() {
    let dir = temp_dir("e2e18ttl");
    let (db, _ws, _g, n_in, route) = seed_world(&dir).await;
    let svc = BillingService::new(db.clone());

    let bad = ingest_batch(
        n_in,
        9,
        PERIOD,
        vec![ingest_item(route, "ingress", -5, 0, 0, 0, 0, PERIOD)],
    );
    let err = svc
        .ingest_and_flush(n_in, bad)
        .await
        .expect_err("negative increment must reject whole batch");
    assert_eq!(err.code, ErrorCode::ValidationFailed);

    // One good old batch, then TTL cleanup 8 days later (injected now).
    svc.ingest_and_flush(
        n_in,
        ingest_batch(
            n_in,
            1,
            PERIOD,
            vec![ingest_item(route, "ingress", 100, 0, 60, 40, 0, PERIOD)],
        ),
    )
    .await
    .expect("old batch ack");
    assert_eq!(route_used(&db, route).await, 100);
    let rollup = RollupService::new(db.clone());
    let report = rollup
        .run_ttl_cleanup(dt(PERIOD + 8 * 86_400))
        .await
        .expect("ttl cleanup");
    assert!(report.deltas_deleted >= 1, "deltas pruned: {report:?}");
    assert!(report.batches_deleted >= 1, "batches pruned: {report:?}");
    assert!(
        report.watermarks_advanced >= 1,
        "watermark advanced: {report:?}"
    );
    // Replay at/below the watermark is ack-dropped, never re-counted.
    let _ack = svc
        .ingest_and_flush(
            n_in,
            ingest_batch(
                n_in,
                1,
                PERIOD,
                vec![ingest_item(route, "ingress", 100, 0, 60, 40, 0, PERIOD)],
            ),
        )
        .await
        .expect("watermark replay ack-dropped");
    assert_eq!(route_used(&db, route).await, 100, "no re-count after prune");
    drop(svc);
}

#[tokio::test]
async fn ws_hub_traffic_ack_idempotent_over_real_socket() {
    let dir = temp_dir("e2e18ws");
    let dir_path = dir.path.clone();
    let (key_in, pub_in) = node_keypair();
    let (db, _ws, _g, n_in, route) = {
        let db = migrated_db(&dir_path).await;
        let (ws, policy, group) = (uid(WS), uid(POLICY), uid(GROUP));
        let (n_in, n_relay, n_egress, route) = (uid(N_IN), uid(N_RELAY), uid(N_EGRESS), uid(ROUTE));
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
        // The sole seeded hop (n_relay) is the LAST hop, so its
        // eligible leg group must be egress/hybrid (a relay-role
        // group would still reject); ingress_only/10000 keeps
        // prior billing expectations unchanged.
        seed_group(
            &db,
            uid(EGRESS_GROUP),
            "egress",
            "both_sum",
            "ingress_only",
            10_000,
            10_000,
        )
        .await;
        seed_node(
            &db,
            n_in,
            "n-in",
            &pub_in,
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
            n_relay,
            "n-relay",
            "aabbcc",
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
            n_egress,
            "n-egress",
            "aabbcc",
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
        seed_member(&db, group, n_in).await;
        seed_member(&db, uid(EGRESS_GROUP), n_relay).await;
        seed_grant(&db, uid(GRANT), ws, policy, 100_000_000, 0, None, None).await;
        seed_route(&db, route, ws, group, None).await;
        exec(
            &db,
            "UPDATE route SET hops_json = ? WHERE id = ?",
            vec![
                vs(&format!(
                    "[{{\"hop_index\":0,\"node_id\":\"{n_relay}\",\"scheme\":\"tls\",\"endpoint\":\"relay.example:9000\"}}]"
                )),
                vu(route),
            ],
        )
        .await;
        (db, ws, group, n_in, route)
    };
    drop(db);
    let mut panel = Panel::spawn(dir, SECRET, "").await;

    let mut agent = WsAgent::connect(&panel, n_in, &key_in).await;
    let auth = agent.authenticate(n_in, &key_in, 0).await;
    assert!(auth.accepted, "ws auth: {}", auth.reason);

    // A previously compacted WAL can have two slices for the same rule, leg,
    // node and seq. Use recent UTC hours so the live retention job is irrelevant.
    let latest = chrono::Utc::now().timestamp().div_euclid(3600) * 3600;
    let earlier = latest - 3600;
    let delta = |ts, rx, tx, wire_rx, wire_tx| TrafficDeltaItem {
        rule_id: route.to_string(),
        leg_role: i32::from(relvo_proto::v1::LegRole::Ingress),
        user_id: String::new(),
        raw_in: rx,
        raw_out: tx,
        wire_rx,
        wire_tx,
        diag_bytes: 0,
        period_hour_unix: ts,
    };
    let mut report = TrafficBatchReport {
        node_id: n_in.to_string(),
        seq_id: 41,
        reported_at_unix: latest,
        items: vec![
            delta(earlier, 1000, 500, 800, 700),
            delta(latest, 25, 75, 40, 80),
        ],
    };
    for _ in 0..3 {
        agent
            .send_envelope(&WsAgent::envelope(Payload::TrafficBatchReport(
                report.clone(),
            )))
            .await;
        let reply = agent.recv_envelope(Duration::from_secs(5)).await;
        match reply.payload {
            Some(Payload::TrafficBatchAck(ack)) => {
                assert_eq!(ack.seq_id, 41);
                assert_eq!(ack.accepted_items, 2);
            }
            other => panic!("expected TrafficBatchAck, got {other:?}"),
        }
        report.items.reverse(); // same distribution, different wire ordering
    }

    // Browser credentials, even for the administrator, cannot submit
    // counters. Only the authenticated control session above can write them.
    let operator = panel.login().await;
    let (status, error) = rest_post_authed(
        &panel,
        &operator,
        "/api/v1/traffic/batches",
        serde_json::json!({
            "node_id": n_in, "seq_id": 42, "reported_at_unix": latest, "items":[{
                "route_id": route, "leg_role": "ingress", "raw_in_bytes": 999,
                "raw_out_bytes": 0, "wire_rx_bytes": 999, "wire_tx_bytes": 0,
                "diag_bytes": 0, "period_hour_unix": latest,
            }]
        }),
    )
    .await;
    // The asset catch-all only accepts GET. The outer API error layer
    // wraps its method rejection, and GET itself must return JSON.
    assert_eq!(status, reqwest::StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(error["code"], "BAD_REQUEST");
    assert!(error["request_id"].is_string());
    assert!(error["details"].is_object());
    let (status, error) = rest_get_authed(&panel, &operator, "/api/v1/traffic/batches").await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(error["code"], "NOT_FOUND");
    let (status, body) = rest_get_authed(
        &panel,
        &operator,
        &format!("/api/v1/traffic/routes/{route}/rollups?bucket_type=hour"),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let route_rows: PageResponse<TrafficRollupResponse> =
        serde_json::from_value(envelope_data(&body)).unwrap();
    assert_eq!(route_rows.total, 2);
    assert_eq!(
        route_rows
            .items
            .iter()
            .map(|r| (
                r.bucket_start.timestamp(),
                r.raw_in_bytes,
                r.raw_out_bytes,
                r.billed_bytes
            ))
            .collect::<Vec<_>>(),
        [(earlier, 1000, 500, 1500), (latest, 25, 75, 100)]
    );

    let (status, body) = rest_get_authed(
        &panel,
        &operator,
        &format!("/api/v1/traffic/nodes/{n_in}/rollups?bucket_type=hour"),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let node_rows: PageResponse<NodeTrafficRollupResponse> =
        serde_json::from_value(envelope_data(&body)).unwrap();
    assert_eq!(node_rows.total, 2);
    assert_eq!(
        node_rows
            .items
            .iter()
            .map(|r| (
                r.bucket_start.timestamp(),
                r.nic_rx_bytes,
                r.nic_tx_bytes,
                r.counted_quota_bytes
            ))
            .collect::<Vec<_>>(),
        [(earlier, 800, 700, 1500), (latest, 40, 80, 120)]
    );
    drop(agent);
    panel.stop().await;

    let db = open_db(&dir_path).await;
    let batches = query_i64(
        &db,
        "SELECT COUNT(*) AS v FROM traffic_batch WHERE node_id = ? AND seq_id = 41",
        vec![vu(n_in)],
    )
    .await;
    assert_eq!(batches, 1, "ws replay stored once");
    assert_eq!(route_used(&db, route).await, 1600);
    let grant = query_i64(
        &db,
        "SELECT used_bytes AS v FROM quota_grant WHERE id = ?",
        vec![vu(uid(GRANT))],
    )
    .await;
    assert_eq!(grant, 1600, "retransmission must not debit the grant again");
}
