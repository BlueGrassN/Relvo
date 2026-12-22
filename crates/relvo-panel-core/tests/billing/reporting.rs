//! Feedback rides a post-commit ACK. It never substitutes for alerts or
//! quota enforcement, and must be safe with per-delta billing.
use super::*;
use relvo_panel_core::hub::{TrafficSink, db::DbTrafficSink};

#[tokio::test]
async fn route_feedback_crosses_the_wire_without_alerts_or_replay_billing() {
    let f = fixture().await;
    let sink = DbTrafficSink::with_service(Arc::new(f.svc.clone()));
    let report = |seq_id, raw_in| TrafficBatchReport {
        node_id: f.node.to_string(),
        seq_id,
        reported_at_unix: PERIOD,
        items: vec![TrafficDeltaItem {
            rule_id: f.route.to_string(),
            leg_role: i32::from(LegRole::Ingress),
            period_hour_unix: PERIOD,
            raw_in,
            ..Default::default()
        }],
    };
    let unlimited = sink.ingest(f.node, &report(1, 1)).await.unwrap();
    assert_eq!(unlimited.accelerated_rule_ids, [] as [String; 0]);
    assert!(!unlimited.quota_near_limit);
    update(
        &f.db,
        "UPDATE route SET traffic_limit_bytes = 1001 WHERE id = ?",
        vec![u(f.route)],
    )
    .await;
    let far = sink.ingest(f.node, &report(2, 100)).await.unwrap();
    assert_eq!(far.remaining_bytes, Some(900));
    assert_eq!(far.accelerated_rule_ids, [f.route.to_string()]);
    assert!(!far.quota_near_limit);
    let near = sink.ingest(f.node, &report(3, 300)).await.unwrap();
    assert_eq!(near.remaining_bytes, Some(600));
    assert_eq!(near.accelerated_rule_ids, [f.route.to_string()]);
    assert!(near.quota_near_limit);
    assert_eq!(route_used(&f.db, f.route).await, 401);
    let replay = sink.ingest(f.node, &report(3, 300)).await.unwrap();
    assert_eq!(replay.remaining_bytes, None);
    assert_eq!(replay.accelerated_rule_ids, [] as [String; 0]);
    assert!(!replay.quota_near_limit);
    assert_eq!(route_used(&f.db, f.route).await, 401);
    assert!(f.bus.events.lock().unwrap().is_empty());
    let full = sink.ingest(f.node, &report(4, 600)).await.unwrap();
    assert_eq!(full.accelerated_rule_ids, [] as [String; 0]);
    assert_eq!(route_state(&f.db, f.route).await, "quota_exceeded");
}

#[tokio::test]
async fn shared_quota_hints_use_final_waterfall_and_only_each_reporters_rules() {
    let f = fixture().await;
    let other = id(42);
    let sibling = id(43);
    retirement::extra_node(&f, other).await;
    retirement::other_route(&f, sibling).await;
    seed_grant(
        &f.db,
        id(50),
        f.workspace,
        f.policy,
        30,
        None,
        Some(PERIOD + 60),
    )
    .await;
    seed_grant(&f.db, id(51), f.workspace, f.policy, 210, None, None).await;
    seed_grant(
        &f.db,
        id(52),
        f.workspace,
        f.policy,
        1_000,
        None,
        Some(PERIOD - 60),
    )
    .await;
    let mut pending = Vec::new();
    for (node, route) in [(f.node, f.route), (other, sibling)] {
        let report = batch(node, 1, vec![item(route, "ingress", 30, 10, 0, 0, 0)]);
        let rx = f.svc.enqueue(node, report).await.unwrap();
        pending.push((route, rx));
    }
    assert_eq!(f.svc.flush_pending().await.unwrap(), 2);
    for (route, rx) in pending {
        let ack = rx.await.unwrap().unwrap();
        assert_eq!(ack.accelerated_rule_ids, [route]);
        assert!(ack.quota_near_limit);
    }
    assert_eq!(grant_used(&f.db, id(50)).await, 30);
    assert_eq!(grant_used(&f.db, id(51)).await, 50);
    assert_eq!(grant_used(&f.db, id(52)).await, 0);
    assert!(f.bus.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn no_acceleration_if_splitting_could_change_a_bill() {
    let f = fixture().await;
    seed_grant(&f.db, id(90), f.workspace, f.policy, 10_000, None, None).await;
    for (seq, direction, multiplier, overhead, nic, eligible) in [
        (1, "max_inout", 10_000, 10_000, "nic_tx_only", false),
        (2, "both_sum", 10_000, 10_000, "nic_max_rx_tx", false),
        (3, "both_sum", 12_500, 10_000, "nic_tx_only", false),
        (4, "both_sum", 10_000, 10_100, "nic_tx_only", false),
        (5, "egress_only", 20_000, 10_000, "nic_tx_only", true),
        (6, "both_sum", 12_500, 16_000, "nic_bidir_rx_plus_tx", true),
    ] {
        update(&f.db, "UPDATE node_group SET billing_direction=?, multiplier_bps=?, overhead_factor_bps=? WHERE id=?",
            vec![s(direction), i32v(multiplier), i32v(overhead), u(f.group)]).await;
        update(
            &f.db,
            "UPDATE node SET node_billing_direction=? WHERE id=?",
            vec![s(nic), u(f.node)],
        )
        .await;
        let report = batch(f.node, seq, vec![item(f.route, "ingress", 5, 4, 5, 4, 0)]);
        let ack = f.svc.ingest_and_flush(f.node, report).await.unwrap();
        assert_eq!(
            ack.accelerated_rule_ids.contains(&f.route),
            eligible,
            "case {seq}"
        );
    }
}
