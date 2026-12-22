//! A recovery page retains each report's original accounting and receipt.
use super::*;
use relvo_panel_core::{
    entity::{traffic_batch, traffic_delta},
    hub::{TrafficSink, db::DbTrafficSink},
};
use relvo_proto::v1::TrafficBatchPage;
use sea_orm::PaginatorTrait;

pub(super) fn report(f: &Fixture, seq: u64) -> TrafficBatchReport {
    TrafficBatchReport {
        node_id: f.node.to_string(),
        seq_id: seq,
        reported_at_unix: chrono::Utc::now().timestamp(),
        items: vec![TrafficDeltaItem {
            rule_id: f.route.to_string(),
            leg_role: i32::from(LegRole::Ingress),
            period_hour_unix: PERIOD,
            raw_in: if seq % 2 == 1 { 3 } else { 0 },
            raw_out: if seq % 2 == 1 { 0 } else { 3 },
            wire_rx: 4,
            wire_tx: 5,
            ..Default::default()
        }],
    }
}

fn page(reports: Vec<TrafficBatchReport>) -> TrafficBatchPage {
    TrafficBatchPage { reports }
}

#[tokio::test]
async fn independent_rounding_and_receipts_survive_repacking() {
    let f = fixture().await;
    seed_grant(&f.db, id(7), f.workspace, f.policy, 100_000, None, None).await;
    exec(
        &f.db,
        "UPDATE node_group SET billing_direction='max_inout', multiplier_bps=5000",
        vec![],
    )
    .await;
    let sink = DbTrafficSink::with_service(Arc::new(f.svc.clone()));
    sink.ingest(f.node, &report(&f, 1)).await.unwrap();
    let round = page((1..=4096).map(|s| report(&f, s)).collect());
    let ack = sink.ingest_page(f.node, &round).await.unwrap();
    assert_eq!((ack.seq_id, ack.accepted_items), (1, 4096));
    assert!(!ack.cumulative_accounting);
    assert_eq!(ack.accelerated_rule_ids, Vec::<String>::new());
    let restarted = DbTrafficSink::with_service(Arc::new(BillingService::new(f.db.clone())));
    // Repacking a split sample at the same instant must match the
    // receipt created by the single-item fast path, including NIC counts.
    let mut split = report(&f, 5);
    split.items[0].raw_in = 1;
    let mut tail = split.items[0].clone();
    tail.raw_in = 2;
    tail.wire_rx = 0;
    tail.wire_tx = 0;
    split.items.push(tail);
    let retry = page(vec![report(&f, 4), split, report(&f, 80), report(&f, 4096)]);
    let ack = restarted.ingest_page(f.node, &retry).await.unwrap();
    assert_eq!((ack.seq_id, ack.accepted_items), (4, 5));
    assert_eq!(ack.accelerated_rule_ids, Vec::<String>::new());
    // round(max(3,0) x 0.5) per report, not rounded after summing.
    assert_eq!(route_used(&f.db, f.route).await, 8192);
    assert_eq!(grant_used(&f.db, id(7)).await, 8192);
    assert_eq!(
        traffic_batch::Entity::find().count(&f.db).await.unwrap(),
        4096
    );
    assert_eq!(
        traffic_delta::Entity::find().count(&f.db).await.unwrap(),
        4096
    );
}

#[tokio::test]
async fn a_bad_tail_never_commits_a_prefix() {
    let f = fixture().await;
    let a = report(&f, 1);
    let b = report(&f, 2);
    let mut forged = b.clone();
    forged.node_id = id(99).to_string();
    let mut role = b.clone();
    role.items[0].leg_role = i32::from(LegRole::Relay);
    let mut empty = b.clone();
    empty.items.clear();
    let mut overflow = b.clone();
    overflow.items[0].wire_rx = u64::MAX;
    let mut oversized = b.clone();
    oversized.items = vec![b.items[0].clone(); 4096];
    for reports in [
        vec![],
        vec![a.clone(), forged],
        vec![a.clone(), role],
        vec![a.clone(), overflow],
        vec![a.clone(), oversized],
        vec![a.clone(), empty],
        vec![a.clone(), a.clone()],
        vec![b.clone(), a.clone()],
    ] {
        f.svc.ingest_page(f.node, &page(reports)).await.unwrap_err();
        assert_eq!(f.svc.pending_count(), 0);
        assert_eq!(traffic_batch::Entity::find().count(&f.db).await.unwrap(), 0);
    }
    f.svc
        .ingest_and_flush(f.node, IngestBatch::from_proto(&b).unwrap())
        .await
        .unwrap();
    let mut changed = b.clone();
    changed.items[0].period_hour_unix += 1;
    let e = f
        .svc
        .ingest_page(f.node, &page(vec![a.clone(), changed]))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    assert_eq!(traffic_batch::Entity::find().count(&f.db).await.unwrap(), 1);
    assert_eq!(route_used(&f.db, f.route).await, 3);
    f.svc.ingest_page(f.node, &page(vec![a, b])).await.unwrap();
    assert_eq!(route_used(&f.db, f.route).await, 6);
}

#[tokio::test]
async fn additive_pages_deduplicate_feedback_and_respect_item_caps() {
    let f = fixture_with(
        Some(QueueConfig {
            global_max_items: 4,
            ..Default::default()
        }),
        None,
    )
    .await;
    seed_grant(&f.db, id(7), f.workspace, f.policy, 20, None, None).await;
    let data = |n| page((1..=n).map(|seq| report(&f, seq)).collect());
    assert_eq!(
        f.svc.ingest_page(f.node, &data(5)).await.unwrap_err().code,
        ErrorCode::RateLimited
    );
    let ack = f.svc.ingest_page(f.node, &data(4)).await.unwrap();
    assert_eq!(ack.accelerated_rule_ids, [f.route]);
    assert_eq!(ack.remaining_bytes, Some(8));
    assert!(ack.quota_near_limit);
}

#[path = "replay/ordered.rs"]
mod ordered;
