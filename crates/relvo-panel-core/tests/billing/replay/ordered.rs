//! Fixed-width bulk writes and exact retry lookups, including a partial last chunk.
use super::*;
use relvo_panel_core::entity::node_traffic_rollup;
use sea_orm::QueryOrder;

async fn exercise(db: &DatabaseConnection) {
    Migrator::up(db, None).await.unwrap();
    let f = fixture_on(db).await;
    let first = Utc::now().timestamp() - 86_400;
    let mut reports = Vec::new();
    for seq in 1..=563_u64 {
        let mut batch = report(&f, seq);
        let item = &mut batch.items[0];
        item.period_hour_unix = first + 60 * i64::try_from(seq).unwrap();
        item.raw_in = seq;
        item.raw_out = 601 - seq;
        item.wire_rx = seq + 3;
        item.wire_tx = 701 - seq;
        item.diag_bytes = seq % 3;
        reports.push(batch);
    }
    let ordered = page(reports);
    f.svc.ingest_page(f.node, &ordered).await.unwrap();
    let reopened = BillingService::new(db.clone());
    let ack = reopened.ingest_page(f.node, &ordered).await.unwrap();
    assert_eq!((ack.seq_id, ack.accepted_items), (1, 563));
    let mut bad = ordered.reports[521].clone();
    bad.items[0].raw_in += 1;
    let conflict = page(vec![
        ordered.reports[520].clone(),
        bad,
        ordered.reports[522].clone(),
    ]);
    assert_eq!(
        reopened
            .ingest_page(f.node, &conflict)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(route_used(db, f.route).await, 563 * 601);
    let all = traffic_delta::Entity::find()
        .order_by_asc(traffic_delta::Column::SeqId)
        .all(db)
        .await
        .unwrap();
    assert_eq!(all.len(), 563);
    for (offset, row) in all.into_iter().enumerate() {
        let n = i64::try_from(offset).unwrap() + 1;
        assert_eq!(
            (row.seq_id, row.node_id, row.route_id),
            (n, f.node, f.route)
        );
        assert_eq!((row.leg_role.as_str(), row.diag_bytes), ("ingress", n % 3));
        assert_eq!(
            (row.raw_in_bytes, row.raw_out_bytes, row.billed_bytes),
            (n, 601 - n, 601)
        );
        assert_eq!((row.wire_rx_bytes, row.wire_tx_bytes), (n + 3, 701 - n));
    }
    let route = traffic_rollup::Entity::find()
        .filter(traffic_rollup::Column::BucketType.eq("minute"))
        .order_by_asc(traffic_rollup::Column::BucketStart)
        .all(db)
        .await
        .unwrap();
    let node = node_traffic_rollup::Entity::find()
        .filter(node_traffic_rollup::Column::BucketType.eq("minute"))
        .order_by_asc(node_traffic_rollup::Column::BucketStart)
        .all(db)
        .await
        .unwrap();
    assert_eq!((route.len(), node.len()), (563, 563));
    for (offset, (usage, nic)) in route.iter().zip(node).enumerate() {
        let n = i64::try_from(offset).unwrap() + 1;
        let timestamp = first.div_euclid(60) * 60 + n * 60;
        assert_eq!(usage.bucket_start.timestamp(), timestamp);
        assert_eq!(nic.bucket_start, usage.bucket_start);
        assert_eq!(
            (
                usage.raw_in_bytes,
                usage.raw_out_bytes,
                usage.wire_bytes,
                usage.billed_bytes
            ),
            (n, 601 - n, 704, 601)
        );
        assert_eq!(
            (nic.nic_rx_bytes, nic.nic_tx_bytes, nic.counted_quota_bytes),
            (n + 3, 701 - n, 704)
        );
    }
}

#[tokio::test]
async fn replay_bulk_receipts_sqlite() {
    let db = relvo_panel_core::migration::connect("sqlite::memory:")
        .await
        .unwrap();
    Box::pin(exercise(&db)).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires an isolated test PostgreSQL schema"]
async fn replay_bulk_receipts_postgres() {
    periods::postgres(exercise).await;
}
