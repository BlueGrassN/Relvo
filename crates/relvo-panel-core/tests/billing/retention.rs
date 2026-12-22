//! Late reports must not bring back expired minute or hour totals.
use super::*;
use chrono::Datelike;
use relvo_panel_core::services::lifecycle::sweep::period_counted_bytes;
use relvo_proto::v1::TrafficBatchPage;

async fn seed_and_sweep(f: &Fixture, old: i64) {
    for kind in ["minute", "hour"] {
        exec(&f.db, "INSERT INTO traffic_rollup (route_id,bucket_type,bucket_start,raw_in_bytes,raw_out_bytes,wire_bytes,billed_bytes)
            VALUES ($1,$2,$3,1,1,2,1)", vec![u(f.route),s(kind),tv(old)]).await;
        exec(&f.db, "INSERT INTO node_traffic_rollup (node_id,bucket_type,bucket_start,nic_rx_bytes,nic_tx_bytes,counted_quota_bytes)
            VALUES ($1,$2,$3,1,1,2)", vec![u(f.node),s(kind),tv(old)]).await;
    }
    // Reads must enforce retention even before the next scheduled sweep.
    let service = RollupService::new(f.db.clone());
    for bucket_type in [None, Some(BucketType::Minute), Some(BucketType::Hour)] {
        let query = TrafficRollupQuery {
            bucket_type,
            ..Default::default()
        };
        assert_eq!(
            service.route_rollups(f.route, &query).await.unwrap().len(),
            0
        );
        assert_eq!(service.node_rollups(f.node, &query).await.unwrap().len(), 0);
    }
    // Physical deletion must agree with reads. Equality retains the bucket,
    // but a single nanosecond beyond the boundary expires the whole row.
    for days in [7, 90] {
        let boundary = dt(old) + chrono::Duration::days(days);
        for (offset, count) in [(-1, 0), (0, 0), (1, 1), (2, 0)] {
            let now = boundary + chrono::Duration::nanoseconds(offset);
            let report = service.run_ttl_cleanup(now).await.unwrap();
            assert_eq!(
                (report.route_rollups_deleted, report.node_rollups_deleted),
                (count, count),
                "physical cleanup days={days} offset={offset}ns"
            );
        }
    }
}

async fn exercise(db: &DatabaseConnection) {
    Migrator::up(db, None).await.unwrap();
    let f = fixture_on(db).await;
    exec(
        db,
        "UPDATE node SET billing_timezone='Asia/Tokyo',billing_reset_day=1 WHERE id=$1",
        vec![u(f.node)],
    )
    .await;
    let now = Utc::now();
    let first = Utc
        .with_ymd_and_hms(now.year() - 1, 1, 31, 14, 0, 0)
        .unwrap()
        .timestamp();
    let next = first + 3600; // February in Tokyo, still January in UTC.
    seed_and_sweep(&f, first).await;
    let ago = |days: i64| now.timestamp().div_euclid(3600) * 3600 - days * 86400;
    let mut page = TrafficBatchPage::default();
    for (index, at) in [first, next, ago(91), ago(89), ago(8), ago(6), ago(1)]
        .into_iter()
        .enumerate()
    {
        let seq = u64::try_from(index + 1).unwrap();
        let mut report = replay::report(&f, seq);
        report.reported_at_unix = at;
        let item = &mut report.items[0];
        item.period_hour_unix = at;
        item.raw_in = seq * 10;
        item.raw_out = 0;
        item.wire_rx = seq;
        item.wire_tx = 0;
        page.reports.push(report);
    }
    for svc in [&f.svc, &BillingService::new(db.clone())] {
        // The first four delayed reports use paged replay. The others
        // exercise the normal single-report path with the same cutoffs.
        let initial = TrafficBatchPage {
            reports: page.reports[..4].to_vec(),
        };
        svc.ingest_page(f.node, &initial).await.unwrap();
        for report in &page.reports[4..] {
            svc.ingest_and_flush(f.node, IngestBatch::from_proto(report).unwrap())
                .await
                .unwrap();
        }
    }
    assert_eq!(route_used(db, f.route).await, 280);
    let rollups = RollupService::new(db.clone());
    for (bucket, totals, wire) in [
        (BucketType::Minute, vec![60, 70], vec![6, 7]),
        (BucketType::Hour, vec![40, 50, 60, 70], vec![4, 5, 6, 7]),
        (
            BucketType::Day,
            vec![30, 30, 40, 50, 60, 70],
            vec![1, 2, 3, 4, 5, 6, 7],
        ),
    ] {
        let q = TrafficRollupQuery {
            bucket_type: Some(bucket),
            from: None,
            to: None,
        };
        let route = rollups.route_rollups(f.route, &q).await.unwrap();
        let nic = rollups.node_rollups(f.node, &q).await.unwrap();
        assert_eq!(
            route.iter().map(|row| row.billed_bytes).collect::<Vec<_>>(),
            totals,
            "route {bucket:?}"
        );
        assert_eq!(
            nic.iter()
                .map(|row| row.counted_quota_bytes)
                .collect::<Vec<_>>(),
            wire,
            "node {bucket:?}"
        );
    }
    let reporter = node::Entity::find_by_id(f.node)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    for (at, amount) in [(first, 1), (next, 2)] {
        assert_eq!(
            period_counted_bytes(db, &reporter, dt(at)).await.unwrap(),
            amount
        );
    }
    let again = rollups.run_ttl_cleanup(Utc::now()).await.unwrap();
    assert_eq!(
        (again.route_rollups_deleted, again.node_rollups_deleted),
        (0, 0)
    );
}

#[tokio::test]
async fn delayed_billing_keeps_only_retained_buckets_sqlite() {
    let db = relvo_panel_core::migration::connect("sqlite::memory:")
        .await
        .unwrap();
    Box::pin(exercise(&db)).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires an isolated test PostgreSQL schema"]
async fn delayed_billing_keeps_only_retained_buckets_postgres() {
    periods::postgres(exercise).await;
}
