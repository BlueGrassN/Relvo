//! Database receipt replay across a Tokyo billing reset.
use super::*;
use relvo_panel_core::entity::{traffic_batch, traffic_delta};
use relvo_panel_core::migration::connect;
use relvo_panel_core::services::lifecycle::sweep::period_counted_bytes;

fn hour(iso: &str) -> i64 {
    DateTime::parse_from_rfc3339(iso).unwrap().timestamp()
}

fn wal_batch(node: Uuid, route: Uuid, seq_id: i64, first: i64, next: i64) -> IngestBatch {
    let line = |period, incoming, outgoing, rx, tx| TrafficDeltaItem {
        rule_id: route.to_string(),
        user_id: String::new(),
        leg_role: LegRole::Ingress as i32,
        raw_in: incoming,
        raw_out: outgoing,
        wire_rx: rx,
        wire_tx: tx,
        diag_bytes: 0,
        period_hour_unix: period,
    };
    IngestBatch::from_proto(&TrafficBatchReport {
        node_id: node.to_string(),
        seq_id: seq_id.try_into().unwrap(),
        reported_at_unix: next,
        items: vec![line(first, 3, 0, 7, 1), line(next, 0, 3, 1, 5)],
    })
    .unwrap()
}

async fn exercise(db: &DatabaseConnection) {
    use relvo_panel_core::entity::{grant_usage_period, route_usage_period};
    let (ws, policy, group, node_id, route_id, grant) = (id(1), id(2), id(3), id(4), id(5), id(6));
    let first = hour("2026-01-31T14:00:00Z");
    let next = first + 3600; // Feb 1 00:00 in Tokyo; still Jan 31 in UTC.
    Migrator::up(db, None).await.unwrap();
    seed_base(db, ws, policy, group, node_id, route_id).await;
    seed_grant(db, grant, ws, policy, 1000, None, None).await;
    exec(db, "UPDATE node SET node_billing_direction='nic_max_rx_tx', billing_timezone='Asia/Tokyo' WHERE id=$1", vec![u(node_id)]).await;
    exec(
        db,
        "UPDATE node_group SET billing_direction='max_inout', multiplier_bps=5000 WHERE id=$1",
        vec![u(group)],
    )
    .await;
    Migrator::up(db, None)
        .await
        .expect("idempotent schema creation");
    let svc = BillingService::new(db.clone());
    // Opposing directions must apply the multiplier independently per hour.
    let batch = wal_batch(node_id, route_id, 2, first, next);
    let mut equivalent = batch.clone();
    equivalent.reported_at_unix = next + 86399;
    equivalent.items.reverse();
    let mut different = batch.clone();
    different.items[0].period_hour_unix = next;
    let primary = svc.enqueue(node_id, batch.clone()).await.unwrap();
    let replay = svc.enqueue(node_id, equivalent.clone()).await.unwrap();
    let conflict = svc.enqueue(node_id, different.clone()).await.unwrap();
    svc.flush_pending().await.unwrap();
    assert_eq!(primary.await.unwrap().unwrap().accepted_items, 2);
    assert_eq!(replay.await.unwrap().unwrap().accepted_items, 2);
    assert_eq!(
        conflict.await.unwrap().unwrap_err().code,
        ErrorCode::Conflict
    );

    // A fresh receiver proves this is a database receipt, not a process map.
    drop(svc);
    let restarted = BillingService::new(db.clone());
    restarted
        .ingest_and_flush(node_id, equivalent)
        .await
        .expect("stored exact replay");
    let err = restarted
        .ingest_and_flush(node_id, different)
        .await
        .expect_err("stored redistribution");
    assert_eq!(err.code, ErrorCode::Conflict);
    let mut within_hour = batch.clone();
    within_hour.items[0].period_hour_unix += 1;
    assert_eq!(
        restarted
            .ingest_and_flush(node_id, within_hour)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(route_used(db, route_id).await, 4);
    assert_eq!(grant_used(db, grant).await, 4);
    let deltas = traffic_delta::Entity::find()
        .filter(traffic_delta::Column::SeqId.eq(2))
        .all(db)
        .await
        .unwrap();
    assert_eq!(deltas.len(), 1);
    let d = &deltas[0];
    assert_eq!(
        (
            d.raw_in_bytes,
            d.raw_out_bytes,
            d.wire_rx_bytes,
            d.wire_tx_bytes,
            d.billed_bytes
        ),
        (3, 3, 8, 6, 4)
    );
    assert_eq!(
        traffic_batch::Entity::find_by_id((node_id, 2))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .period_receipt_v1
            .len(),
        32
    );

    let rollups = RollupService::new(db.clone());
    for bucket in [BucketType::Minute, BucketType::Hour] {
        let q = TrafficRollupQuery {
            bucket_type: Some(bucket),
            from: None,
            to: None,
        };
        let rows = rollups.route_rollups(route_id, &q).await.unwrap();
        assert_eq!(
            rows.iter()
                .map(|x| (
                    x.bucket_start.timestamp(),
                    x.raw_in_bytes,
                    x.raw_out_bytes,
                    x.billed_bytes
                ))
                .collect::<Vec<_>>(),
            vec![(first, 3, 0, 2), (next, 0, 3, 2)]
        );
    }
    let day = TrafficRollupQuery {
        bucket_type: Some(BucketType::Day),
        from: None,
        to: None,
    };
    let route_days = rollups.route_rollups(route_id, &day).await.unwrap();
    assert_eq!(route_days.len(), 1);
    assert_eq!(
        (
            route_days[0].bucket_start.timestamp(),
            route_days[0].billed_bytes
        ),
        (hour("2026-01-31T00:00:00Z"), 4)
    );
    for bucket in [BucketType::Hour, BucketType::Day] {
        let q = TrafficRollupQuery {
            bucket_type: Some(bucket),
            from: None,
            to: None,
        };
        let rows = rollups.node_rollups(node_id, &q).await.unwrap();
        let start = if matches!(bucket, BucketType::Day) {
            next - 86400
        } else {
            first
        };
        assert_eq!(
            rows.iter()
                .map(|x| (
                    x.bucket_start.timestamp(),
                    x.nic_rx_bytes,
                    x.nic_tx_bytes,
                    x.counted_quota_bytes
                ))
                .collect::<Vec<_>>(),
            vec![(start, 7, 1, 7), (next, 1, 5, 5)]
        );
    }
    let node = node::Entity::find_by_id(node_id)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(period_counted_bytes(db, &node, dt(first)).await.unwrap(), 7);
    assert_eq!(period_counted_bytes(db, &node, dt(next)).await.unwrap(), 5);
    // Same UTC hour, opposite sides of a reset. Preserve max/rounding
    // even for multiple samples in a compacted or reordered report.
    let anchor = Utc::now().timestamp().div_euclid(3600) * 3600 - 1800;
    exec(
        db,
        "UPDATE route SET traffic_reset_cycle='monthly', traffic_reset_at=$1 WHERE id=$2",
        vec![tv(anchor), u(route_id)],
    )
    .await;
    exec(
        db,
        "UPDATE quota_policy SET reset_cycle='rolling_30d' WHERE id=$1",
        vec![u(policy)],
    )
    .await;
    exec(
        db,
        "UPDATE quota_grant SET reset_at=$1 WHERE id=$2",
        vec![tv(anchor), u(grant)],
    )
    .await;
    let mut spanning = wal_batch(node_id, route_id, 4, anchor - 1, anchor);
    spanning.items[1].raw_out_bytes = 9;
    spanning.items.reverse();
    for _ in 0..2 {
        let ack = restarted
            .ingest_and_flush(node_id, spanning.clone())
            .await
            .unwrap();
        assert_eq!(ack.accepted_items, 2);
    }
    // The total is round_half_up(max(3,9) / 2) = 5. Two were already owed at
    // the end of the old period. Only the difference belongs here.
    assert_eq!(route_used(db, route_id).await, 3);
    assert_eq!(grant_used(db, grant).await, 3);
    assert_eq!(
        route_usage_period::Entity::find_by_id((route_id, anchor))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .used_bytes,
        6
    );
    assert_eq!(
        grant_usage_period::Entity::find_by_id((grant, anchor))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .used_bytes,
        6
    );
    exec(
        db,
        "UPDATE node_group SET multiplier_bps=10000 WHERE id=$1",
        vec![u(group)],
    )
    .await;
    manual_before_sweep(db, node_id, route_id, grant).await;
    pending_reset(db, node_id, route_id, grant).await;
    // Newly created databases always require a receipt.
    let sql = sea_orm::Statement::from_sql_and_values(
        db.get_database_backend(),
        "INSERT INTO traffic_batch(node_id,seq_id,reported_at) VALUES ($1,3,$2)",
        [u(node_id), tv(next)],
    );
    assert!(db.execute_raw(sql).await.is_err());
}

#[tokio::test]
async fn compacted_periods_sqlite() {
    let db = connect("sqlite::memory:").await.unwrap();
    exercise(&db).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable native PostgreSQL URL (RELVO_TEST_POSTGRES_URL); creates an isolated schema"]
async fn compacted_periods_postgres() {
    use futures_util::FutureExt;
    use sea_orm::{ConnectOptions, Database};
    let url = std::env::var("RELVO_TEST_POSTGRES_URL").expect("explicit disposable PostgreSQL URL");
    let admin = Database::connect(&url).await.unwrap();
    let schema = format!("billing_{}", Uuid::new_v4().simple());
    admin
        .execute_unprepared(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let mut options = ConnectOptions::new(url);
    options
        .set_schema_search_path(schema.clone())
        .max_connections(2);
    let db = Database::connect(options).await.unwrap();
    // Always clean up the isolated schema, including an assertion failure.
    let result = std::panic::AssertUnwindSafe(exercise(&db))
        .catch_unwind()
        .await;
    db.close().await.unwrap();
    admin
        .execute_unprepared(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    if let Err(err) = result {
        std::panic::resume_unwind(err);
    }
}

#[tokio::test]
async fn grant_waterfall_uses_event_time_within_each_workspace() {
    let f = fixture().await;
    seed_grant(
        &f.db,
        id(11),
        f.workspace,
        f.policy,
        1000,
        None,
        Some(PERIOD + 60),
    )
    .await;
    seed_grant(&f.db, id(12), f.workspace, f.policy, 1000, None, None).await;
    seed_base(&f.db, id(101), id(102), id(103), id(104), id(105)).await;
    // Deliver the newest sample first. Another workspace and a delayed
    // envelope must not move consumption beyond the grant's expiry.
    let mut replies = Vec::new();
    for (node, route, seq, delay, bytes) in [
        (id(104), id(105), 1, 120, 4),
        (f.node, f.route, 2, 60, 31),
        (f.node, f.route, 1, 0, 100),
    ] {
        let mut report = batch(node, seq, vec![item(route, "ingress", bytes, 0, 0, 0, 0)]);
        report.reported_at_unix += 120;
        report.items[0].period_hour_unix += delay;
        replies.push(f.svc.enqueue(node, report).await.unwrap());
    }
    f.svc.flush_pending().await.unwrap();
    for reply in replies {
        reply.await.unwrap().unwrap();
    }
    assert_eq!(grant_used(&f.db, id(11)).await, 100);
    assert_eq!(grant_used(&f.db, id(12)).await, 31);
}

#[tokio::test]
async fn delayed_minute_samples_count_in_their_local_month_once() {
    for (zone, sample) in [
        ("Asia/Kolkata", "2026-11-30T18:45:32Z"),
        ("Asia/Kathmandu", "2026-11-30T18:20:15Z"),
    ] {
        let f = fixture().await;
        update(
            &f.db,
            "UPDATE node SET billing_timezone=? WHERE id=?",
            vec![s(zone), u(f.node)],
        )
        .await;
        let at = hour(sample);
        let mut report = batch(f.node, 1, vec![item(f.route, "ingress", 100, 0, 42, 0, 0)]);
        report.reported_at_unix = at + 86400;
        report.items[0].period_hour_unix = at;
        for _ in 0..2 {
            f.svc
                .ingest_and_flush(f.node, report.clone())
                .await
                .unwrap();
        }
        let minute = traffic_rollup::Entity::find()
            .filter(traffic_rollup::Column::BucketType.eq("minute"))
            .one(&f.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(minute.bucket_start.timestamp(), at / 60 * 60);
        assert_eq!(minute.billed_bytes, 100);
        let node = node::Entity::find_by_id(f.node)
            .one(&f.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            period_counted_bytes(&f.db, &node, dt(at)).await.unwrap(),
            42
        );
        assert_eq!(
            period_counted_bytes(&f.db, &node, dt(at - 3600))
                .await
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn separate_drains_in_one_hour_keep_max_and_rounding_across_replay() {
    for (bps, bytes, expected) in [(10000, 100, 200), (5000, 3, 4)] {
        let f = fixture().await;
        seed_grant(&f.db, id(11), f.workspace, f.policy, 1000, None, None).await;
        update(
            &f.db,
            "UPDATE node SET node_billing_direction='nic_max_rx_tx' WHERE id=?",
            vec![u(f.node)],
        )
        .await;
        update(
            &f.db,
            "UPDATE node_group SET billing_direction='max_inout', multiplier_bps=? WHERE id=?",
            vec![i32v(bps), u(f.group)],
        )
        .await;
        for (seq, incoming, outgoing) in [(1, bytes, 0), (2, 0, bytes)] {
            let mut report = batch(
                f.node,
                seq,
                vec![item(
                    f.route, "ingress", incoming, outgoing, incoming, outgoing, 0,
                )],
            );
            report.items[0].period_hour_unix += seq;
            f.svc
                .ingest_and_flush(f.node, report.clone())
                .await
                .unwrap();
            BillingService::new(f.db.clone())
                .ingest_and_flush(f.node, report)
                .await
                .unwrap();
        }
        if bps == 10000 {
            // Golden receipt for the explicit sample time.
            let first = traffic_batch::Entity::find_by_id((f.node, 1))
                .one(&f.db)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                first.period_receipt_v1,
                [
                    166, 71, 145, 249, 22, 155, 212, 82, 235, 112, 168, 157, 72, 217, 169, 132,
                    178, 86, 179, 205, 29, 205, 28, 160, 129, 150, 50, 163, 239, 53, 59, 252,
                ]
            );
        }
        assert_eq!(route_used(&f.db, f.route).await, expected);
        assert_eq!(grant_used(&f.db, id(11)).await, expected);
        let node = node::Entity::find_by_id(f.node)
            .one(&f.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            period_counted_bytes(&f.db, &node, dt(PERIOD))
                .await
                .unwrap(),
            i128::from(bytes * 2)
        );
    }
}

#[tokio::test]
async fn several_elapsed_grant_periods_respect_old_capacity_and_independent_route_schedule() {
    let f = fixture().await;
    let days30 = 30 * 86400;
    let now = Utc::now().timestamp();
    let anchor = now - days30 * 2 - 2;
    let grant = id(61);
    let permanent = id(62);
    exec(
        &f.db,
        "UPDATE quota_policy SET reset_cycle='rolling_30d' WHERE id=?",
        vec![u(f.policy)],
    )
    .await;
    seed_grant(&f.db, grant, f.workspace, f.policy, 10, Some(anchor), None).await;
    seed_grant(&f.db, permanent, f.workspace, f.policy, 100, None, None).await;
    exec(
        &f.db,
        "UPDATE quota_grant SET used_bytes=8 WHERE id=?",
        vec![u(grant)],
    )
    .await;
    let mut report = batch(f.node, 1, vec![]);
    report.reported_at_unix = now;
    // Deliberately send in reverse order after three reset boundaries.
    for ts in [anchor + days30 * 2, anchor + days30, anchor, anchor - 1] {
        report.items.push(IngestItem {
            period_hour_unix: ts,
            ..item(f.route, "ingress", 6, 0, 0, 0, 0)
        });
    }
    f.svc.ingest_and_flush(f.node, report).await.unwrap();
    let periods = relvo_panel_core::entity::grant_usage_period::Entity::find()
        .all(&f.db)
        .await
        .unwrap();
    assert_eq!(periods.len(), 3);
    for period in periods {
        assert_eq!(
            period.used_bytes,
            if period.end_unix == anchor { 10 } else { 6 }
        );
    }
    assert_eq!(grant_used(&f.db, grant).await, 6);
    assert_eq!(grant_used(&f.db, permanent).await, 4);
    assert_eq!(route_used(&f.db, f.route).await, 24);
}

fn sample(node: Uuid, route: Uuid, seq: i64, at: i64, bytes: i64) -> IngestBatch {
    let mut report = batch(
        node,
        seq,
        vec![item(route, "ingress", bytes, 0, bytes, 0, 0)],
    );
    report.reported_at_unix = at;
    report.items[0].period_hour_unix = at;
    report
}

async fn manual_before_sweep(db: &DatabaseConnection, node: Uuid, route: Uuid, grant: Uuid) {
    use relvo_panel_core::dto::quota::QuotaGrantResetRequest;
    use relvo_panel_core::entity::grant_usage_period;
    use relvo_panel_core::services::quota::QuotaService;
    let anchor = Utc::now().timestamp() - 30;
    exec(
        db,
        "UPDATE quota_grant SET reset_at=$1 WHERE id=$2",
        vec![tv(anchor), u(grant)],
    )
    .await;
    let quota = QuotaService::new(db.clone());
    for _ in 0..2 {
        quota
            .reset_grant(grant, &QuotaGrantResetRequest {}, None)
            .await
            .unwrap();
    }
    let svc = BillingService::new(db.clone());
    for (seq, at, bytes) in [(5, anchor - 1, 40), (6, anchor, 9)] {
        for _ in 0..2 {
            svc.ingest_and_flush(node, sample(node, route, seq, at, bytes))
                .await
                .unwrap();
        }
    }
    assert_eq!(grant_used(db, grant).await, 0);
    assert_eq!(
        grant_usage_period::Entity::find_by_id((grant, anchor))
            .one(db)
            .await
            .unwrap()
            .unwrap()
            .used_bytes,
        3 + 40
    );
    let partial = grant_usage_period::Entity::find()
        .filter(grant_usage_period::Column::GrantId.eq(grant))
        .filter(grant_usage_period::Column::EndUnix.gt(anchor))
        .all(db)
        .await
        .unwrap();
    assert_eq!(partial.iter().map(|p| p.used_bytes).sum::<i64>(), 9);
    let now = Utc::now().timestamp();
    svc.ingest_and_flush(node, sample(node, route, 7, now + 1, 4))
        .await
        .unwrap();
    assert_eq!(grant_used(db, grant).await, 4);
}

async fn pending_reset(db: &DatabaseConnection, node: Uuid, route: Uuid, grant: Uuid) {
    let svc = BillingService::new(db.clone());
    let first = Utc::now().timestamp() + 60;
    for (seq, end, route_only) in [(8, first, true), (10, first + 60, false)] {
        if route_only {
            exec(
                db,
                "UPDATE route SET traffic_reset_at=$1 WHERE id=$2",
                vec![tv(end), u(route)],
            )
            .await;
        } else {
            exec(
                db,
                "UPDATE quota_grant SET reset_at=$1 WHERE id=$2",
                vec![tv(end), u(grant)],
            )
            .await;
        }
        let original_route = route_used(db, route).await;
        let original_grant = grant_used(db, grant).await;
        let future = sample(node, route, seq, end + 1, 40);
        let pending = svc.enqueue(node, future.clone()).await.unwrap();
        let duplicate = svc.enqueue(node, future.clone()).await.unwrap();
        let same_period = svc
            .enqueue(node, sample(node, route, seq + 1, end - 1, 2))
            .await
            .unwrap();
        svc.flush_pending().await.unwrap();
        assert_eq!(
            pending.await.unwrap().unwrap_err().code,
            ErrorCode::RateLimited
        );
        assert_eq!(
            duplicate.await.unwrap().unwrap_err().code,
            ErrorCode::RateLimited
        );
        assert_eq!(same_period.await.unwrap().unwrap().accepted_items, 1);
        assert!(
            traffic_batch::Entity::find_by_id((node, seq))
                .one(db)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(route_used(db, route).await, original_route + 2);
        assert_eq!(grant_used(db, grant).await, original_grant + 2);
        LifecycleService::new(db.clone())
            .run_sweep(dt(end + 2))
            .await
            .unwrap();
        for _ in 0..2 {
            svc.ingest_and_flush(node, future.clone()).await.unwrap();
        }
        assert_eq!(
            route_used(db, route).await,
            if route_only { 40 } else { original_route + 42 }
        );
        assert_eq!(
            grant_used(db, grant).await,
            if route_only { original_grant + 42 } else { 40 }
        );
    }
}
