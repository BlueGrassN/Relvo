//! Real update, late delivery spanning a base-rate cut, restart and pruning.
use super::{replacements::placement, *};
use relvo_panel_core::{
    dto::{NodeGroupUpdateRequest, enums::NodeGroupBillingDirection},
    entity::route_rate_snapshot as snapshot,
    services::node_group::NodeGroupService,
};

async fn versions(f: &Fixture) -> Vec<snapshot::Model> {
    use sea_orm::QueryOrder;
    snapshot::Entity::find()
        .filter(snapshot::Column::RouteId.eq(f.route))
        .order_by_asc(snapshot::Column::EffectiveFrom)
        .all(&f.db)
        .await
        .unwrap()
}

fn rate() -> NodeGroupUpdateRequest {
    NodeGroupUpdateRequest {
        multiplier_bps: Some(20_000),
        overhead_factor_bps: Some(12_000),
        billing_direction: Some(NodeGroupBillingDirection::EgressOnly),
        ..Default::default()
    }
}

#[tokio::test]
async fn one_batch_straddles_a_changed_base_rate_without_resetting_the_nic_max() {
    check_rate_cut(placement().await).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable native PostgreSQL URL (RELVO_TEST_POSTGRES_URL)"]
async fn mixed_base_rates_postgres() {
    super::super::periods::postgres(async |db| {
        Migrator::up(db, None).await.unwrap();
        let f = fixture_on(db).await;
        check_rate_cut(replacements::place(f).await).await;
    })
    .await;
}

async fn check_rate_cut(f: Fixture) {
    let groups = NodeGroupService::new(f.db.clone());
    let initial = versions(&f).await;
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].effective_from, 0);
    groups.update_group(f.group, rate()).await.unwrap();
    let updated = versions(&f).await;
    assert_eq!(updated.len(), 2);
    assert_eq!(initial[0], updated[0]);
    groups
        .update_group(
            f.group,
            NodeGroupUpdateRequest {
                name: Some("renamed".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        versions(&f).await,
        updated,
        "a label change is not a rate cut"
    );
    // Use the previous UTC hour to guarantee both sides occupy one hour,
    // including when the test happens to run at its first second.
    let cut = Utc::now().timestamp().div_euclid(3600) * 3600 - 1800;
    exec(
        &f.db,
        "UPDATE route_rate_snapshot SET effective_from=$1,rate_from=$2 WHERE route_id=$3 AND effective_from>0",
        vec![cut.into(), cut.into(), u(f.route)],
    )
    .await;
    exec(
        &f.db,
        "UPDATE node SET node_billing_direction='nic_max_rx_tx' WHERE id=$1",
        vec![u(f.node)],
    )
    .await;
    let mut report = sample(f.node, 1, &[(f.route, "ingress"), (f.route, "ingress")]);
    report.items[0].period_hour_unix = cut - 1;
    report.items[1].period_hour_unix = cut;
    report.items[1].wire_rx_bytes = 11;
    report.items[1].wire_tx_bytes = 5;
    let fresh = BillingService::new(f.db.clone());
    for _ in 0..2 {
        fresh
            .ingest_and_flush(f.node, report.clone())
            .await
            .unwrap();
    }
    assert_eq!(route_used(&f.db, f.route).await, 64); // 40 + 10 × 2 × 1.2
    assert_eq!(grant_used(&f.db, id(9)).await, 64);
    assert_eq!(counted(&f.db, f.node).await, 16); // max(5+11,11+5)
    let actual = traffic_delta::Entity::find_by_id((f.node, 1, f.route, "ingress".to_string()))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (actual.applied_multiplier_bps, actual.applied_overhead_bps),
        (None, None)
    );
    assert_eq!(
        (
            actual.raw_in_bytes,
            actual.raw_out_bytes,
            actual.billed_bytes
        ),
        (60, 20, 64)
    );
    // A malformed mixed price must never silently become a single-rate bill.
    let invalid = "UPDATE traffic_delta SET applied_multiplier_bps=10000,applied_overhead_bps=10000 WHERE seq_id=1";
    assert!(f.db.execute_unprepared(invalid).await.is_err());
    let parts = actual.rate_segments.unwrap();
    assert_eq!(parts.as_array().unwrap().len(), 2);
    for (i, at, mult, overhead, billed, counted) in [
        (0_usize, cut - 1, 10000, 10000, 40, 11),
        (1, cut, 20000, 12000, 24, 5),
    ] {
        let part = &parts[i];
        assert_eq!(part["at_unix"], at);
        assert_eq!(part["rate_from_unix"], if i == 0 { 0 } else { cut });
        assert_eq!(part["applied_multiplier_bps"], mult);
        assert_eq!(part["applied_overhead_bps"], overhead);
        assert_eq!(part["raw_in_bytes"], 30);
        assert_eq!(part["raw_out_bytes"], 10);
        assert_eq!(part["billed_bytes"], billed);
        assert_eq!(part["node_direction"], "nic_max_rx_tx");
        assert_eq!(part["counted_bytes"], counted);
    }
    assert_eq!(parts[0]["direction"], "both_sum");
    assert_eq!(parts[1]["direction"], "egress_only");
    remove(&f).await;
    report.seq_id = 2;
    fresh.ingest_and_flush(f.node, report).await.unwrap();
    assert_eq!(grant_used(&f.db, id(9)).await, 128);
    assert_eq!(counted(&f.db, f.node).await, 32);
    let archived = late_traffic_delta::Entity::find().all(&f.db).await.unwrap();
    assert_eq!(archived.len(), 2);
    for row in archived {
        assert_eq!(row.billed_bytes, 64);
        assert_eq!(
            (row.applied_multiplier_bps, row.applied_overhead_bps),
            (None, None)
        );
        assert_eq!(row.rate_segments.as_ref(), Some(&parts));
    }
    RollupService::new(f.db.clone())
        .run_ttl_cleanup(Utc::now() + Duration::days(8))
        .await
        .unwrap();
    assert_eq!(
        late_traffic_delta::Entity::find().all(&f.db).await.unwrap(),
        Vec::<late_traffic_delta::Model>::new()
    );
    assert_eq!(versions(&f).await.len(), 2);
    RollupService::new(f.db.clone())
        .run_ttl_cleanup(Utc::now() + Duration::days(32))
        .await
        .unwrap();
    assert_eq!(versions(&f).await, Vec::<snapshot::Model>::new());
}

#[tokio::test]
async fn reference_edits_preserve_rates_and_survive_deletion() {
    let f = placement().await;
    let original = versions(&f).await;
    let service = RouteService::new(f.db.clone());
    let request = serde_json::from_value(json!({"external_ref":"tenant-42"})).unwrap();
    service.update(f.route, &request, None).await.unwrap();
    let updated = versions(&f).await;
    assert_eq!(updated.len(), 2);
    assert_eq!(original[0], updated[0]);
    assert!(updated[1].effective_from > updated[0].effective_from);
    assert_eq!(updated[1].external_ref.as_deref(), Some("tenant-42"));
    assert_eq!(updated[0].rate_from, updated[1].rate_from);
    remove(&f).await;
    assert_eq!(versions(&f).await, updated);
}

#[tokio::test]
async fn rejected_snapshot_rolls_back_the_group_change_and_all_affected_routes() {
    let f = placement().await;
    let service = NodeGroupService::new(f.db.clone());
    let prior = versions(&f).await;
    exec(&f.db, "CREATE TRIGGER reject_snapshot BEFORE INSERT ON route_rate_snapshot BEGIN SELECT RAISE(ABORT, 'rollback'); END", vec![]).await;
    service.update_group(f.group, rate()).await.unwrap_err();
    assert_eq!(
        service.get_group(f.group).await.unwrap().multiplier_bps,
        10_000
    );
    assert_eq!(versions(&f).await, prior);
    let report = sample(f.node, 1, &[(f.route, "ingress")]);
    f.svc.ingest_and_flush(f.node, report).await.unwrap();
    assert_eq!(route_used(&f.db, f.route).await, 40);
}

async fn month_after_withdrawal(f: &Fixture) {
    let grant = id(9);
    assert_eq!(versions(f).await.len(), 1);
    remove(f).await;
    let prune = RollupService::new(f.db.clone());
    let now = Utc::now();
    let withdrawn = (now - Duration::days(30)).timestamp();
    exec(
        &f.db,
        "UPDATE retired_route SET retired_at=$1",
        vec![tv(withdrawn)],
    )
    .await;
    exec(
        &f.db,
        "UPDATE retired_leg SET replaced_at=$1",
        vec![tv(withdrawn)],
    )
    .await;
    prune.run_ttl_cleanup(now).await.unwrap();
    assert_eq!(versions(f).await.len(), 1);
    let mut original = sample(f.node, 1, &[(f.route, "ingress")]);
    original.reported_at_unix = withdrawn + 60;
    original.items[0].period_hour_unix = withdrawn + 60;
    let mut outside = original.clone();
    outside.seq_id = 2;
    outside.reported_at_unix += 1;
    outside.items[0].period_hour_unix += 1;
    for report in [&original, &outside] {
        for _ in 0..2 {
            let ack = f
                .svc
                .ingest_and_flush(f.node, report.clone())
                .await
                .unwrap();
            assert_eq!((ack.seq_id, ack.accepted_items), (report.seq_id, 1));
        }
    }
    assert_quarantined(f, f.node, 2, f.route).await;
    assert_eq!(counted(&f.db, f.node).await, 16);
    assert_eq!(grant_used(&f.db, grant).await, 40);

    // A newly received old envelope is due for raw cleanup immediately.
    // Its sequence remains final even after both receipts have expired.
    let pruned = prune.run_ttl_cleanup(now).await.unwrap();
    assert_eq!(pruned.batches_deleted, 2);
    assert_eq!(versions(f).await.len(), 1);
    for report in [original, outside] {
        f.svc.ingest_and_flush(f.node, report).await.unwrap();
    }
    assert_eq!(counted(&f.db, f.node).await, 16);
    assert_eq!(grant_used(&f.db, grant).await, 40);
    assert_eq!(
        late_traffic_delta::Entity::find().all(&f.db).await.unwrap(),
        Vec::<late_traffic_delta::Model>::new()
    );
    prune
        .run_ttl_cleanup(dt(withdrawn) + Duration::days(31))
        .await
        .unwrap();
    assert_eq!(versions(f).await.len(), 1);
    prune
        .run_ttl_cleanup(dt(withdrawn) + Duration::days(31) + Duration::seconds(1))
        .await
        .unwrap();
    assert_eq!(versions(f).await, Vec::<snapshot::Model>::new());
    assert_eq!(
        retired_route::Entity::find().all(&f.db).await.unwrap(),
        Vec::<retired_route::Model>::new()
    );
}

#[tokio::test]
async fn monthly_wal_after_withdrawal_preserves_deadline_and_prunes_private_history() {
    month_after_withdrawal(&placement().await).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable native PostgreSQL URL (RELVO_TEST_POSTGRES_URL)"]
async fn monthly_wal_after_withdrawal_postgres() {
    super::super::periods::postgres(async |db| {
        Migrator::up(db, None).await.unwrap();
        let f = fixture_on(db).await;
        month_after_withdrawal(&replacements::place(f).await).await;
    })
    .await;
}
