//! Manual changes and automatic switches take the same locked update path.
use super::*;
use chrono::Datelike;
use relvo_panel_core::{
    dto::route::{HopDto, RouteUpdateRequest},
    entity::retired_leg,
    services::{lifecycle::period_counted_bytes, rollup::billing_period_bounds},
};

fn patch(nodes: &[Uuid]) -> RouteUpdateRequest {
    let hops = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| HopDto {
            node_id: *node,
            hop_index: u32::try_from(index).unwrap(),
            scheme: "tls".into(),
            endpoint: format!("hop-{}.example:9443", node.as_u128()),
            ..HopDto::default()
        })
        .collect();
    RouteUpdateRequest {
        hops: Some(hops),
        ..Default::default()
    }
}

async fn change(f: &Fixture, nodes: &[Uuid]) {
    RouteService::new(f.db.clone())
        .update(f.route, &patch(nodes), None)
        .await
        .unwrap();
}

pub(super) async fn placement() -> Fixture {
    place(fixture().await).await
}

pub(super) async fn place(f: Fixture) -> Fixture {
    for candidate in 20..=24 {
        extra_node(&f, id(candidate)).await;
    }
    // Every alternative is a member. The route still assigns only one
    // ingress, one middle position and one final position.
    exec(&f.db, "UPDATE node_group SET role='hybrid'", vec![]).await;
    exec(
        &f.db,
        "UPDATE node SET port_pool_spec='', reserved_ports='', tunnel_endpoint=$1 WHERE id=$2",
        vec![
            json!({"addr":"entry.example","port":9000}).into(),
            u(f.node),
        ],
    )
    .await;
    other_route(&f, id(8)).await;
    exec(
        &f.db,
        "UPDATE route SET pinned_ingress_node_id=$1, target_pool_json=$2 WHERE id=$3",
        vec![
            u(f.node),
            json!([{"host":"target.example","port":443}]).into(),
            u(f.route),
        ],
    )
    .await;
    seed_grant(&f.db, id(9), f.workspace, f.policy, 1000, None, None).await;
    change(&f, &[id(20), id(21)]).await;
    f
}

async fn historical(f: &Fixture, node: Uuid, role: &str) -> retired_leg::Model {
    retired_leg::Entity::find_by_id((f.route, node, role.to_owned()))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn replacement_retains_only_the_old_roles_through_restart_mixed_replay_and_delete() {
    let f = placement().await;
    let (primary, exit, backup, other_exit, unused) = (id(20), id(21), id(22), id(23), id(24));
    assert_eq!(
        retired_leg::Entity::find().all(&f.db).await.unwrap().len(),
        0
    );
    let report = sample(primary, 1, &[(f.route, "relay"), (id(8), "ingress")]);
    change(&f, &[backup, other_exit]).await;
    assert_eq!(
        retired_leg::Entity::find().all(&f.db).await.unwrap().len(),
        2
    );
    let relay = historical(&f, primary, "relay").await;
    assert_eq!(relay.workspace_id, f.workspace);
    assert_eq!(relay.group_id, Some(f.group));
    assert_eq!(historical(&f, exit, "egress").await.group_id, Some(f.group));
    let db = connect_sqlite(&f.sqlite.as_ref().unwrap().url())
        .await
        .unwrap();
    Migrator::up(&db, None).await.unwrap();
    let fresh = BillingService::new(db.clone());
    for (node, role) in [
        (primary, "ingress"),
        (primary, "egress"),
        (primary, "diag"),
        (exit, "relay"),
        (unused, "relay"),
        (unused, "egress"),
        (backup, "egress"),
        (other_exit, "relay"),
    ] {
        let bad = sample(node, 1, &[(f.route, role), (id(8), "ingress")]);
        assert_eq!(
            fresh.ingest_and_flush(node, bad).await.unwrap_err().code,
            ErrorCode::Forbidden
        );
    }
    assert_eq!(grant_used(&db, id(9)).await, 0);
    for _ in 0..2 {
        assert_eq!(
            fresh
                .ingest_and_flush(primary, report.clone())
                .await
                .unwrap()
                .accepted_items,
            2
        );
    }
    assert_eq!(grant_used(&db, id(9)).await, 40);
    assert_eq!(route_used(&db, id(8)).await, 40);
    assert_eq!(route_used(&db, f.route).await, 0);
    assert_eq!(counted(&db, primary).await, 32);
    assert_eq!(counted(&db, unused).await, 0);
    let audit = traffic_delta::Entity::find_by_id((primary, 1, f.route, "relay".to_owned()))
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(audit.billed_bytes, 0);
    change(&f, &[primary, exit]).await;
    remove(&f).await;
    let final_report = sample(other_exit, 1, &[(f.route, "egress")]);
    for _ in 0..2 {
        fresh
            .ingest_and_flush(other_exit, final_report.clone())
            .await
            .unwrap();
    }
    fresh.ingest_and_flush(primary, report).await.unwrap();
    assert_eq!(counted(&db, other_exit).await, 16);
    assert_eq!(counted(&db, primary).await, 32);
    assert_eq!(grant_used(&db, id(9)).await, 40);
    assert_eq!(
        late_traffic_delta::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .len(),
        2
    );
    drop(fresh);
    db.close().await.unwrap();
}

#[tokio::test]
async fn withdrawal_clock_changes_only_when_that_position_is_replaced() {
    let f = placement().await;
    let (a, end, b) = (id(20), id(21), id(22));
    change(&f, &[b, end]).await;
    let now = Utc::now().timestamp();
    exec(
        &f.db,
        "UPDATE retired_leg SET replaced_at=?",
        vec![tv(now - 3600)],
    )
    .await;
    change(&f, &[b, id(23)]).await;
    let first = historical(&f, a, "relay").await;
    assert_eq!(first.replaced_at.timestamp(), now - 3600);
    let report = sample(a, 1, &[(f.route, "relay")]);
    assert_eq!(
        f.svc
            .ingest_and_flush(a, report.clone())
            .await
            .unwrap()
            .accepted_items,
        1
    );
    assert_quarantined(&f, a, 1, f.route).await;
    assert_eq!(counted(&f.db, a).await, 0);
    change(&f, &[a, end]).await;
    change(&f, &[b, end]).await;
    assert!(historical(&f, a, "relay").await.replaced_at > first.replaced_at);
    f.svc.ingest_and_flush(a, report.clone()).await.unwrap();
    // The original sequence cannot be rebilled after the reporter rejoins.
    assert_eq!(counted(&f.db, a).await, 0);
    f.svc
        .ingest_and_flush(a, sample(a, 2, &[(f.route, "relay")]))
        .await
        .unwrap();
    assert_eq!(counted(&f.db, a).await, 16);
    assert_eq!(
        retired_leg::Entity::find().all(&f.db).await.unwrap().len(),
        4
    );
    let reason = Migrator::down(&f.db, Some(retired_billing_rollback_count(&f.db).await))
        .await
        .unwrap_err()
        .to_string();
    assert!(reason.contains("retired billing records"));
    // Hard deletion cannot renew a withdrawn leg's deadline.
    exec(
        &f.db,
        "UPDATE retired_leg SET replaced_at=?,previous_groups=NULL",
        vec![tv(now - 3600)],
    )
    .await;
    remove(&f).await;
    let mut outside = sample(a, 3, &[(f.route, "relay")]);
    f.svc.ingest_and_flush(a, outside.clone()).await.unwrap();
    assert_quarantined(&f, a, 3, f.route).await;
    assert_eq!(counted(&f.db, a).await, 16);
    outside.seq_id = 4;
    outside.items[0].period_hour_unix = now - 3599;
    f.svc.ingest_and_flush(a, outside).await.unwrap();
    RollupService::new(f.db.clone())
        .run_ttl_cleanup(Utc::now() + Duration::days(8))
        .await
        .unwrap();
    assert_eq!(
        historical(&f, a, "relay").await.replaced_at.timestamp(),
        now - 3600
    );
}

#[tokio::test]
async fn failure_persisting_replacement_aborts_switch_and_no_new_reporting_leg_is_granted() {
    let f = placement().await;
    exec(
        &f.db,
        "CREATE TRIGGER refuse_leg BEFORE INSERT ON retired_leg
          BEGIN SELECT RAISE(ABORT, 'rollback'); END",
        vec![],
    )
    .await;
    let service = RouteService::new(f.db.clone());
    assert!(
        service
            .update(f.route, &patch(&[id(22), id(21)]), None)
            .await
            .is_err()
    );
    assert_eq!(service.get(f.route).await.unwrap().hops[0].node_id, id(20));
    assert_eq!(
        retired_leg::Entity::find().all(&f.db).await.unwrap().len(),
        0
    );
    let report = sample(id(22), 1, &[(f.route, "relay")]);
    assert_eq!(
        f.svc
            .ingest_and_flush(id(22), report)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
}

#[tokio::test]
async fn prior_period_final_report_neither_drains_an_idle_node_nor_releases_a_current_pause() {
    let now = Utc::now();
    let tz = chrono_tz::Asia::Shanghai;
    let reset = i32::try_from(now.with_timezone(&tz).day().min(28)).unwrap();
    let (start, _) = billing_period_bounds(tz, reset, now).unwrap();
    let previous = start - Duration::hours(1);
    for (action, status, current, previous_bytes) in
        [("drain", "online", 0, 20), ("pause", "paused_quota", 20, 1)]
    {
        let f = fixture().await;
        remove(&f).await;
        exec(
            &f.db,
            "UPDATE node SET status=?, monthly_traffic_limit_bytes=20, over_limit_action=?,
              billing_timezone='Asia/Shanghai', billing_reset_day=?",
            vec![s(status), s(action), i32v(reset)],
        )
        .await;
        if current > 0 {
            exec(
                &f.db,
                "INSERT INTO node_traffic_rollup (node_id,bucket_type,bucket_start,
                  nic_rx_bytes,nic_tx_bytes,counted_quota_bytes) VALUES (?,'day',?,0,?,?)",
                vec![u(f.node), tv(start.timestamp()), bi(current), bi(current)],
            )
            .await;
        }
        let mut final_report = sample(f.node, 1, &[(f.route, "ingress")]);
        final_report.reported_at_unix = previous.timestamp();
        final_report.items[0].period_hour_unix = previous.timestamp();
        final_report.items[0].wire_rx_bytes = 0;
        final_report.items[0].wire_tx_bytes = previous_bytes;
        f.svc.ingest_and_flush(f.node, final_report).await.unwrap();
        let row = node::Entity::find_by_id(f.node)
            .one(&f.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, status);
        assert_eq!(
            period_counted_bytes(&f.db, &row, previous).await.unwrap(),
            i128::from(previous_bytes)
        );
        assert_eq!(
            period_counted_bytes(&f.db, &row, now).await.unwrap(),
            i128::from(current)
        );
    }
}

#[tokio::test]
async fn review_ingress_switch_preserves_pending_mixed_batch() {
    let f = placement().await;
    exec(
        &f.db,
        "UPDATE node SET port_pool_spec='', reserved_ports='', tunnel_endpoint=? WHERE id=?",
        vec![
            json!({"addr":"newentry.example","port":9001}).into(),
            u(id(24)),
        ],
    )
    .await;
    let report = sample(f.node, 1, &[(f.route, "ingress"), (id(8), "ingress")]);
    let edit = RouteUpdateRequest {
        pinned_ingress_node_id: Some(Some(id(24))),
        ..Default::default()
    };
    RouteService::new(f.db.clone())
        .update(f.route, &edit, None)
        .await
        .unwrap();
    let db = connect_sqlite(&f.sqlite.as_ref().unwrap().url())
        .await
        .unwrap();
    let billing = BillingService::new(db.clone());
    for (reporter, role) in [(id(23), "ingress"), (f.node, "egress")] {
        let bad = sample(reporter, 1, &[(f.route, role), (id(8), "ingress")]);
        assert_eq!(
            billing
                .ingest_and_flush(reporter, bad)
                .await
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
    }
    for _ in 0..2 {
        let ack = billing
            .ingest_and_flush(f.node, report.clone())
            .await
            .unwrap();
        assert_eq!(ack.accepted_items, 2);
    }
    assert_eq!(route_used(&f.db, id(8)).await, 40);
    assert_eq!(route_used(&f.db, f.route).await, 40);
    assert_eq!(grant_used(&db, id(9)).await, 80);
    remove(&f).await;
    let pending = sample(f.node, 2, &[(f.route, "ingress")]);
    billing.ingest_and_flush(f.node, pending).await.unwrap();
    assert_eq!(grant_used(&db, id(9)).await, 120);
    drop(billing);
    db.close().await.unwrap();
}

async fn repin_edit(f: &Fixture, new_rate: Option<i32>) -> RouteUpdateRequest {
    exec(
        &f.db,
        "UPDATE node SET port_pool_spec='', reserved_ports='', tunnel_endpoint=$1 WHERE id=$2",
        vec![
            json!({"addr":"newentry.example","port":9001}).into(),
            u(id(24)),
        ],
    )
    .await;
    RouteUpdateRequest {
        pinned_ingress_node_id: Some(Some(id(24))),
        multiplier_override_bps: new_rate.map(Some),
        ..Default::default()
    }
}

async fn reaudit_repin(f: &Fixture) {
    let edit = repin_edit(f, None).await;
    RouteService::new(f.db.clone())
        .update(f.route, &edit, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn reaudit_offline_old_ingress_acknowledges_and_bills_valid_items_once() {
    offline_window(120, "sample_after_withdrawal").await;
    offline_window(30 * 86_400, "sample_after_withdrawal").await;
    offline_window(32 * 86_400, "withdrawal_window_expired").await;
}

#[tokio::test]
async fn pruned_route_accepts_only_proven_withdrawals_and_never_rebills_them() {
    let f = placement().await;
    reaudit_repin(&f).await;
    remove(&f).await;
    let old = Utc::now().timestamp() - 32 * 86_400;
    exec(
        &f.db,
        "UPDATE retired_route SET retired_at=?",
        vec![tv(old)],
    )
    .await;
    exec(&f.db, "UPDATE retired_leg SET replaced_at=?", vec![tv(old)]).await;
    RollupService::new(f.db.clone())
        .run_ttl_cleanup(Utc::now())
        .await
        .unwrap();
    assert!(
        retired_route::Entity::find()
            .one(&f.db)
            .await
            .unwrap()
            .is_none()
    );
    let billing = BillingService::new(f.db.clone());
    for (node, role) in [(f.node, "egress"), (id(23), "ingress"), (id(20), "diag")] {
        let bad = sample(node, 1, &[(f.route, role), (id(8), "ingress")]);
        assert!(billing.ingest_and_flush(node, bad).await.is_err());
    }
    let mut bad_time = sample(f.node, 1, &[(f.route, "ingress"), (id(8), "ingress")]);
    bad_time.items[0].period_hour_unix = bad_time.reported_at_unix + 1;
    assert!(billing.ingest_and_flush(f.node, bad_time).await.is_err());
    assert_eq!(route_used(&f.db, id(8)).await, 0);
    // The original ingress and the one active at deletion are both proven.
    for node in [f.node, id(24)] {
        let mut both = sample(node, 1, &[(f.route, "ingress"), (id(8), "ingress")]);
        both.items[0].period_hour_unix = old - 1;
        for _ in 0..2 {
            let ack = billing.ingest_and_flush(node, both.clone()).await.unwrap();
            assert_eq!(ack.accepted_items, 2);
        }
        assert_quarantine_reason(&f, node, 1, f.route, "withdrawal_window_expired").await;
        assert_eq!(counted(&f.db, node).await, 16);
    }
    assert_eq!(route_used(&f.db, id(8)).await, 80);
    assert_eq!(grant_used(&f.db, id(9)).await, 80);
    assert!(
        late_traffic_delta::Entity::find()
            .one(&f.db)
            .await
            .unwrap()
            .is_none()
    );
    exec(
        &f.db,
        "DELETE FROM workspace WHERE id=?",
        vec![u(f.workspace)],
    )
    .await;
    assert!(
        retired_leg::Entity::find()
            .one(&f.db)
            .await
            .unwrap()
            .is_none()
    );
}

async fn offline_window(age: i64, reason: &str) {
    let f = placement().await;
    reaudit_repin(&f).await;
    exec(
        &f.db,
        "UPDATE retired_leg SET replaced_at=? WHERE route_id=? AND node_id=?",
        vec![tv(Utc::now().timestamp() - age), u(f.route), u(f.node)],
    )
    .await;
    RollupService::new(f.db.clone())
        .run_ttl_cleanup(Utc::now())
        .await
        .unwrap();
    for seq in 1..=8 {
        let mut both = sample(f.node, seq, &[(f.route, "ingress"), (id(8), "ingress")]);
        if seq == 1 {
            // An untouched WAL envelope can be as old as the withdrawal.
            both.reported_at_unix -= age - 90;
            for item in &mut both.items {
                item.period_hour_unix = both.reported_at_unix;
            }
        }
        for _ in 0..2 {
            let ack = f.svc.ingest_and_flush(f.node, both.clone()).await.unwrap();
            assert_eq!((ack.seq_id, ack.accepted_items), (seq, 2));
        }
        assert_quarantine_reason(&f, f.node, seq, f.route, reason).await;
        let mut changed = both;
        changed.items[0].raw_in_bytes += 1;
        assert_eq!(
            f.svc
                .ingest_and_flush(f.node, changed)
                .await
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
    }
    assert_eq!(route_used(&f.db, f.route).await, 0);
    assert_eq!(grant_used(&f.db, id(9)).await, 320);
    let mixed_used = route_used(&f.db, id(8)).await;
    let valid_only = sample(f.node, 9, &[(id(8), "ingress")]);
    f.svc.ingest_and_flush(f.node, valid_only).await.unwrap();
    assert_eq!((mixed_used, route_used(&f.db, id(8)).await), (320, 360));
}

#[tokio::test]
async fn reaudit_observe_before_repin_queued_sample_priced_at_new_rate() {
    queued_repin(&placement().await).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable native PostgreSQL URL (RELVO_TEST_POSTGRES_URL)"]
async fn queued_repin_postgres() {
    super::super::periods::postgres(async |db| {
        Migrator::up(db, None).await.unwrap();
        let f = fixture_on(db).await;
        queued_repin(&place(f).await).await;
    })
    .await;
}

async fn queued_repin(f: &Fixture) {
    use relvo_panel_core::entity::route_rate_snapshot;

    // This sample predates the edit even if the clock crosses a second
    // while it waits in the queue.
    let mut older = sample(f.node, 1, &[(f.route, "ingress")]);
    older.items[0].period_hour_unix -= 1;
    let first = f.svc.enqueue(f.node, older.clone()).await.unwrap();
    let edit = repin_edit(f, Some(20_000)).await;
    let service = RouteService::new(f.db.clone());
    let (tx, _) = service.begin_operations([f.route].into()).await.unwrap();
    let change = service.update_in(&tx, f.route, &edit).await.unwrap();
    let retired = retired_leg::Entity::find_by_id((f.route, f.node, "ingress".to_owned()))
        .one(&tx)
        .await
        .unwrap()
        .unwrap();
    let cut = retired.replaced_at.timestamp();
    assert!(older.items[0].period_hour_unix < cut);
    let terms = route_rate_snapshot::Entity::find_by_id((f.route, cut))
        .one(&tx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (terms.rate_from, terms.applied_multiplier_bps),
        (cut, 20_000)
    );

    // Both arrive before commit with the same report timestamp, but the
    // observation at the cut belongs to the new rate and the prior one does not.
    let mut before = sample(f.node, 2, &[(f.route, "ingress")]);
    before.reported_at_unix = cut;
    before.items[0].period_hour_unix = cut - 1;
    let mut at = before.clone();
    at.seq_id = 3;
    at.items[0].period_hour_unix = cut;
    let second = f.svc.enqueue(f.node, before.clone()).await.unwrap();
    let third = f.svc.enqueue(f.node, at.clone()).await.unwrap();
    assert_eq!(f.svc.pending_count(), 3);
    tx.commit().await.unwrap();
    service.publish_operation(change, None).await;
    f.svc.flush_pending().await.unwrap();
    for ack in [first, second, third] {
        assert_eq!(ack.await.unwrap().unwrap().accepted_items, 1);
    }
    for (seq, multiplier, billed) in [(1, 10_000, 40), (2, 10_000, 40), (3, 20_000, 80)] {
        let row = traffic_delta::Entity::find_by_id((f.node, seq, f.route, "ingress".to_owned()))
            .one(&f.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (row.applied_multiplier_bps, row.billed_bytes),
            (Some(multiplier), billed)
        );
    }
    assert_eq!(route_used(&f.db, f.route).await, 160);
    assert_eq!(grant_used(&f.db, id(9)).await, 160);
    let restarted = BillingService::new(f.db.clone());
    for report in [at, before, older] {
        let ack = restarted.ingest_and_flush(f.node, report).await.unwrap();
        assert_eq!(ack.accepted_items, 1);
    }
    assert_eq!(route_used(&f.db, f.route).await, 160);
    assert_eq!(grant_used(&f.db, id(9)).await, 160);
}

#[tokio::test]
async fn same_hour_withdrawal_quarantine_is_atomic_with_receipts_and_eligible_siblings() {
    let f = placement().await;
    reaudit_repin(&f).await;
    let anchor = Utc::now().timestamp().div_euclid(3600) * 3600 - 1800;
    exec(
        &f.db,
        "UPDATE retired_leg SET replaced_at=? WHERE route_id=? AND node_id=?",
        vec![tv(anchor), u(f.route), u(f.node)],
    )
    .await;
    let mut mixed = sample(
        f.node,
        1,
        &[
            (f.route, "ingress"),
            (f.route, "ingress"),
            (id(8), "ingress"),
        ],
    );
    mixed.items[0].period_hour_unix = anchor + 61;
    mixed.items[1].period_hour_unix = anchor + 60;
    exec(&f.db,"CREATE TRIGGER fail_quarantine BEFORE INSERT ON traffic_batch WHEN NEW.quarantined_items IS NOT NULL BEGIN SELECT RAISE(ABORT,'failed quarantine'); END",vec![]).await;
    assert!(f.svc.ingest_and_flush(f.node, mixed.clone()).await.is_err());
    assert_eq!(grant_used(&f.db, id(9)).await, 0);
    assert_eq!(route_used(&f.db, id(8)).await, 0);
    exec(&f.db, "DROP TRIGGER fail_quarantine", vec![]).await;
    for _ in 0..2 {
        let svc = BillingService::new(f.db.clone());
        let ack = svc.ingest_and_flush(f.node, mixed.clone()).await.unwrap();
        assert_eq!(ack.accepted_items, 3);
    }
    assert_quarantined(&f, f.node, 1, f.route).await;
    assert_eq!(route_used(&f.db, f.route).await, 40);
    assert_eq!(route_used(&f.db, id(8)).await, 40);
    assert_eq!(grant_used(&f.db, id(9)).await, 80);
    let row = traffic_delta::Entity::find_by_id((f.node, 1, f.route, "ingress".to_string()))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.raw_in_bytes, row.raw_out_bytes, row.billed_bytes),
        (30, 10, 40)
    );
}
