//! Final samples must survive route deletion without retaining any socket or endpoint.
use chrono::Duration;
use relvo_panel_core::{
    entity::{
        late_traffic_delta, node_traffic_rollup, retired_route, traffic_batch, traffic_delta,
    },
    services::route::{RouteService, ports::load_existing},
};
use sea_orm::{ActiveModelTrait, Set};
use serde_json::json;

use super::*;

#[path = "retirement/groups.rs"]
mod groups;
#[path = "retirement/replacements.rs"]
mod replacements;
#[path = "retirement/snapshots.rs"]
mod snapshots;

fn sample(node: Uuid, seq: i64, pairs: &[(Uuid, &str)]) -> IngestBatch {
    let sampled = Utc::now().timestamp();
    IngestBatch {
        reported_at_unix: sampled,
        ..batch(
            node,
            seq,
            pairs
                .iter()
                .map(|&(route, role)| IngestItem {
                    period_hour_unix: sampled,
                    ..item(route, role, 30, 10, 5, 11, 0)
                })
                .collect(),
        )
    }
}

async fn remove(f: &Fixture) {
    RouteService::new(f.db.clone())
        .delete(f.route, None)
        .await
        .unwrap();
}

pub(super) async fn extra_node(f: &Fixture, id: Uuid) {
    let mut extra: node::ActiveModel = node::Entity::find_by_id(f.node)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap()
        .into();
    extra.id = Set(id);
    extra.name = Set(id.to_string());
    extra.insert(&f.db).await.unwrap();
    exec(
        &f.db,
        "INSERT INTO node_group_member (group_id, node_id, weight, priority, is_backup)
                  VALUES ($1, $2, 1, 0, FALSE)",
        vec![u(f.group), u(id)],
    )
    .await;
}

pub(super) async fn other_route(f: &Fixture, other: Uuid) {
    let mut copy = route::Entity::find_by_id(f.route)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    copy.id = other;
    copy.matcher_value = "444".into();
    copy.guard_policy_json.listen_port_start = 444;
    copy.guard_policy_json.listen_port_end = 444;
    let live: route::ActiveModel = copy.into();
    live.insert(&f.db).await.unwrap();
}

async fn counted(db: &DatabaseConnection, reporter: Uuid) -> i64 {
    node_traffic_rollup::Entity::find()
        .filter(node_traffic_rollup::Column::NodeId.eq(reporter))
        .filter(node_traffic_rollup::Column::BucketType.eq("day"))
        .all(db)
        .await
        .unwrap()
        .iter()
        .map(|row| row.counted_quota_bytes)
        .sum()
}

async fn assert_quarantined(f: &Fixture, reporter: Uuid, seq: i64, route: Uuid) {
    assert_quarantine_reason(f, reporter, seq, route, "sample_after_withdrawal").await;
}

async fn assert_quarantine_reason(
    f: &Fixture,
    reporter: Uuid,
    seq: i64,
    route: Uuid,
    reason: &str,
) {
    let receipt = traffic_batch::Entity::find_by_id((reporter, seq))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    let samples = receipt.quarantined_items.expect("durable isolated samples");
    assert_eq!(samples.as_array().unwrap().len(), 1);
    assert_eq!(samples[0]["sample"]["route_id"], route.to_string());
    assert_eq!(samples[0]["sample"]["raw_in_bytes"], 30);
    assert_eq!(samples[0]["reason"], reason);
    assert!(samples[0]["withdrawn_at"].is_string());
}

#[tokio::test]
async fn mixed_pending_batch_bills_original_rates_once_and_replays_after_restart() {
    let f = fixture().await;
    let live = id(2);
    let grant = id(90);
    other_route(&f, live).await;
    seed_grant(&f.db, grant, f.workspace, f.policy, 115, None, None).await;
    exec(
        &f.db,
        "UPDATE route SET multiplier_override_bps=20000, traffic_limit_bytes=1 WHERE id=?",
        vec![u(f.route)],
    )
    .await;
    exec(
        &f.db,
        "UPDATE node_group SET overhead_factor_bps=12500, billing_direction='max_inout'",
        vec![],
    )
    .await;
    let report = sample(f.node, 42, &[(f.route, "ingress"), (live, "ingress")]);
    let first = f.svc.enqueue(f.node, report.clone()).await.unwrap();
    let duplicate = f.svc.enqueue(f.node, report.clone()).await.unwrap();
    remove(&f).await;
    exec(
        &f.db,
        "UPDATE node_group SET overhead_factor_bps=10000, billing_direction='both_sum'",
        vec![],
    )
    .await;
    assert_eq!(f.svc.flush_pending().await.unwrap(), 2);
    for response in [first, duplicate] {
        let ack = response.await.unwrap().unwrap();
        assert_eq!((ack.seq_id, ack.accepted_items), (42, 2));
    }
    assert!(!f.cache.contains_key(&f.route));
    assert!(f.cache.contains_key(&live));
    let audit = late_traffic_delta::Entity::find()
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (audit.route_id, audit.node_id, audit.seq_id),
        (f.route, f.node, 42)
    );
    assert_eq!(
        (audit.raw_in_bytes, audit.raw_out_bytes, audit.billed_bytes),
        (30, 10, 75)
    );
    assert_eq!(
        (audit.applied_multiplier_bps, audit.applied_overhead_bps),
        (Some(20000), Some(12500))
    );
    assert_eq!(
        traffic_delta::Entity::find()
            .all(&f.db)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(route_state(&f.db, live).await, "quota_exceeded");
    assert_eq!(route_used(&f.db, live).await, 40);
    assert_eq!(grant_used(&f.db, grant).await, 115);
    assert_eq!(counted(&f.db, f.node).await, 32);
    let listeners = load_existing(&f.db).await.unwrap();
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].id, live);
    assert_eq!(listeners[0].start, 444);
    let rollups = RollupService::new(f.db.clone());
    assert!(
        rollups
            .route_rollups(f.route, &TrafficRollupQuery::default())
            .await
            .unwrap()
            .is_empty()
    );
    let events = f.bus.events.lock().unwrap().clone();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].payload["route_id"], json!(live));
    assert_eq!(events[0].event_type, "quota_exceeded");
    for (event, percent) in events[1..].iter().zip([80, 100]) {
        assert_eq!(event.event_type, "workspace_quota_alert");
        assert_eq!(
            event.payload,
            json!({"workspace_id":f.workspace, "percent":percent})
        );
    }

    // Reopen the file with a new connection pool, no queue or rule cache.
    let reporter = f.node;
    let files = f.sqlite.unwrap();
    drop(rollups);
    drop(f.svc);
    f.db.close().await.unwrap();
    let db = connect_sqlite(&files.url()).await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    let fresh = BillingService::new(db.clone());
    let ack = fresh
        .ingest_and_flush(reporter, report.clone())
        .await
        .unwrap();
    assert_eq!(ack.accepted_items, 2);
    let mut changed = report;
    changed.items[0].wire_rx_bytes += 1;
    assert_eq!(
        fresh
            .ingest_and_flush(reporter, changed)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(counted(&db, reporter).await, 32);
    assert_eq!(route_used(&db, live).await, 40);
    assert_eq!(grant_used(&db, grant).await, 115);
    assert_eq!(
        late_traffic_delta::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .len(),
        1
    );
    drop(fresh);
    db.close().await.unwrap();
}

#[tokio::test]
async fn retired_roles_are_exact_and_disjoint_from_later_membership() {
    let f = fixture().await;
    let (relay, exit, stranger) = (id(28), id(29), id(30));
    extra_node(&f, relay).await;
    extra_node(&f, exit).await;
    exec(&f.db, "UPDATE node_group SET role='hybrid'", vec![]).await;
    let mut hops = json!([
        {"hop_index":0,"scheme":"tls","node_id":relay,"endpoint":"relay.invalid:443","tunnel_credential":"private"},
        {"hop_index":1,"scheme":"tls","node_id":exit,"endpoint":"egress.invalid:443","proof":"private"}
    ]);
    exec(
        &f.db,
        "UPDATE route SET hops_json=?, pinned_ingress_node_id=?, target_pool_json=?",
        vec![
            hops.clone().into(),
            u(f.node),
            json!([{"host":"private.invalid","port":8443}]).into(),
        ],
    )
    .await;
    // A proof belongs to a managed route. Ordinary deletion must leave
    // it entirely intact, including the absence of a retirement record.
    let error = RouteService::new(f.db.clone())
        .delete(f.route, None)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(
        retired_route::Entity::find_by_id(f.route)
            .one(&f.db)
            .await
            .unwrap()
            .is_none()
    );
    // Restore the ordinary TLS fixture, keeping private endpoints, the
    // credential and the target. None may appear in the reporter list.
    hops[1].as_object_mut().unwrap().remove("proof");
    exec(
        &f.db,
        "UPDATE route SET hops_json=? WHERE id=?",
        vec![hops.into(), u(f.route)],
    )
    .await;
    seed_grant(&f.db, id(7), f.workspace, f.policy, 1000, None, None).await;
    remove(&f).await;
    extra_node(&f, stranger).await;
    let row = retired_route::Entity::find_by_id(f.route)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.reporters,
        json!({"ingress":[f.node], "relay":[relay], "egress":[exit]})
    );
    for (node, role) in [
        (stranger, "ingress"),
        (relay, "ingress"),
        (relay, "egress"),
        (exit, "relay"),
        (exit, "ingress"),
        (f.node, "diag"),
    ] {
        let error = f
            .svc
            .ingest_and_flush(node, sample(node, 1, &[(f.route, role)]))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Forbidden);
    }
    let error = f
        .svc
        .ingest_and_flush(exit, sample(relay, 1, &[(f.route, "relay")]))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Forbidden);
    assert_eq!(
        traffic_batch::Entity::find().all(&f.db).await.unwrap(),
        Vec::<traffic_batch::Model>::new()
    );
    for (node, role) in [(f.node, "ingress"), (relay, "relay"), (exit, "egress")] {
        f.svc
            .ingest_and_flush(node, sample(node, 1, &[(f.route, role)]))
            .await
            .unwrap();
        assert_eq!(counted(&f.db, node).await, 16);
    }
    assert_eq!(grant_used(&f.db, id(7)).await, 40);
    let audits = late_traffic_delta::Entity::find().all(&f.db).await.unwrap();
    assert_eq!(audits.len(), 3);
    assert_eq!(audits.iter().map(|d| d.billed_bytes).sum::<i64>(), 40);
}

#[tokio::test]
async fn unknown_route_rejects_entire_batch_without_poisoning_valid_sibling() {
    let f = fixture().await;
    let live = id(6);
    other_route(&f, live).await;
    remove(&f).await;
    let mut bad = sample(
        f.node,
        2,
        &[(f.route, "ingress"), (live, "ingress"), (id(88), "ingress")],
    );
    let rejected = f.svc.enqueue(f.node, bad.clone()).await.unwrap();
    let valid = f
        .svc
        .enqueue(f.node, sample(f.node, 3, &[(f.route, "ingress")]))
        .await
        .unwrap();
    f.svc.flush_pending().await.unwrap();
    assert_eq!(
        rejected.await.unwrap().unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    assert_eq!(valid.await.unwrap().unwrap().accepted_items, 1);
    assert_eq!(route_used(&f.db, live).await, 0);
    assert_eq!(counted(&f.db, f.node).await, 16);
    assert!(
        traffic_batch::Entity::find_by_id((f.node, 2))
            .one(&f.db)
            .await
            .unwrap()
            .is_none()
    );
    bad.items.pop();
    f.svc.ingest_and_flush(f.node, bad).await.unwrap();
    assert_eq!(counted(&f.db, f.node).await, 48);
    assert_eq!(route_used(&f.db, live).await, 40);
}

#[tokio::test]
async fn archive_and_batch_failures_roll_back_without_early_ack() {
    let f = fixture().await;
    let live = id(6);
    other_route(&f, live).await;
    let original = sample(f.node, 1, &[(f.route, "ingress"), (live, "ingress")]);
    f.svc
        .ingest_and_flush(f.node, original.clone())
        .await
        .unwrap();
    let fail = "CREATE TRIGGER refuse BEFORE INSERT ON late_traffic_delta
                BEGIN SELECT RAISE(ABORT, 'reject audit'); END";
    exec(&f.db, fail, vec![]).await;
    assert!(
        RouteService::new(f.db.clone())
            .delete(f.route, None)
            .await
            .is_err()
    );
    assert_eq!(route_used(&f.db, f.route).await, 40);
    assert_eq!(
        retired_route::Entity::find().all(&f.db).await.unwrap(),
        Vec::<retired_route::Model>::new()
    );
    exec(&f.db, "DROP TRIGGER refuse", vec![]).await;
    remove(&f).await;
    f.svc
        .ingest_and_flush(f.node, original.clone())
        .await
        .unwrap();
    let mut truncated = original.clone();
    truncated.items.remove(0);
    assert_eq!(
        f.svc
            .ingest_and_flush(f.node, truncated)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let retry = IngestBatch {
        seq_id: 2,
        ..original
    };
    exec(&f.db, fail, vec![]).await;
    assert!(f.svc.ingest_and_flush(f.node, retry.clone()).await.is_err());
    assert!(
        traffic_batch::Entity::find_by_id((f.node, 2))
            .one(&f.db)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(counted(&f.db, f.node).await, 32);
    assert_eq!(route_used(&f.db, live).await, 40);
    exec(&f.db, "DROP TRIGGER refuse", vec![]).await;
    f.svc.ingest_and_flush(f.node, retry).await.unwrap();
    assert_eq!(counted(&f.db, f.node).await, 64);
    assert_eq!(route_used(&f.db, live).await, 80);
}

#[tokio::test]
async fn wal_delivery_and_sample_have_independent_deadlines_and_expire_safely() {
    let f = fixture().await;
    remove(&f).await;
    let now = Utc::now().timestamp();
    let deleted = now - 30 * 86_400;
    exec(
        &f.db,
        "UPDATE retired_route SET retired_at=?",
        vec![tv(deleted)],
    )
    .await;
    // Batch compaction stamps a new envelope. Only the item's actual
    // period proves the sample belongs to the final accounting window.
    let mut compacted = sample(f.node, 3, &[(f.route, "ingress")]);
    compacted.reported_at_unix = now;
    compacted.items[0].period_hour_unix = deleted + 60;
    let mut outside = compacted.clone();
    outside.items[0].period_hour_unix += 1;
    let mut stale = outside.clone();
    stale.seq_id = 2;
    assert_eq!(
        f.svc
            .ingest_and_flush(f.node, stale)
            .await
            .unwrap()
            .accepted_items,
        1
    );
    assert_quarantined(&f, f.node, 2, f.route).await;
    for ts in [0, now + 1] {
        outside.items[0].period_hour_unix = ts;
        assert_eq!(
            f.svc
                .ingest_and_flush(f.node, outside.clone())
                .await
                .unwrap_err()
                .code,
            ErrorCode::ValidationFailed
        );
    }
    let mut expired_sample = compacted.clone();
    expired_sample.seq_id = 1;
    expired_sample.items[0].period_hour_unix = now - 32 * 86_400;
    f.svc
        .ingest_and_flush(f.node, expired_sample)
        .await
        .unwrap();
    assert_quarantine_reason(&f, f.node, 1, f.route, "withdrawal_window_expired").await;
    let mut future = compacted.clone();
    future.reported_at_unix += 3600;
    assert_eq!(
        f.svc
            .ingest_and_flush(f.node, future)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ValidationFailed
    );
    f.svc
        .ingest_and_flush(f.node, compacted.clone())
        .await
        .unwrap();
    assert_eq!(counted(&f.db, f.node).await, 16);
    exec(
        &f.db,
        "UPDATE retired_route SET retired_at=?",
        vec![tv(now - 32 * 86_400)],
    )
    .await;
    let new_report = IngestBatch {
        seq_id: 4,
        ..compacted.clone()
    };
    f.svc
        .ingest_and_flush(f.node, new_report.clone())
        .await
        .unwrap();
    assert_quarantine_reason(&f, f.node, 4, f.route, "withdrawal_window_expired").await;
    let prune = RollupService::new(f.db.clone());
    prune.run_ttl_cleanup(Utc::now()).await.unwrap();
    // A younger receipt remains authoritative even if the deletion expired.
    assert_eq!(
        late_traffic_delta::Entity::find()
            .all(&f.db)
            .await
            .unwrap()
            .len(),
        1
    );
    f.svc
        .ingest_and_flush(f.node, compacted.clone())
        .await
        .unwrap();
    let result = prune
        .run_ttl_cleanup(Utc::now() + Duration::days(8))
        .await
        .unwrap();
    assert_eq!(result.batches_deleted, 4);
    assert_eq!(result.watermarks_advanced, 1);
    assert_eq!(
        retired_route::Entity::find().all(&f.db).await.unwrap(),
        Vec::<retired_route::Model>::new()
    );
    assert_eq!(
        late_traffic_delta::Entity::find().all(&f.db).await.unwrap(),
        Vec::<late_traffic_delta::Model>::new()
    );
    // Below the existing watermark an acknowledged replay is a no-op.
    f.svc.ingest_and_flush(f.node, compacted).await.unwrap();
    assert_eq!(counted(&f.db, f.node).await, 16);
    let after_cleanup = IngestBatch {
        seq_id: 5,
        ..new_report
    };
    f.svc.ingest_and_flush(f.node, after_cleanup).await.unwrap();
    assert_quarantine_reason(&f, f.node, 5, f.route, "withdrawal_window_expired").await;
    assert_eq!(counted(&f.db, f.node).await, 16);
}

/// Roll back through the retired-billing migration, regardless of later
/// additive migrations (for example, the operator alert outbox).
async fn retired_billing_rollback_count(db: &DatabaseConnection) -> u32 {
    let applied = Migrator::get_applied_migrations(db).await.unwrap();
    let index = applied
        .iter()
        .position(|migration| migration.name() == "m0048_retired_billing")
        .expect("retired billing migration applied");
    u32::try_from(applied.len() - index).unwrap()
}

#[tokio::test]
async fn downgrade_preserves_in_flight_ownership_then_refuses_nonempty_audits() {
    let f = fixture().await;
    let schema = sea_orm_migration::SchemaManager::new(&f.db);
    // Roll back the billing schema under test and any later migrations.
    Migrator::down(&f.db, Some(retired_billing_rollback_count(&f.db).await))
        .await
        .unwrap();
    assert!(!schema.has_table("retired_route").await.unwrap());
    assert!(!schema.has_table("late_traffic_delta").await.unwrap());
    Migrator::up(&f.db, Some(1)).await.unwrap();
    remove(&f).await;
    for seq in 1..=2 {
        let reason = Migrator::down(&f.db, Some(1))
            .await
            .unwrap_err()
            .to_string();
        assert!(reason.contains("retired billing records"));
        assert_eq!(
            Migrator::get_applied_migrations(&f.db)
                .await
                .unwrap()
                .last()
                .unwrap()
                .name(),
            "m0048_retired_billing"
        );
        f.svc
            .ingest_and_flush(f.node, sample(f.node, seq, &[(f.route, "ingress")]))
            .await
            .unwrap();
    }
    assert_eq!(counted(&f.db, f.node).await, 32);
    assert_eq!(
        late_traffic_delta::Entity::find()
            .all(&f.db)
            .await
            .unwrap()
            .len(),
        2
    );
    exec(
        &f.db,
        "DELETE FROM workspace WHERE id=?",
        vec![u(f.workspace)],
    )
    .await;
    assert_eq!(
        retired_route::Entity::find().all(&f.db).await.unwrap(),
        Vec::<retired_route::Model>::new()
    );
    assert_eq!(
        late_traffic_delta::Entity::find().all(&f.db).await.unwrap(),
        Vec::<late_traffic_delta::Model>::new()
    );
    let error = f
        .svc
        .ingest_and_flush(f.node, sample(f.node, 3, &[(f.route, "ingress")]))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed);
    assert_eq!(counted(&f.db, f.node).await, 32);
    Migrator::down(&f.db, Some(1)).await.unwrap();
}

#[tokio::test]
async fn concurrent_ingest_and_delete_serialize_without_double_or_lost_accounting() {
    let f = fixture().await;
    let service = RouteService::new(f.db.clone());
    let report = sample(f.node, 1, &[(f.route, "ingress")]);
    seed_grant(&f.db, id(7), f.workspace, f.policy, 1000, None, None).await;
    let (deleted, received) = tokio::join!(
        service.delete(f.route, None),
        f.svc.ingest_and_flush(f.node, report.clone())
    );
    deleted.unwrap();
    assert_eq!(received.unwrap().accepted_items, 1);
    f.svc.ingest_and_flush(f.node, report).await.unwrap();
    assert_eq!(counted(&f.db, f.node).await, 16);
    assert_eq!(grant_used(&f.db, id(7)).await, 40);
    assert_eq!(
        late_traffic_delta::Entity::find()
            .all(&f.db)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(load_existing(&f.db).await.unwrap().is_empty());
}

#[tokio::test]
async fn duplicate_route_uuid_cannot_reassign_retired_ingress_to_another_workspace() {
    let f = fixture().await;
    let current = route::Entity::find_by_id(f.route)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    let mut replacement: route::ActiveModel = current.into();
    remove(&f).await;
    let new_workspace = id(81);
    exec(
        &f.db,
        "INSERT INTO workspace (id, kind, name, status) VALUES (?, 'personal', 'later', 'active')",
        vec![u(new_workspace)],
    )
    .await;
    replacement.workspace_id = Set(new_workspace);
    replacement.insert(&f.db).await.unwrap();
    let error = f
        .svc
        .ingest_and_flush(f.node, sample(f.node, 1, &[(f.route, "ingress")]))
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(route_used(&f.db, f.route).await, 0);
    assert_eq!(counted(&f.db, f.node).await, 0);
}

#[tokio::test]
async fn released_external_reservation_only_preserves_its_local_leg() {
    let f = fixture().await;
    let remote = id(10);
    extra_node(&f, remote).await;
    let hops = json!([{"hop_index":0,"scheme":"tls","node_id":f.node,"origin":"peer","endpoint":"peer.invalid:443"}]);
    // User metadata with the same field name cannot change the reporter
    // or block release of the socket reserved by the assignment owner.
    exec(
        &f.db,
        "UPDATE route SET hops_json=?, metadata=?,
         guard_policy_json=json_set(guard_policy_json, '$.external_reservation', json(?))",
        vec![
            hops.into(),
            json!({"external_reservation":{"reporter":remote,"released":false}}).into(),
            json!({"reporter":f.node,"released":true}).into(),
        ],
    )
    .await;
    remove(&f).await;
    for (node, leg) in [(remote, "ingress"), (f.node, "ingress"), (remote, "egress")] {
        let report = sample(node, 1, &[(f.route, leg)]);
        assert_eq!(
            f.svc.ingest_and_flush(node, report).await.unwrap_err().code,
            ErrorCode::Forbidden
        );
    }
    f.svc
        .ingest_and_flush(f.node, sample(f.node, 1, &[(f.route, "egress")]))
        .await
        .unwrap();
    assert_eq!(counted(&f.db, f.node).await, 16);
    assert_eq!(counted(&f.db, remote).await, 0);
}
