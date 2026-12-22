//! The encrypted v2 archive carries both historical ownership and the live
//! batch receipt. An offline report can arrive after activation under a new CA epoch.
use super::*;
use chrono::SubsecRound;
use relvo_panel_core::entity::{
    late_traffic_delta, node_traffic_rollup, retired_leg, retired_route, route, route_rate_snapshot,
};
use relvo_panel_core::services::billing::{BillingService, IngestBatch, IngestItem};
use serde_json::json;

async fn seed_node(fx: &Fixture, name: &str) -> Uuid {
    let node = Uuid::new_v4();
    fx.db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO node (id,origin,name,status,port_pool_spec,reserved_ports,listen_ips,public_addrs,
            tunnel_endpoint,ed25519_pubkey,billing_reset_day,node_billing_direction,over_limit_action)
            VALUES (?,'local',?,'online','443','','[]','[]','{}',?,1,'nic_tx_only','alert')",
        [sea_orm::Value::from(node), name.into(), name.into()],
    )).await.unwrap();
    node
}

async fn seed(fx: &Fixture) -> (IngestBatch, retired_leg::Model) {
    let node = seed_node(fx, "entry").await;
    let old_exit = seed_node(fx, "old-exit").await;
    let id = Uuid::new_v4();
    let now = chrono::Utc::now().trunc_subsecs(6);
    for (effective_from, reference) in [(0, None), (1, Some("renewed"))] {
        route_rate_snapshot::ActiveModel {
            route_id: Set(id),
            workspace_id: Set(fx.workspace_id),
            effective_from: Set(effective_from),
            rate_from: Set(0),
            external_ref: Set(reference.map(str::to_owned)),
            billing_direction: Set("both_sum".into()),
            applied_multiplier_bps: Set(15_000),
            applied_overhead_bps: Set(10_000),
        }
        .insert(&fx.db)
        .await
        .unwrap();
    }
    let leg = retired_leg::ActiveModel {
        route_id: Set(id),
        node_id: Set(old_exit),
        leg_role: Set("egress".into()),
        group_id: Set(Some(Uuid::new_v4())),
        workspace_id: Set(fx.workspace_id),
        previous_groups: Set(Some(serde_json::json!({
            "since": 1_735_689_600_i64,
            "closed": [{"since":0,"until":"2025-01-01T00:00:00Z","group":Uuid::new_v4()}]
        }))),
        replaced_at: Set(now),
    }
    .insert(&fx.db)
    .await
    .unwrap();
    retired_route::ActiveModel {
        route_id: Set(id),
        workspace_id: Set(fx.workspace_id),
        retired_at: Set(now),
        billing_direction: Set("both_sum".into()),
        applied_multiplier_bps: Set(15_000),
        applied_overhead_bps: Set(10_000),
        reporters: Set(json!({"ingress":[node],"relay":[],"egress":[]})),
    }
    .insert(&fx.db)
    .await
    .unwrap();
    let batch = IngestBatch {
        node_id: node,
        seq_id: 1,
        reported_at_unix: now.timestamp(),
        items: vec![IngestItem {
            route_id: id,
            leg_role: "ingress".into(),
            raw_in_bytes: 8,
            raw_out_bytes: 12,
            wire_rx_bytes: 20,
            wire_tx_bytes: 20,
            diag_bytes: 0,
            period_hour_unix: now.timestamp(),
        }],
    };
    (batch, leg)
}

async fn check(db: &DatabaseConnection, batch: &IngestBatch, workspace: Uuid, count: i64) {
    let id = batch.items[0].route_id;
    assert!(
        route::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .is_none()
    );
    let owner = retired_route::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owner.workspace_id, workspace);
    for (effective_from, reference) in [(0, None), (1, Some("renewed"))] {
        let snapshot = route_rate_snapshot::Entity::find_by_id((id, effective_from))
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.rate_from, 0);
        assert_eq!(snapshot.external_ref.as_deref(), reference);
    }
    assert_eq!(
        owner.reporters,
        json!({"ingress":[batch.node_id],"relay":[],"egress":[]})
    );
    let rows = late_traffic_delta::Entity::find().all(db).await.unwrap();
    assert_eq!(i64::try_from(rows.len()).unwrap(), count);
    for item in rows {
        assert_eq!((item.node_id, item.route_id), (batch.node_id, id));
        assert_eq!(item.billed_bytes, 30);
        assert_eq!(item.applied_multiplier_bps, Some(15_000));
        assert!(item.rate_segments.is_none());
    }
    let rollups = node_traffic_rollup::Entity::find().all(db).await.unwrap();
    let daily = rollups.iter().find(|row| row.bucket_type == "day").unwrap();
    assert_eq!(daily.counted_quota_bytes, 20 * count);
}

#[tokio::test]
async fn encrypted_archive_preserves_billing_owner_receipt_and_new_reporting() {
    let fx = fixture(None).await;
    let (mut batch, leg) = seed(&fx).await;
    BillingService::new(fx.db.clone())
        .ingest_and_flush(batch.node_id, batch.clone())
        .await
        .unwrap();
    check(&fx.db, &batch, fx.workspace_id, 1).await;
    let (bundle, manifest) = fx.svc.export_bytes(PASS).await.unwrap();
    assert!(
        manifest
            .migrations
            .iter()
            .any(|name| name == "m0048_retired_billing")
    );
    let secret = fx.dir.join("new-secret");
    let staging = fx.dir.join("new-stage");
    let live = fx.dir.join("restored.db");
    let target = BackupService::new(
        fx.db.clone(),
        secret.clone(),
        staging.clone(),
        Schema::new(Migrator),
    );
    let verified = target.validate_restore(&bundle, PASS).await.unwrap();
    assert!(verified.ca_verified);
    assert_eq!(verified.manifest.migrations, manifest.migrations);
    assert!(!staging.join(PENDING_MARKER_FILENAME).exists());
    target.stage_restore(&bundle, PASS).await.unwrap();
    let ActivationOutcome::Swapped { new_epoch } =
        activate_pending_restore(&staging, &live, &secret, &Schema::new(Migrator))
            .await
            .unwrap()
    else {
        panic!("the staged archive was not activated")
    };
    assert_ne!(new_epoch, EPOCH);
    let db = open_db(&live).await;
    assert_eq!(system_epoch(&db).await, new_epoch);
    let engine = BillingService::new(db.clone());
    engine
        .ingest_and_flush(batch.node_id, batch.clone())
        .await
        .unwrap();
    let mut altered = batch.clone();
    altered.items[0].period_hour_unix -= 1;
    assert_eq!(
        engine
            .ingest_and_flush(batch.node_id, altered)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    check(&db, &batch, fx.workspace_id, 1).await;
    batch.seq_id += 1;
    engine
        .ingest_and_flush(batch.node_id, batch.clone())
        .await
        .unwrap();
    check(&db, &batch, fx.workspace_id, 2).await;
    check(&fx.db, &batch, fx.workspace_id, 1).await;
    for conn in [&db, &fx.db] {
        assert_eq!(
            retired_leg::Entity::find().all(conn).await.unwrap(),
            std::slice::from_ref(&leg)
        );
    }
    // Only the withdrawn placement authorizes this previously unseen sender.
    batch.node_id = leg.node_id;
    batch.seq_id = 1;
    batch.items[0].leg_role = leg.leg_role.clone();
    for _ in 0..2 {
        let ack = engine
            .ingest_and_flush(leg.node_id, batch.clone())
            .await
            .unwrap();
        assert_eq!((ack.seq_id, ack.accepted_items), (1, 1));
    }
    let daily = node_traffic_rollup::Entity::find()
        .all(&db)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.node_id == leg.node_id && row.bucket_type == "day")
        .unwrap();
    assert_eq!(daily.counted_quota_bytes, 20);
    let audit =
        late_traffic_delta::Entity::find_by_id((leg.node_id, 1, leg.route_id, leg.leg_role))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(audit.billed_bytes, 0);
    drop(engine);
    db.close().await.unwrap();
    drop(target);
    drop(fx.ca);
    drop(fx.svc);
    fx.db.close().await.unwrap();
    std::fs::remove_dir_all(fx.dir).unwrap();
}
