//! Authenticated control session -> operator-only HTTP and independent TTL.
use super::*;
use axum::{
    Extension,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use chrono::{DateTime, Duration as Span, Utc};
use relvo_panel_core::entity::{node_interface_rollup as nic, node_traffic_rollup};
use relvo_panel_core::services::rollup::RollupService;
use sea_orm::{DatabaseConnection, PaginatorTrait, QueryOrder};
use tower::ServiceExt;

#[cfg(feature = "postgres")]
#[path = "../support/postgres.rs"]
mod isolated;

#[tokio::test]
async fn interface_history_sqlite() {
    let (db, path) = migrated_temp_db().await;
    exercise(&db).await;
    db.close().await.unwrap();
    std::fs::remove_file(path).unwrap();
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable native PostgreSQL URL (RELVO_TEST_POSTGRES_URL)"]
async fn interface_history_postgres() {
    isolated::postgres(async |db| {
        Migrator::up(db, None).await.unwrap();
        exercise(db).await;
    })
    .await;
}

async fn observe(db: &DatabaseConnection, id: Uuid, boundary: i64, base: u64) {
    let mut world = make_world(HubLimits::default());
    let recording = tokio::spawn(world.hub.interface_recorder(db.clone()));
    queue_samples(&mut world, id, boundary, base).await;
    drop(world);
    tokio::time::timeout(Duration::from_secs(5), recording)
        .await
        .unwrap()
        .unwrap();
}

async fn queue_samples(world: &mut World, id: Uuid, boundary: i64, base: u64) {
    let key = generate_keypair().unwrap();
    world
        .keys
        .map
        .lock()
        .unwrap()
        .insert(id, key.verifying_key());
    let (tx, mut rx, nonce, now) = raw_session(&world.hub).await;
    let auth = auth_response(&key, id, &nonce, now, now, EPOCH);
    tx.send(envelope(Payload::AuthResponse(auth), "", ""))
        .await
        .unwrap();
    assert!(matches!(next_payload(&mut rx).await, Payload::AuthResult(r) if r.accepted));
    presence(world, id, "online").await;
    let agent = Agent {
        node_id: id,
        key,
        in_tx: tx,
        out_rx: rx,
    };
    for (offset, elapsed, amount) in [(-13, 0, 0), (1, 14, 140), (23, 36, 360)] {
        send(
            &agent,
            Payload::NodeMetrics(NodeMetrics {
                node_id: id.to_string(),
                collected_at_unix: boundary + offset,
                uptime_secs: 500 + elapsed,
                nic_rx_bytes_total: base + amount,
                nic_tx_bytes_total: 2 * base + amount * 2,
                interface_counters_valid: true,
                interface_counter_epoch: 1,
                ..Default::default()
            }),
        )
        .await;
        let event = tokio::time::timeout(Duration::from_secs(5), world.bus_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.event_type, "node.metrics");
    }
    assert!(world.traffic_calls.lock().unwrap().is_empty());
    drop(agent);
    presence(world, id, "offline").await;
}

async fn overlapping_drain(db: &DatabaseConnection, id: Uuid, boundary: i64) {
    // Fill both queues first. Neither writer should see a partial interval
    // from the other or lose a live node to an already removed neighbour.
    let mut old = make_world(HubLimits::default());
    let mut new = make_world(HubLimits::default());
    let a = old.hub.interface_recorder(db.clone());
    let b = new.hub.interface_recorder(db.clone());
    queue_samples(&mut old, Uuid::new_v4(), boundary, 1000).await;
    queue_samples(&mut old, id, boundary, 2000).await;
    queue_samples(&mut new, id, boundary + 9, 3000).await;
    drop((old, new));
    tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(a, b) })
        .await
        .unwrap();
    let rows = nic::Entity::find().all(db).await.unwrap();
    assert!(rows.iter().all(|row| row.node_id == id));
    for kind in ["minute", "hour", "day"] {
        let totals =
            rows.iter()
                .filter(|r| r.bucket_type == kind)
                .fold((0, 0, 0), |(rx, tx, secs), row| {
                    (
                        rx + row.rx_bytes,
                        tx + row.tx_bytes,
                        secs + row.observed_seconds,
                    )
                });
        assert_eq!(totals, (360, 720, 36));
    }
}

async fn http(db: &DatabaseConnection, node: Uuid) {
    let state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus {
            tx: broadcast::channel(8).0,
        }),
        "/tmp",
    );
    let router = relvo_panel_core::routes::traffic::router().with_state(state);
    for (role, id, code) in [
        ("", node, StatusCode::UNAUTHORIZED),
        ("user", node, StatusCode::FORBIDDEN),
        ("admin", node, StatusCode::FORBIDDEN),
        ("super_admin", Uuid::new_v4(), StatusCode::NOT_FOUND),
        ("super_admin", node, StatusCode::OK),
    ] {
        let mut service = router.clone();
        if !role.is_empty() {
            service = service.layer(Extension(AuthSubject {
                user_id: Uuid::new_v4(),
                role: role.to_owned(),
                tenant_id: None,
                scopes: vec![],
                auth_method: "test".to_owned(),
            }));
        }
        let request = Request::builder()
            .uri(format!(
                "/traffic/nodes/{id}/interfaces?bucket_type=minute&page=2&per_page=1"
            ))
            .body(Body::empty())
            .unwrap();
        let response = service.oneshot(request).await.unwrap();
        assert_eq!(response.status(), code);
        if code == StatusCode::OK {
            let body = to_bytes(response.into_body(), 8192).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let page = &json["data"];
            assert_eq!(page["total"], 2);
            assert_eq!(page["items"].as_array().unwrap().len(), 1);
            assert_eq!(page["items"][0]["rx_bytes"], 230);
            assert_eq!(page["items"][0]["tx_bytes"], 460);
            assert_eq!(page["items"][0]["observed_seconds"], 23);
        }
    }
}

async fn exercise(db: &DatabaseConnection) {
    let node = Uuid::new_v4();
    let removed = Uuid::new_v4();
    seed_node_row(db, node, "interface-test", "key").await;
    let now = now_unix();
    let boundary = ((now + 24) / 60) * 60;
    observe(db, node, boundary, 1000).await;
    // All samples after a panel restart are fresh identities. Replaying the
    // same interval must not count it twice even if the counters increased.
    observe(db, node, boundary, 2000).await;
    // The second interval of this reconnected session starts inside
    // existing coverage but ends beyond it. Count none of that interval.
    observe(db, node, boundary + 9, 2500).await;
    observe(db, removed, boundary, 3000).await;
    let rows = nic::Entity::find()
        .order_by_asc(nic::Column::BucketStart)
        .all(db)
        .await
        .unwrap();
    assert!(rows.iter().all(|r| r.node_id == node));
    for kind in ["minute", "hour", "day"] {
        let subtotals = rows
            .iter()
            .filter(|r| r.bucket_type == kind)
            .fold((0, 0, 0), |(rx, tx, secs), r| {
                (rx + r.rx_bytes, tx + r.tx_bytes, secs + r.observed_seconds)
            });
        assert_eq!(subtotals, (360, 720, 36));
    }
    assert_eq!(
        node_traffic_rollup::Entity::find().count(db).await.unwrap(),
        0
    );
    assert_eq!(traffic_delta::Entity::find().count(db).await.unwrap(), 0);
    http(db, node).await;
    let svc = RollupService::new(db.clone());
    let utc = DateTime::<Utc>::from_timestamp(boundary, 0).unwrap();
    for (days, label) in [(8, "minute"), (91, "hour"), (366, "day")] {
        let count = rows.iter().filter(|r| r.bucket_type == label).count();
        let report = svc.run_ttl_cleanup(utc + Span::days(days)).await.unwrap();
        assert_eq!(
            report.interface_rollups_deleted,
            u64::try_from(count).unwrap()
        );
    }
    assert_eq!(nic::Entity::find().count(db).await.unwrap(), 0);
    overlapping_drain(db, node, boundary).await;
    node::Entity::delete_by_id(node).exec(db).await.unwrap();
    assert_eq!(nic::Entity::find().count(db).await.unwrap(), 0);
}
