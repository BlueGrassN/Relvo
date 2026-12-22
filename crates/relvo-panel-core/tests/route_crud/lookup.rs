//! Exercise the complete transactional path with the same candidates on
//! SQLite and native PostgreSQL. Set `RELVO_ROUTE_SCALE=1` for 10,000 rows.
use super::*;
use relvo_panel_core::{entity::route, services::route::ports::load_existing};
use sea_orm::{ConnectionTrait, DbBackend, Iterable, Statement};
use std::time::Instant;

pub(super) async fn seed_listeners(db: &DatabaseConnection, seed: Uuid, size: i32) {
    use sea_orm::IdenStatic;
    // Alternate two stored rate policies on the routed fixture. Neither
    // matches the new request, which uses a third policy.
    let (series, id, guard) = if db.get_database_backend() == DbBackend::Postgres {
        (
            "generate_series(1, $1) AS series(i)",
            "gen_random_uuid()",
            "CAST(replace(replace(CAST(guard_policy_json AS text), '18100', CAST(20000+i AS text)), '8000000', CAST(8000000+i%2 AS text)) AS json)",
        )
    } else {
        (
            "(WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<$1) SELECT i FROM n)",
            "randomblob(16)",
            "replace(replace(guard_policy_json, '18100', CAST(20000+i AS text)), '8000000', CAST(8000000+i%2 AS text))",
        )
    };
    let columns: Vec<_> = route::Column::iter().map(|col| col.as_str()).collect();
    let values = columns
        .iter()
        .map(|name| match *name {
            "id" => id,
            "matcher_value" => "CAST(20000+i AS text)",
            "guard_policy_json" => guard,
            "remark" => "CAST(i AS text)",
            value => value,
        })
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "INSERT INTO route ({}) SELECT {values} FROM route CROSS JOIN {series} WHERE route.id=$2",
        columns.join(",")
    );
    let result = db
        .execute_raw(Statement::from_sql_and_values(
            db.get_database_backend(),
            sql,
            [size.into(), seed.into()],
        ))
        .await
        .unwrap();
    assert_eq!(result.rows_affected(), u64::try_from(size).unwrap());
}

async fn staged(service: &RouteService, input: &RouteCreateRequest) -> (Uuid, std::time::Duration) {
    let (tx, _) = service
        .begin_operations(std::collections::BTreeSet::new())
        .await
        .unwrap();
    let op = service.create_in(&tx, input).await.unwrap();
    let id = op.model().id;
    let start = Instant::now();
    let watch = service
        .begin_port_change_in(&tx, input.workspace_id, &op)
        .await
        .unwrap();
    let capture = start.elapsed();
    // A second watcher cannot acquire this route's rollback lease.
    assert!(matches!(
        service.begin_port_change_in(&tx, input.workspace_id, &op).await,
        Err(e) if e.code == ErrorCode::Conflict
    ));
    tx.commit().await.unwrap();
    service.publish_operation(op, None).await;
    watch.confirm().await.unwrap();
    drop(watch);
    (id, capture)
}

async fn exercise(db: &DatabaseConnection, with_hop: bool) {
    let (ws, group, ingress) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    seed_workspace(db, ws, "scope").await;
    seed_group(db, group, "entry", "ingress").await;
    seed_node(db, ingress, "listener", "", "", "entry.example:9000").await;
    seed_member(db, group, ingress).await;
    let size = if std::env::var("RELVO_ROUTE_SCALE").as_deref() == Ok("1") {
        10_000
    } else {
        64
    };
    seed_policy_and_grant(
        db,
        ws,
        &PolicySpec {
            max_rules: size + 1,
            max_ports: size + 1,
            ..PolicySpec::default()
        },
        None,
    )
    .await;
    let service = RouteService::new(db.clone());
    let mut input = make_req(ws, group, "18100");
    input.pinned_ingress_node_id = Some(ingress);
    if with_hop {
        let (egress, exit_group) = (Uuid::new_v4(), Uuid::new_v4());
        seed_group(db, exit_group, "out", "egress").await;
        seed_node(db, egress, "out", "", "", "exit.example:9002").await;
        seed_member(db, exit_group, egress).await;
        input.hops.push(hop(0, egress, "exit.example:9002"));
        input.tags = vec!["lookup".to_owned(), "guarded".to_owned()];
        input.guard.block_port_25 = true;
        input.guard.max_concurrent_conns = 800;
        input.rate_limit.default_rate_bps = 8_000_000;
        input.metadata = Some(json!({"customer": {"scope":"scoped"}}));
    }
    let seed = service.create(&input, None).await.unwrap();
    seed_listeners(db, seed.id, size - 1).await;
    let full = Instant::now();
    assert_eq!(
        load_existing(db).await.unwrap().len(),
        usize::try_from(size).unwrap()
    );
    let before = full.elapsed();
    input.matcher_value = "30001".into();
    if with_hop {
        input.rate_limit.default_rate_bps = 12_000_000;
    }
    let start = Instant::now();
    let (id, capture) = staged(&service, &input).await;
    let insert = start.elapsed();
    let start = Instant::now();
    service
        .update(
            id,
            &RouteUpdateRequest {
                targets: Some(vec![TargetDto {
                    port: 8443,
                    ..input.targets[0].clone()
                }]),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    let update = start.elapsed();
    eprintln!(
        "lookup backend={:?} count={size} hop={with_hop} full_snapshot={before:?} staged_and_confirmed={insert:?} capture={capture:?} update={update:?}",
        db.get_database_backend()
    );
    check_expansion_limit(&service, id).await;
    input.matcher_value = "30002".into();
    assert_eq!(
        service.create(&input, None).await.unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
    let other = Uuid::new_v4();
    seed_workspace(db, other, "other").await;
    input.workspace_id = other;
    input.matcher_value = (20_000 + size - 1).to_string();
    assert_eq!(
        service.create(&input, None).await.unwrap_err().code,
        ErrorCode::Conflict
    );
}

// Updating an existing route preserves the rule count but this expansion
// must still include the disjoint listeners when checking the port cap.
async fn check_expansion_limit(service: &RouteService, id: Uuid) {
    let range = RouteUpdateRequest {
        matcher_value: Some("30001-30002".into()),
        listen_port_start: Some(30001),
        listen_port_end: Some(30002),
        ..Default::default()
    };
    assert_eq!(
        service.update(id, &range, None).await.unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
}

#[tokio::test]
async fn sqlite_disjoint_listeners_still_count_against_both_caps() {
    for with_hop in [false, true] {
        let db = connect_sqlite("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        exercise(&db, with_hop).await;
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database in RELVO_TEST_POSTGRES_URL"]
async fn postgres_disjoint_listeners_still_count_against_both_caps() {
    for with_hop in [false, true] {
        ingress_ports::postgres(async |db| exercise(db, with_hop).await).await;
    }
}

#[tokio::test]
async fn malformed_or_disagreeing_guard_can_never_free_an_occupied_port() {
    let w = setup(PolicySpec::default()).await;
    let service = w.routes();
    let seed = service
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .unwrap();
    let original = route::Entity::find_by_id(seed.id)
        .one(&w.db)
        .await
        .unwrap()
        .unwrap();
    let other = make_req(w.ws, w.group_in, "18101");
    let mut invalid = serde_json::to_value(&original.guard_policy_json).unwrap();
    invalid["guard"]["unknown_field"] = json!(true);
    for guard in [
        json!({}),
        invalid,
        json!({"listen_port_start":18102,"listen_port_end":18100}),
    ] {
        w.db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "UPDATE route SET guard_policy_json=? WHERE id=?",
            [guard.into(), seed.id.into()],
        ))
        .await
        .unwrap();
        assert!(service.create(&other, None).await.is_err());
    }
    let mut moved = original.guard_policy_json;
    moved.listen_port_start = 18101;
    moved.listen_port_end = 18101;
    route::ActiveModel {
        id: Set(seed.id),
        guard_policy_json: Set(moved),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    assert_eq!(
        service.create(&other, None).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    w.close().await;
}

#[tokio::test]
async fn all_disjoint_listeners_are_counted_before_granting_the_last_slot() {
    let w = setup(PolicySpec {
        max_ports: 2,
        ..PolicySpec::default()
    })
    .await;
    let routes = w.routes();
    routes
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .unwrap();
    let a = make_req(w.ws, w.group_in, "18101");
    let b = make_req(w.ws, w.group_hybrid, "18102");
    let (a, b) = tokio::join!(routes.create(&a, None), routes.create(&b, None));
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(
        a.err().or_else(|| b.err()).unwrap().code,
        ErrorCode::QuotaExceeded
    );
    assert_eq!(load_existing(&w.db).await.unwrap().len(), 2);
    w.close().await;
}

#[tokio::test]
async fn staged_group_watch_preserves_every_original_listener_until_rollback() {
    let w = setup(PolicySpec::default()).await;
    seed_member(&w.db, w.group_in, w.node_hybrid).await;
    let service = w.routes();
    let (tx, _) = service
        .begin_operations(std::collections::BTreeSet::new())
        .await
        .unwrap();
    let req = make_req(w.ws, w.group_in, "18103");
    let op = service.create_in(&tx, &req).await.unwrap();
    let id = op.model().id;
    assert!(
        matches!(service.begin_port_change_in(&tx, Uuid::new_v4(), &op).await,
        Err(e) if e.code == ErrorCode::Forbidden)
    );
    let mut watch = service.begin_port_change_in(&tx, w.ws, &op).await.unwrap();
    tx.commit().await.unwrap();
    service.publish_operation(op, None).await;
    let moved = watch.apply(Some(18104), &[], None).await.unwrap();
    assert_eq!(moved.ingress.len(), 2);
    for node in [w.node_in, w.node_hybrid] {
        let mut claim = req.clone();
        claim.pinned_ingress_node_id = Some(node);
        assert_eq!(
            service.create(&claim, None).await.unwrap_err().code,
            ErrorCode::Conflict
        );
    }
    let (tx, restored) = watch.stage_restore().await.unwrap();
    assert_eq!(restored.unwrap().matcher_value, "18103");
    tx.commit().await.unwrap();
    drop(watch);
    assert_eq!(service.get(id).await.unwrap().matcher_value, "18103");
    service
        .create(&make_req(w.ws, w.group_hybrid, "18104"), None)
        .await
        .unwrap();
    w.close().await;
}

#[tokio::test]
async fn staged_watch_requires_an_unchanged_pending_creation() {
    let w = setup(PolicySpec::default()).await;
    let service = w.routes();
    let (tx, _) = service
        .begin_operations(std::collections::BTreeSet::new())
        .await
        .unwrap();
    let original = service
        .create_in(&tx, &make_req(w.ws, w.group_in, "18105"))
        .await
        .unwrap();
    let updated = service
        .update_in(
            &tx,
            original.model().id,
            &RouteUpdateRequest {
                remark: Some("changed".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // The original proof is stale. The current row belongs to a patch.
    for staged in [&original, &updated] {
        assert!(matches!(
            service.begin_port_change_in(&tx, w.ws, staged).await,
            Err(e) if e.code == ErrorCode::Conflict
        ));
    }
    tx.rollback().await.unwrap();
    assert_eq!(load_existing(&w.db).await.unwrap().len(), 0);
    w.close().await;
}
