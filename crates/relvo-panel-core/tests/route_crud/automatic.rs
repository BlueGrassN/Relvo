//! Automatic allocation has to account for every listener, even those
//! pinned to a group member by a different workspace.
use super::*;
use relvo_panel_core::{entity::route, services::route::ports::load_existing};
use sea_orm::{ColumnTrait, QueryFilter, sea_query::Expr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

fn monitored_service(db: &DatabaseConnection) -> (RouteService, Arc<AtomicUsize>) {
    let mut measured = db.clone();
    let reads = Arc::new(AtomicUsize::new(0));
    let counter = reads.clone();
    measured.set_metric_callback(move |info| {
        let sql = &info.statement.sql;
        if sql.contains(" FROM \"route\"")
            && !sql.contains(" WHERE ")
            && sql.contains("\"route\".\"target_pool_json\"")
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
    (RouteService::new(measured), reads)
}

async fn exercise(db: &DatabaseConnection) {
    let (ws, group, ingress) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let size = if std::env::var("RELVO_ROUTE_SCALE").as_deref() == Ok("1") {
        10_000
    } else {
        64
    };
    seed_workspace(db, ws, "owner").await;
    seed_group(db, group, "entry", "ingress").await;
    seed_node(
        db,
        ingress,
        "listener",
        "18100,20001-30002",
        "",
        "entry.example:9000",
    )
    .await;
    seed_member(db, group, ingress).await;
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
    let seed = RouteService::new(db.clone())
        .create(&make_req(ws, group, "18100"), None)
        .await
        .unwrap();
    lookup::seed_listeners(db, seed.id, size - 1).await;
    let start = Instant::now();
    assert_eq!(
        load_existing(db).await.unwrap().len(),
        usize::try_from(size).unwrap()
    );
    let full = start.elapsed();
    let (service, reads) = monitored_service(db);
    let mut input = make_req(ws, group, "");
    input.pinned_ingress_node_id = Some(ingress);
    let start = Instant::now();
    let row = service.create(&input, None).await.unwrap();
    let elapsed = start.elapsed();
    eprintln!(
        "automatic backend={:?} count={size} full_read={full:?} create={elapsed:?}",
        db.get_database_backend()
    );
    let next = u32::try_from(20_000 + size).unwrap();
    assert_eq!(row.listen_port_start, next);
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    assert_eq!(
        service.create(&input, None).await.unwrap_err().code,
        ErrorCode::QuotaExceeded
    );

    // An inconsistent matcher must not release its actual guarded port.
    let other = Uuid::new_v4();
    seed_workspace(db, other, "other").await;
    input.workspace_id = other;
    route::ActiveModel {
        id: Set(seed.id),
        matcher_value: Set("18101".to_owned()),
        ..Default::default()
    }
    .update(db)
    .await
    .unwrap();
    let row = service.create(&input, None).await.unwrap();
    assert_eq!(row.listen_port_start, next + 1);
    assert!(reads.load(Ordering::Relaxed) > 0);

    route::Entity::update_many()
        .col_expr(route::Column::GuardPolicyJson, Expr::val(json!({})))
        .filter(route::Column::Id.eq(seed.id))
        .exec(db)
        .await
        .unwrap();
    assert!(service.create(&input, None).await.is_err());
}

#[tokio::test]
async fn sqlite_allocates_after_overlapping_group_and_rechecks_unproven_rows() {
    let db = connect_sqlite("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    exercise(&db).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database in RELVO_TEST_POSTGRES_URL"]
async fn postgres_allocates_after_overlapping_group_and_rechecks_unproven_rows() {
    ingress_ports::postgres(async |db| exercise(db).await).await;
}

#[tokio::test]
async fn sqlite_reserves_both_sockets_of_an_in_flight_move() {
    let w = setup(PolicySpec::default()).await;
    let service = w.routes();
    let row = service
        .create(&make_req(w.ws, w.group_in, "18000"), None)
        .await
        .unwrap();
    let mut change = service.begin_port_change(w.ws, row.id).await.unwrap();
    change.apply(Some(18001), &[], None).await.unwrap();
    let (measured, reads) = monitored_service(&w.db);
    let mut input = make_req(w.ws, w.group_in, "");
    input.pinned_ingress_node_id = Some(w.node_in);
    let fresh = measured.create(&input, None).await.unwrap();
    assert_eq!(fresh.listen_port_start, 18002);
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    drop(change);
    drop(measured);
    drop(service);
    w.close().await;
}
