//! Exercise the transactional listener projection on both database engines.
use super::*;
use relvo_panel_core::{
    dto::enums::SyncState,
    entity::route_node_status,
    hub::{
        RouteStatusSink, RouteStatusUpsert, SnapshotSource, db::DbRouteStatusSink,
        snapshot_db::DbSnapshotSource,
    },
};
use std::num::NonZeroU16;

async fn visible(service: &RouteService, row: &RouteStatusUpsert, state: SyncState) {
    let results = service.node_status(row.route_id).await.unwrap();
    assert_eq!(results.len(), 1);
    let actual = &results[0];
    assert_eq!(actual.node_id, row.node_id);
    assert_eq!(actual.state, state);
    let port = row.actual_listen_port.map(|p| u32::from(p.get()));
    assert_eq!(
        actual.actual_listen_port,
        if state == SyncState::Synced {
            port
        } else {
            None
        }
    );
}

async fn exercise(db: &DatabaseConnection) {
    let (ws, group, node) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    seed_workspace(db, ws, "listeners").await;
    seed_group(db, group, "entry", "ingress").await;
    seed_node(
        db,
        node,
        "listener",
        "18100-18999",
        "",
        "entry.example:9000",
    )
    .await;
    seed_member(db, group, node).await;
    let service = RouteService::new(db.clone());
    for port in ["18100", "18101"] {
        service
            .create(&make_req(ws, group, port), None)
            .await
            .unwrap();
    }
    let source = DbSnapshotSource::new(db.clone(), "current");
    let view = source
        .project(node, "current", true)
        .await
        .unwrap()
        .snapshot;
    let store = DbRouteStatusSink::new(db.clone());
    let rows: Vec<_> = view
        .rules
        .iter()
        .map(|rule| RouteStatusUpsert {
            route_id: rule.rule_id.parse().unwrap(),
            node_id: node,
            state: "synced".into(),
            last_error: String::new(),
            applied_version: i64::try_from(view.config_version).unwrap(),
            actual_listen_port: NonZeroU16::new(u16::try_from(rule.listen_port_start).unwrap()),
        })
        .collect();
    assert_eq!(rows.len(), 2);
    store.upsert_bound(&source, &rows, None).await.unwrap();
    let raw = route_node_status::Entity::find_by_id((rows[0].route_id, node))
        .one(db)
        .await
        .unwrap()
        .unwrap();
    visible(&service, &rows[0], SyncState::Synced).await;
    DbRouteStatusSink::reset_on_startup(db).await.unwrap();
    visible(&service, &rows[0], SyncState::Pending).await;
    assert!(!store.needs_replay(node, &view).await.unwrap());
    store.begin_session(node, &view, true).await.unwrap();
    store.upsert_bound(&source, &rows[..1], None).await.unwrap();
    store.end_session(node).await.unwrap();
    store.begin_session(node, &view, true).await.unwrap();
    store.upsert_bound(&source, &rows[1..], None).await.unwrap();
    visible(&service, &rows[0], SyncState::Pending).await;
    visible(&service, &rows[1], SyncState::Pending).await;
    store.upsert_bound(&source, &rows[..1], None).await.unwrap();
    visible(&service, &rows[0], SyncState::Synced).await;
    visible(&service, &rows[1], SyncState::Synced).await;
    assert_eq!(
        route_node_status::Entity::find_by_id((rows[0].route_id, node))
            .one(db)
            .await
            .unwrap(),
        Some(raw)
    );

    // A view replacement before the final ACK must not resurrect the
    // previous version, even when one of its rules still has the same port.
    store.end_session(node).await.unwrap();
    store.begin_session(node, &view, true).await.unwrap();
    store.upsert_bound(&source, &rows[..1], None).await.unwrap();
    service
        .create(&make_req(ws, group, "18102"), None)
        .await
        .unwrap();
    let newer = source
        .project(node, "current", true)
        .await
        .unwrap()
        .snapshot;
    assert!(newer.config_version > view.config_version);
    store.upsert_bound(&source, &rows[1..], None).await.unwrap();
    visible(&service, &rows[0], SyncState::Pending).await;
    visible(&service, &rows[1], SyncState::Pending).await;
    let mut latest = rows[0].clone();
    latest.applied_version = i64::try_from(newer.config_version).unwrap();
    store.upsert_bound(&source, &[latest], None).await.unwrap();
    visible(&service, &rows[0], SyncState::Synced).await;
    visible(&service, &rows[1], SyncState::Pending).await;
}

#[tokio::test]
async fn sqlite_listener_recheck_is_atomic_and_scoped_to_one_generation() {
    let db = connect_sqlite("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    exercise(&db).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database in RELVO_TEST_POSTGRES_URL"]
async fn postgres_listener_recheck_is_atomic_and_scoped_to_one_generation() {
    ingress_ports::postgres(async |db| exercise(db).await).await;
}
