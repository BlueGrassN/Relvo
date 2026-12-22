//! The group inventory must predict the existing unpinned allocator.
use super::*;
use axum::{
    Extension,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use relvo_panel_core::{dto::NodeGroupPortsResponse, routes::node_groups};
use tower::ServiceExt;

async fn read(
    state: &AppState,
    group: Uuid,
    query: &str,
    status: StatusCode,
) -> Option<NodeGroupPortsResponse> {
    let response = node_groups::router()
        .with_state(state.clone())
        .layer(Extension(subject()))
        .oneshot(
            Request::get(format!("/api/v1/node-groups/{group}/ports{query}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), status);
    if status != StatusCode::OK {
        return None;
    }
    let bytes = to_bytes(response.into_body(), 32_768).await.unwrap();
    let mut value = serde_json::from_slice::<Value>(&bytes).unwrap();
    let data: NodeGroupPortsResponse = serde_json::from_value(value["data"].take()).unwrap();
    assert_eq!(data.group_id, group);
    Some(data)
}

fn spans(ports: &[relvo_panel_core::dto::PortInterval]) -> Vec<(u32, u32)> {
    ports.iter().map(|p| (p.start, p.end)).collect()
}

struct Placement {
    state: AppState,
    ws: Uuid,
    group: Uuid,
    first: Uuid,
    second: Uuid,
    other: Uuid,
}

async fn placement(db: &DatabaseConnection) -> Placement {
    let (ws, group, other, first, second) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    seed_workspace(db, ws, "owner").await;
    seed_policy_and_grant(db, ws, &PolicySpec::default(), None).await;
    seed_group(db, group, "entry", "ingress").await;
    seed_group(db, other, "neighbor", "hybrid").await;
    seed_node(
        db,
        first,
        "first",
        "1020-1026,18000-18009,32765-32770,60999-61001",
        "18001,32765",
        "entry.example:9000",
    )
    .await;
    seed_node(
        db,
        second,
        "second",
        "1021-1026,18000-18008,32766-32770,60998-61001",
        "18002-18003,61001",
        "backup.example:9001",
    )
    .await;
    seed_member(db, group, first).await;
    seed_member(db, other, second).await;
    node_group_member::ActiveModel {
        group_id: Set(group),
        node_id: Set(second),
        priority: Set(1),
        weight: Set(50),
        is_backup: Set(true),
    }
    .insert(db)
    .await
    .unwrap();
    node::ActiveModel {
        id: Set(second),
        status: Set("drain".into()),
        tunnel_endpoint: Set(json!({"mode":"auto_tls","addr":"backup.example","port":18004})),
        ..Default::default()
    }
    .update(db)
    .await
    .unwrap();
    let (tx, _rx) = broadcast::channel(8);
    let state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-secret-test",
    );
    Placement {
        state,
        ws,
        group,
        first,
        second,
        other,
    }
}

async fn inventory(db: &DatabaseConnection) {
    let Placement {
        state,
        ws,
        group,
        first,
        second,
        other,
    } = placement(db).await;
    let service = RouteService::from_state(&state);
    let mut tcp = make_req(ws, other, "18005");
    tcp.listen_ip_override = Some("127.0.0.1".into());
    tcp.pinned_ingress_node_id = Some(second);
    let held = service.create(&tcp, None).await.unwrap();
    service.suspend(held.id, None).await.unwrap();
    let mut udp = make_req(ws, group, "18006");
    udp.protocol = Protocol::Udp;
    service.create(&udp, None).await.unwrap();

    let all = read(&state, group, "?protocol=tcp_udp", StatusCode::OK)
        .await
        .unwrap();
    assert_eq!((all.members, all.maintenance, all.offline), (2, 1, 1));
    assert_eq!(
        spans(&all.pool),
        [(1021, 1026), (18000, 18008), (32766, 32770), (60999, 61001)]
    );
    assert_eq!(spans(&all.reserved), [(18001, 18004), (61001, 61001)]);
    assert_eq!(spans(&all.occupied), [(18005, 18006)]);
    assert_eq!(
        spans(&all.available),
        [
            (1021, 1026),
            (18000, 18000),
            (18007, 18008),
            (32766, 32770),
            (60999, 61000)
        ]
    );
    assert_eq!(
        spans(&all.automatic),
        [
            (1024, 1026),
            (18000, 18000),
            (18007, 18008),
            (32766, 32767),
            (61000, 61000)
        ]
    );
    let (session, _receiver) = tokio::sync::mpsc::channel(1);
    state.hub_registry.insert(first, session);
    let one = read(&state, group, "", StatusCode::OK).await.unwrap();
    assert_eq!((one.protocol, one.offline), (Protocol::Tcp, 0));
    assert_eq!(spans(&one.occupied), [(18005, 18005)]);
    let chosen = service
        .create(&make_req(ws, group, ""), None)
        .await
        .unwrap();
    assert_eq!(chosen.listen_port_start, one.automatic[0].start);
    assert_eq!(chosen.listen_port_start, 1024);
    let address = read(&state, group, "?listen_ip=127.0.0.2", StatusCode::OK)
        .await
        .unwrap();
    assert_eq!(spans(&address.occupied), [(1024, 1024)]);
    assert_eq!(address.listen_ip, "127.0.0.2");
    let udp_only = read(&state, group, "?protocol=udp", StatusCode::OK)
        .await
        .unwrap();
    assert_eq!(spans(&udp_only.occupied), [(18006, 18006)]);
    service.delete(held.id, None).await.unwrap();
    let released = read(&state, group, "", StatusCode::OK).await.unwrap();
    assert_eq!(spans(&released.occupied), [(1024, 1024)]);
}

#[tokio::test]
async fn sqlite_inventory_matches_assignment() {
    let db = connect_sqlite("sqlite::memory:").await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    inventory(&db).await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database in RELVO_TEST_POSTGRES_URL"]
async fn postgres_inventory_matches_assignment() {
    ingress_ports::postgres(async |db| inventory(db).await).await;
}

#[tokio::test]
async fn in_flight_listener_keeps_both_ports_until_confirmed() {
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let row = routes
        .create(&make_req(w.ws, w.group_in, "18000"), None)
        .await
        .unwrap();
    let mut change = routes.begin_port_change(w.ws, row.id).await.unwrap();
    change.apply(Some(18001), &[], None).await.unwrap();
    let pending = read(&w.state, w.group_in, "", StatusCode::OK)
        .await
        .unwrap();
    assert_eq!(spans(&pending.occupied), [(18000, 18001)]);
    assert_eq!(pending.automatic[0].start, 18002);
    change.confirm().await.unwrap();
    drop(change);
    let confirmed = read(&w.state, w.group_in, "", StatusCode::OK)
        .await
        .unwrap();
    assert_eq!(confirmed.automatic[0].start, 18000);
    w.close().await;
}

struct GroupOnly;

#[async_trait]
impl PolicyAuthorizer for GroupOnly {
    async fn authorize(
        &self,
        _s: &AuthSubject,
        action: AuthAction,
        resource: AuthResource,
        owner: Option<Uuid>,
    ) -> Result<(), ApiError> {
        assert_eq!(action, AuthAction::Read);
        assert!(owner.is_none());
        if resource == AuthResource::NodeGroup {
            Ok(())
        } else {
            Err(ApiError::forbidden("no node access"))
        }
    }
}

#[tokio::test]
async fn only_authorized_ingress_groups_and_valid_queries() {
    let mut w = setup(PolicySpec::default()).await;
    let unauthenticated = node_groups::router()
        .with_state(w.state.clone())
        .oneshot(
            Request::get(format!("/api/v1/node-groups/{}/ports", w.group_in))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
    let empty = Uuid::new_v4();
    seed_group(&w.db, empty, "empty", "hybrid").await;
    let inventory = read(&w.state, empty, "", StatusCode::OK).await.unwrap();
    assert_eq!(inventory.members, 0);
    assert!(
        inventory.pool.is_empty()
            && inventory.available.is_empty()
            && inventory.automatic.is_empty()
    );
    read(&w.state, Uuid::new_v4(), "", StatusCode::NOT_FOUND).await;
    read(&w.state, w.group_relay, "", StatusCode::BAD_REQUEST).await;
    read(
        &w.state,
        w.group_in,
        "?listen_ip=not-an-address",
        StatusCode::BAD_REQUEST,
    )
    .await;
    read(
        &w.state,
        w.group_in,
        "?protocol=other",
        StatusCode::BAD_REQUEST,
    )
    .await;
    read(&w.state, w.group_in, "?unknown=1", StatusCode::BAD_REQUEST).await;
    w.state.authorizer = Arc::new(GroupOnly);
    read(&w.state, w.group_in, "", StatusCode::FORBIDDEN).await;
    w.state.authorizer = Arc::new(DenyAll);
    read(&w.state, Uuid::new_v4(), "", StatusCode::FORBIDDEN).await;
    w.close().await;
}
