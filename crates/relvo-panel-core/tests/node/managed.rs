//! Managed TLS listeners use the public node service and a migrated database.
use super::*;
use relvo_panel_core::entity::{node, node_group, node_group_member};
use sea_orm::{ConnectionTrait, PaginatorTrait};

fn managed(addr: &str) -> Value {
    json!({"mode":"auto_tls","addr":addr})
}

#[tokio::test]
async fn listener_visibility_tracks_registered_transports_without_erasing_the_stored_endpoint() {
    let (mut state, path) = migrated_state().await;
    let plain = NodeService::from_state(&state);
    state.assigned_streams =
        relvo_panel_core::state::AssignedStreams::new(&["test_stream"]).unwrap();
    let registered = NodeService::from_state(&state);
    let socket = json!({"scheme":"wss","addr":"ws.example","port":8444});
    let full = json!({"addr":"edge.example","port":8443,"tunnel_listens":[
        socket, {"scheme":"test_stream","addr":"alternate.example","port":8445}
    ]});
    let visible = json!({"addr":"edge.example","port":8443,"tunnel_listens":[socket]});
    let id = registered
        .create_node(node_req(json!({"tunnel_endpoint":full})))
        .await
        .unwrap()
        .id;
    assert_eq!(plain.get_node(id).await.unwrap().tunnel_endpoint, visible);
    let page = plain.list_nodes(&PageQuery::default()).await.unwrap();
    assert_eq!(page.items[0].tunnel_endpoint, visible);
    let edited = plain
        .update_node(
            id,
            NodeUpdateRequest {
                name: Some("renamed".into()),
                tunnel_endpoint: Some(visible.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(edited.tunnel_endpoint, visible);
    let replaced = NodeUpdateRequest {
        tunnel_endpoint: Some(json!({"addr":"other.example","port":8443})),
        ..Default::default()
    };
    assert_eq!(
        plain.update_node(id, replaced).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(registered.get_node(id).await.unwrap().tunnel_endpoint, full);
    state.db.close().await.unwrap();
    cleanup(&path);
}

fn request(addr: &str, pool: &str) -> NodeCreateRequest {
    node_req(json!({
        "name":"managed","port_pool_spec":pool,"reserved_ports":"",
        "tunnel_endpoint":managed(addr)
    }))
}

async fn group_for(state: &AppState, id: Uuid) -> node_group::Model {
    let members = node_group_member::Entity::find()
        .filter(node_group_member::Column::NodeId.eq(id))
        .all(&state.db)
        .await
        .unwrap();
    assert_eq!(members.len(), 1);
    node_group::Entity::find_by_id(members[0].group_id)
        .one(&state.db)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn managed_create_authorizes_and_persists_one_group_and_keeps_the_last_port() {
    let (state, path) = migrated_state().await;
    let mut req = request("Edge.Example.", "22,20000-20002,33000");
    req.reserved_ports = "20002".into();
    let app = nodes::router()
        .with_state(state.clone())
        .layer(Extension(subject()));
    let (status, body) = oneshot_json(app, "POST", "/api/v1/nodes", Some(json!(req))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id: Uuid = serde_json::from_value(body["data"]["id"].clone()).unwrap();
    let svc = NodeService::from_state(&state);
    let node = svc.get_node(id).await.unwrap();
    assert_eq!(
        node.tunnel_endpoint,
        json!({"mode":"auto_tls","addr":"edge.example","port":20001})
    );
    assert_eq!(node.reserved_ports, "20002");
    let group = group_for(&state, id).await;
    assert_eq!(group.role, "hybrid");
    assert!(!group.allow_private_targets);
    assert_eq!(group.multiplier_bps, 10_000);
    assert_eq!(group.overhead_factor_bps, 10_000);
    let token = svc
        .issue_enroll_token(id, &EnrollTokenCreateRequest { ttl_secs: None })
        .await
        .unwrap();
    let command = token.install_command.expose();
    assert!(
        command.contains("tls_listen='0.0.0.0:20001'") && command.contains("--tunnel-tls-listen")
    );
    assert!(!command.contains(token.token.expose()) && command.contains("/dev/tty"));
    let expanded = svc
        .update_node(
            id,
            NodeUpdateRequest {
                port_pool_spec: Some("20000-20200".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(expanded.tunnel_endpoint, node.tunnel_endpoint);
    for patch in [
        json!({"reserved_ports":"20001"}),
        json!({"port_pool_spec":"20002-20005"}),
    ] {
        let err = svc
            .update_node(id, serde_json::from_value(patch).unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Conflict);
        assert_eq!(err.params["field"], "port_pool_spec");
    }
    assert_eq!(
        svc.get_node(id).await.unwrap().config_version,
        expanded.config_version
    );
    assert_eq!(
        svc.consume_enroll_token(token.token.expose())
            .await
            .unwrap(),
        id
    );
    state.db.close().await.unwrap();
    cleanup(&path);
}

#[tokio::test]
async fn changing_an_existing_listener_cancels_stale_commands_without_adding_a_group() {
    let (state, path) = migrated_state().await;
    let svc = NodeService::from_state(&state);
    let id = svc.create_node(node_req(json!({}))).await.unwrap().id;
    let issue = EnrollTokenCreateRequest { ttl_secs: None };
    let before = svc.issue_enroll_token(id, &issue).await.unwrap();
    assert!(before.install_command.expose().contains("tls_listen=''"));
    let set_address = |host: &str| NodeUpdateRequest {
        tunnel_endpoint: Some(managed(host)),
        ..Default::default()
    };
    let node = svc
        .update_node(id, set_address("2606:4700:4700::1111"))
        .await
        .unwrap();
    assert_eq!(node.tunnel_endpoint["port"], 20099);
    assert!(
        svc.consume_enroll_token(before.token.expose())
            .await
            .is_err()
    );
    let old = svc.issue_enroll_token(id, &issue).await.unwrap();
    assert!(
        old.install_command
            .expose()
            .contains("tls_listen='[::]:20099'")
    );
    let updated = svc
        .update_node(id, set_address("edge.example"))
        .await
        .unwrap();
    assert_eq!(updated.tunnel_endpoint["port"], 20099);
    assert!(svc.consume_enroll_token(old.token.expose()).await.is_err());
    let new = svc.issue_enroll_token(id, &issue).await.unwrap();
    assert!(
        new.install_command
            .expose()
            .contains("tls_listen='0.0.0.0:20099'")
    );
    for invalid in [
        json!({"addr":"other.example","port":20098}),
        updated.tunnel_endpoint,
    ] {
        assert!(
            svc.update_node(
                id,
                NodeUpdateRequest {
                    tunnel_endpoint: Some(invalid),
                    ..Default::default()
                }
            )
            .await
            .is_err()
        );
    }
    assert_eq!(
        node_group_member::Entity::find()
            .filter(node_group_member::Column::NodeId.eq(id))
            .count(&state.db)
            .await
            .unwrap(),
        0
    );
    state.db.close().await.unwrap();
    cleanup(&path);
}

#[tokio::test]
async fn an_exhausted_or_ambiguous_listener_never_creates_a_node() {
    let (state, path) = migrated_state().await;
    let svc = NodeService::from_state(&state);
    let count = node::Entity::find().count(&state.db).await.unwrap();
    let err = svc
        .create_node(request("edge.example", "443,33000-39000"))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::QuotaExceeded);
    assert_eq!(err.params["reason"], "port_pool_exhausted");
    for endpoint in [
        json!({"mode":"auto_tls","addr":"edge.example","port":20001}),
        json!({"mode":"auto_tls","host":"edge.example"}),
        json!([managed("edge.example")]),
        managed("1.1.1.1/32"),
        managed("127.0.0.1"),
        managed("edge.example:20443"),
    ] {
        assert!(
            svc.create_node(node_req(json!({"tunnel_endpoint":endpoint})))
                .await
                .is_err()
        );
    }
    let mut nat = request("edge.example", "20000");
    nat.nat_port_map = Some(json!({"20000":4321}));
    assert_eq!(
        svc.create_node(nat).await.unwrap_err().params["field"],
        "nat_port_map"
    );

    // A failed group insert rolls the node back too.
    state.db.execute_unprepared("CREATE TRIGGER reject_group BEFORE INSERT ON node_group BEGIN SELECT RAISE(ABORT,'test'); END").await.unwrap();
    assert!(
        svc.create_node(request("edge.example", "20000"))
            .await
            .is_err()
    );
    assert_eq!(node::Entity::find().count(&state.db).await.unwrap(), count);
    state.db.close().await.unwrap();
    cleanup(&path);
}

struct DenyGroup(AuthAction);

#[async_trait]
impl PolicyAuthorizer for DenyGroup {
    async fn authorize(
        &self,
        _: &AuthSubject,
        action: AuthAction,
        resource: AuthResource,
        _: Option<Uuid>,
    ) -> Result<(), ApiError> {
        if resource == AuthResource::NodeGroup && action == self.0 {
            return Err(ApiError::forbidden("group denied"));
        }
        Ok(())
    }
}

#[tokio::test]
async fn creating_a_group_and_assigning_members_require_separate_authorization() {
    let (mut state, path) = migrated_state().await;
    let count = node::Entity::find().count(&state.db).await.unwrap();
    for action in [AuthAction::Create, AuthAction::Update] {
        state.authorizer = Arc::new(DenyGroup(action));
        let app = nodes::router()
            .with_state(state.clone())
            .layer(Extension(subject()));
        let (status, _) = oneshot_json(
            app,
            "POST",
            "/api/v1/nodes",
            Some(json!(request("edge.example", "20000"))),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(node::Entity::find().count(&state.db).await.unwrap(), count);
    svc_manual_node(&state).await;
    state.db.close().await.unwrap();
    cleanup(&path);
}

async fn svc_manual_node(state: &AppState) {
    let app = nodes::router()
        .with_state(state.clone())
        .layer(Extension(subject()));
    let (status, _) = oneshot_json(
        app,
        "POST",
        "/api/v1/nodes",
        Some(json!(node_req(json!({})))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}
