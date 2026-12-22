//! Integration tests for route/quota services + HTTP handlers
//! on a temp migrated SQLite database.

use std::sync::Arc;

use async_trait::async_trait;
use relvo_panel_core::dto::enums::{
    BatchMode, CutoffMode, MatcherType, NodeGroupRole, Protocol, ResetCycle, RouteLifecycleState,
};
use relvo_panel_core::dto::envelope::PageQuery;
use relvo_panel_core::dto::quota::{
    QuotaGrantAdjustRequest, QuotaGrantCreateRequest, QuotaGrantExtendRequest,
    QuotaGrantResetRequest, QuotaPolicyCreateRequest,
};
use relvo_panel_core::dto::route::{
    BatchRoutesRequest, HopDto, RouteCreateRequest, RouteExtendRequest, RouteUpdateRequest,
    TargetDto, TrafficAdjustRequest,
};
use relvo_panel_core::entity::{
    node, node_group, node_group_member, quota_grant, quota_policy, workspace,
};
use relvo_panel_core::error::{ApiError, ErrorCode};
use relvo_panel_core::migration::Migrator;
use relvo_panel_core::services::quota::QuotaService;
use relvo_panel_core::services::route::RouteService;
use relvo_panel_core::state::{AppState, connect_sqlite};
use relvo_panel_core::traits::{
    AuthAction, AuthResource, AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential,
    PanelEvent, PolicyAuthorizer,
};
use sea_orm::DatabaseConnection;
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use sea_orm_migration::MigratorTrait;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use uuid::Uuid;

// ---- stub auth / bus -------------------------------------------------------

struct AllowAll;
#[async_trait]
impl PolicyAuthorizer for AllowAll {
    async fn authorize(
        &self,
        _s: &AuthSubject,
        _a: AuthAction,
        _r: AuthResource,
        _o: Option<Uuid>,
    ) -> Result<(), ApiError> {
        Ok(())
    }
}

struct DenyAll;
#[async_trait]
impl PolicyAuthorizer for DenyAll {
    async fn authorize(
        &self,
        _s: &AuthSubject,
        _a: AuthAction,
        _r: AuthResource,
        _o: Option<Uuid>,
    ) -> Result<(), ApiError> {
        Err(ApiError::forbidden("denied by policy"))
    }
}

struct NoExternal;
#[async_trait]
impl ExternalAuthenticator for NoExternal {
    async fn authenticate(&self, _c: &ExternalCredential) -> Result<Option<AuthSubject>, ApiError> {
        Ok(None)
    }
}

struct CaptureBus {
    tx: broadcast::Sender<PanelEvent>,
}
#[async_trait]
impl EventBus for CaptureBus {
    async fn publish(&self, event: PanelEvent) -> Result<(), ApiError> {
        let _ = self.tx.send(event);
        Ok(())
    }
    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        self.tx.subscribe()
    }
}

fn subject() -> AuthSubject {
    AuthSubject {
        user_id: Uuid::new_v4(),
        role: "user".to_owned(),
        tenant_id: None,
        scopes: vec![],
        auth_method: "test".to_owned(),
    }
}

// ---- seeding ---------------------------------------------------------------

#[allow(dead_code)]
struct World {
    db: DatabaseConnection,
    path: std::path::PathBuf,
    state: AppState,

    ws: Uuid,
    group_in: Uuid,
    node_in: Uuid,
    group_relay: Uuid,
    node_relay: Uuid,
    group_egress: Uuid,
    node_egress: Uuid,
    group_hybrid: Uuid,
    node_hybrid: Uuid,
    policy_id: Uuid,
    grant_id: Uuid,
}

impl World {
    async fn close(self) {
        let _ = self.db.close().await;
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
        }
    }
    fn routes(&self) -> RouteService {
        RouteService::from_state(&self.state)
    }
    fn quotas(&self) -> QuotaService {
        QuotaService::from_state(&self.state)
    }
}

async fn seed_workspace(db: &DatabaseConnection, id: Uuid, name: &str) {
    workspace::ActiveModel {
        id: Set(id),
        kind: Set("team".to_owned()),
        name: Set(name.to_owned()),
        status: Set("active".to_owned()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(db)
    .await
    .expect("workspace");
}

async fn seed_group(db: &DatabaseConnection, id: Uuid, name: &str, role: &str) {
    node_group::ActiveModel {
        id: Set(id),
        name: Set(name.to_owned()),
        role: Set(role.to_owned()),
        public_addrs: Set(None),
        billing_direction: Set("both_sum".to_owned()),
        multiplier_mode: Set("ingress_only".to_owned()),
        multiplier_bps: Set(10_000),
        overhead_factor_bps: Set(10_000),
        allow_private_targets: Set(false),
        source_policy: Set(None),
    }
    .insert(db)
    .await
    .expect("group");
}

async fn seed_node(
    db: &DatabaseConnection,
    id: Uuid,
    name: &str,
    pool: &str,
    reserved: &str,
    tunnel: &str,
) {
    node::ActiveModel {
        id: Set(id),
        origin: Set("local".to_owned()),
        peer_grant_id: Set(None),
        name: Set(name.to_owned()),
        status: Set("online".to_owned()),
        port_pool_spec: Set(pool.to_owned()),
        reserved_ports: Set(reserved.to_owned()),
        nat_port_map: Set(None),
        listen_ips: Set(json!(["0.0.0.0"])),
        public_addrs: Set(json!([])),
        tunnel_endpoint: Set(tunnel.rsplit_once(':').map_or(
            Value::Null,
            |(addr, port)| json!({"addr":addr,"port":port.parse::<u16>().unwrap()}),
        )),
        ed25519_pubkey: Set("aabbcc".to_owned()),
        monthly_traffic_limit_bytes: Set(None),
        billing_reset_day: Set(1),
        billing_timezone: Set("UTC".to_owned()),
        node_billing_direction: Set("nic_bidir_rx_plus_tx".to_owned()),
        over_limit_action: Set("alert".to_owned()),
        provider: Set(None),
        expires_at: Set(None),
        max_offline_secs: Set(None),
        min_retained_seq_id: Set(0),
        config_version: Set(0),
    }
    .insert(db)
    .await
    .expect("node");
}

async fn seed_member(db: &DatabaseConnection, group: Uuid, node_id: Uuid) {
    node_group_member::ActiveModel {
        group_id: Set(group),
        node_id: Set(node_id),
        weight: Set(100),
        priority: Set(0),
        is_backup: Set(false),
    }
    .insert(db)
    .await
    .expect("member");
}

#[derive(Clone)]
struct PolicySpec {
    max_rules: i32,
    max_ports: i32,
    allowed_ingress: Vec<Uuid>,
    allowed_egress: Vec<Uuid>,
    allow_direct: bool,
    allow_udp: bool,
}

impl Default for PolicySpec {
    fn default() -> Self {
        Self {
            max_rules: 0,
            max_ports: 0,
            allowed_ingress: vec![],
            allowed_egress: vec![],
            allow_direct: true,
            allow_udp: true,
        }
    }
}

async fn seed_policy_and_grant(
    db: &DatabaseConnection,
    ws: Uuid,
    spec: &PolicySpec,
    grant_expires: Option<chrono::DateTime<chrono::Utc>>,
) -> (Uuid, Uuid) {
    let policy_id = Uuid::new_v4();
    quota_policy::ActiveModel {
        id: Set(policy_id),
        name: Set("p".to_owned()),
        traffic_limit_bytes: Set(0),
        max_rules: Set(spec.max_rules),
        max_ports: Set(spec.max_ports),
        allowed_ingress_group_ids: Set(json!(spec.allowed_ingress)),
        allowed_egress_group_ids: Set(json!(spec.allowed_egress)),
        allow_direct: Set(spec.allow_direct),
        allow_udp: Set(spec.allow_udp),
        reset_cycle: Set("monthly".to_owned()),
        cutoff_mode: Set(CutoffMode::HardCut),
    }
    .insert(db)
    .await
    .expect("policy");
    let grant_id = Uuid::new_v4();
    quota_grant::ActiveModel {
        id: Set(grant_id),
        workspace_id: Set(ws),
        policy_id: Set(policy_id),
        total_bytes: Set(1_000_000),
        read_only: Set(false),
        used_bytes: Set(0),
        reset_at: Set(None),
        expires_at: Set(grant_expires),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(db)
    .await
    .expect("grant");
    (policy_id, grant_id)
}

async fn setup(spec: PolicySpec) -> World {
    let path = std::env::temp_dir().join(format!("relvo-05b-test-{}.db", Uuid::new_v4()));
    let url = format!("sqlite://{}", path.display());
    let db = connect_sqlite(&url).await.expect("connect");
    Migrator::up(&db, None).await.expect("migrate");

    let ws = Uuid::new_v4();
    seed_workspace(&db, ws, "ws").await;
    let group_in = Uuid::new_v4();
    seed_group(&db, group_in, "in", "ingress").await;
    let node_in = Uuid::new_v4();
    seed_node(
        &db,
        node_in,
        "n-in",
        "18000-18999",
        "18080",
        "ingress.example:9000",
    )
    .await;
    seed_member(&db, group_in, node_in).await;
    let group_relay = Uuid::new_v4();
    seed_group(&db, group_relay, "relay", "relay").await;
    let node_relay = Uuid::new_v4();
    seed_node(&db, node_relay, "n-relay", "", "", "relay.example:9001").await;
    seed_member(&db, group_relay, node_relay).await;
    let group_egress = Uuid::new_v4();
    seed_group(&db, group_egress, "egress", "egress").await;
    let node_egress = Uuid::new_v4();
    seed_node(&db, node_egress, "n-egress", "", "", "egress.example:9002").await;
    seed_member(&db, group_egress, node_egress).await;
    // node_in also sits in the egress group so the hop-to-ingress
    // loop case passes the role check and reaches loop detection.
    seed_member(&db, group_egress, node_in).await;
    let group_hybrid = Uuid::new_v4();
    seed_group(&db, group_hybrid, "hyb", "hybrid").await;
    let node_hybrid = Uuid::new_v4();
    seed_node(&db, node_hybrid, "n-hyb", "", "", "hybrid.example:9003").await;
    seed_member(&db, group_hybrid, node_hybrid).await;

    let (policy_id, grant_id) = seed_policy_and_grant(&db, ws, &spec, None).await;
    let (tx, _rx) = broadcast::channel::<PanelEvent>(64);
    let state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-secret-test",
    );
    World {
        db,
        path,
        state,

        ws,
        group_in,
        node_in,
        group_relay,
        node_relay,
        group_egress,
        node_egress,
        group_hybrid,
        node_hybrid,
        policy_id,
        grant_id,
    }
}

fn make_req(ws: Uuid, group: Uuid, matcher: &str) -> RouteCreateRequest {
    let v = json!({
        "workspace_id": ws,
        "ingress_group_id": group,
        "protocol": "tcp",
        "matcher_type": "port",
        "matcher_value": matcher,
        "targets": [{"host": "1.1.1.1", "port": 443}]
    });
    serde_json::from_value(v).expect("valid create request")
}

fn hop(index: u32, node_id: Uuid, endpoint: &str) -> HopDto {
    HopDto {
        hop_index: index,
        node_id,
        scheme: "tls".into(),
        endpoint: endpoint.into(),
        ..HopDto::default()
    }
}

async fn node_version(db: &DatabaseConnection, id: Uuid) -> i64 {
    node::Entity::find_by_id(id)
        .one(db)
        .await
        .expect("node query")
        .expect("node row")
        .config_version
}

fn code_of(err: &ApiError) -> ErrorCode {
    err.code
}

async fn adjust_ok(
    quotas: &QuotaService,
    id: Uuid,
    delta: i64,
) -> relvo_panel_core::dto::quota::QuotaGrantResponse {
    quotas
        .adjust_grant(id, &QuotaGrantAdjustRequest { delta_bytes: delta }, None)
        .await
        .expect("adjust")
}

// ---- tests -----------------------------------------------------------------

#[tokio::test]
async fn create_get_list_defaults_and_bumps() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut events = w.state.event_bus.subscribe();
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18100"), Some(Uuid::new_v4()))
        .await
        .expect("create");
    assert_eq!(created.traffic_used_bytes, 0);
    assert_eq!(created.lifecycle_state, RouteLifecycleState::Active);
    assert_eq!(
        (created.listen_port_start, created.listen_port_end),
        (18100, 18100)
    );
    assert_eq!(created.matcher_value, "18100");

    let fetched = svc.get(created.id).await.expect("get");
    assert_eq!(fetched.id, created.id);

    // Pending status rows exist for the ingress member; node version bumped.
    let status = svc.node_status(created.id).await.expect("status");
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].node_id, w.node_in);
    assert_eq!(node_version(&w.db, w.node_in).await, 1);

    // Publish seam fired post-commit.
    let ev = events.try_recv().expect("route.changed event");
    assert_eq!(ev.event_type, "route.changed");
    assert_eq!(ev.payload["route_id"], created.id.to_string());

    // Pagination: two more routes, page 2 of size 2 holds 1.
    for port in ["18101", "18102"] {
        svc.create(&make_req(w.ws, w.group_in, port), None)
            .await
            .expect("create more");
    }
    let page = PageQuery {
        page: Some(2),
        per_page: Some(2),
        q: None,
        sort: None,
    };
    let (items, total) = svc.list(Some(w.ws), &page).await.expect("list");
    assert_eq!(total, 3);
    assert_eq!(items.len(), 1);
    w.close().await;
}

#[tokio::test]
async fn matcher_input_persists_ports_and_never_repairs_incomplete_stored_ranges() {
    use relvo_panel_core::entity::route;
    use relvo_panel_core::hub::SnapshotSource;
    use relvo_panel_core::hub::snapshot_db::DbSnapshotSource;
    use sea_orm::{ConnectionTrait, Statement};

    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let source = DbSnapshotSource::new(w.db.clone(), "stored-listener-test");
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18100-18102"), None)
        .await
        .expect("create with only a port matcher");
    let row = route::Entity::find_by_id(created.id)
        .one(&w.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.guard_policy_json.listen_port_start, 18100);
    assert_eq!(row.guard_policy_json.listen_port_end, 18102);
    let snapshot = source.preview(w.node_in).await.expect("valid stored range");
    let rule = snapshot
        .rules
        .iter()
        .find(|rule| rule.rule_id == created.id.to_string())
        .unwrap();
    assert_eq!(
        (rule.listen_port_start, rule.listen_port_end),
        (18100, 18102)
    );

    for guard in [
        json!({}),
        json!({"listen_port_start":18100}),
        json!({"listen_port_end":18102}),
        json!({"listen_port_start":0,"listen_port_end":0}),
        json!({"listen_port_start":0,"listen_port_end":18102}),
        json!({"listen_port_start":18100,"listen_port_end":65536}),
        json!({"listen_port_start":18102,"listen_port_end":18100}),
    ] {
        let result =
            w.db.execute_raw(Statement::from_sql_and_values(
                w.db.get_database_backend(),
                "UPDATE route SET guard_policy_json=? WHERE id=?",
                [guard.into(), created.id.into()],
            ))
            .await
            .unwrap();
        assert_eq!(result.rows_affected(), 1);
        assert!(svc.get(created.id).await.is_err());
        assert_eq!(source.preview(w.node_in).await.unwrap().rules.len(), 0);
    }
    w.close().await;
}

#[tokio::test]
async fn invalid_stored_hops_never_become_a_direct_route_on_read_or_edit() {
    use relvo_panel_core::entity::route;

    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .unwrap();
    assert!(svc.get(created.id).await.unwrap().hops.is_empty());
    let version = node_version(&w.db, w.node_in).await;
    let mut events = w.state.event_bus.subscribe();
    let edit = RouteUpdateRequest {
        remark: Some("new remark".into()),
        ..RouteUpdateRequest::default()
    };
    let mut missing = json!({
        "node_id": w.node_egress, "hop_index": 0, "endpoint": "egress.example:9002"
    });
    let mut obsolete = missing.clone();
    obsolete["scheme"] = json!("tls");
    obsolete["scheme_kind"] = json!(1);
    let missing_scheme = json!([missing]);
    missing["scheme"] = json!(" ");
    for invalid in [
        json!({"bad": "shape"}),
        missing_scheme,
        json!([missing]),
        json!([obsolete]),
        json!([hop(0, Uuid::nil(), "egress.example:9002")]),
        json!([hop(1, w.node_egress, "egress.example:9002")]),
        json!([{"node_id":w.node_egress,"hop_index":0,"scheme":"raw","endpoint":"egress.example:9002"}]),
        json!([{"node_id":w.node_egress,"hop_index":0,"scheme":"invalid!","endpoint":"egress.example:9002"}]),
        json!([{"node_id":w.node_egress,"hop_index":0,"scheme":"cdn_wss","endpoint":"egress.example:9002/a#b"}]),
    ] {
        route::ActiveModel {
            id: Set(created.id),
            hops_json: Set(invalid.clone()),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .unwrap();
        assert_eq!(
            svc.get(created.id).await.unwrap_err().code,
            ErrorCode::ValidationFailed
        );
        assert!(svc.list(Some(w.ws), &PageQuery::default()).await.is_err());
        assert_eq!(
            svc.update(created.id, &edit, None).await.unwrap_err().code,
            ErrorCode::ValidationFailed
        );
        let stored = route::Entity::find_by_id(created.id)
            .one(&w.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.hops_json, invalid);
        assert_eq!(stored.remark, created.remark);
        assert_eq!(node_version(&w.db, w.node_in).await, version);
        assert!(events.try_recv().is_err());
    }
    w.close().await;
}

#[tokio::test]
async fn http_port_map_modes_reach_the_correct_data_plane_targets() {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use relvo_core::port_range::expand_rule_ports;
    use relvo_panel_core::hub::SnapshotSource;
    use relvo_panel_core::hub::snapshot_db::DbSnapshotSource;
    use tower::ServiceExt as _;

    let w = setup(PolicySpec::default()).await;
    let app = relvo_panel_core::routes::routes::router()
        .with_state(w.state.clone())
        .layer(axum::Extension(subject()));
    let source = DbSnapshotSource::new(w.db.clone(), "port-map-test");

    for (mode, range, expected) in [
        (
            "one_to_one",
            "18100-18102",
            [(18100, 8443), (18101, 8444), (18102, 8445)],
        ),
        (
            "many_to_one",
            "18103-18105",
            [(18103, 8443), (18104, 8443), (18105, 8443)],
        ),
    ] {
        let request = json!({
            "workspace_id": w.ws,
            "ingress_group_id": w.group_in,
            "protocol": "tcp_udp",
            "matcher_type": "port",
            "matcher_value": range,
            "port_map_mode": mode,
            "targets": [{"host": "1.1.1.1", "port": 8443}]
        });
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/v1/routes")
                    .header("content-type", "application/json")
                    .body(Body::from(request.to_string()))
                    .expect("request"),
            )
            .await
            .expect("create route");
        assert_eq!(response.status(), StatusCode::CREATED, "{mode}");
        let bytes = to_bytes(response.into_body(), 65536).await.expect("body");
        let body: Value = serde_json::from_slice(&bytes).expect("create response");
        let id = body["data"]["id"].as_str().expect("route id");
        assert_eq!(body["data"]["port_map_mode"], mode);

        let snap = source.preview(w.node_in).await.expect("node snapshot");
        let rule = snap.rules.iter().find(|r| r.rule_id == id).expect("rule");
        let target = rule.targets.first().expect("rule target");
        let pairs = expand_rule_ports(rule, target.port, 3).expect("expand wire rule");
        assert_eq!(pairs.as_slice(), &expected, "{mode}");
    }
    w.close().await;
}

#[tokio::test]
async fn port_conflict_proto_matrix() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let first = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect("tcp create");

    let err = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect_err("tcp+tcp conflict");
    assert_eq!(code_of(&err), ErrorCode::Conflict);
    assert_eq!(err.code.status_code(), axum::http::StatusCode::CONFLICT);
    assert_eq!(
        err.params.get("conflicting_route_id"),
        Some(&first.id.to_string())
    );

    // Same port UDP is disjoint from TCP.
    let mut udp = make_req(w.ws, w.group_in, "18100");
    udp.protocol = Protocol::Udp;
    svc.create(&udp, None).await.expect("udp same port ok");

    // tcp_udp overlaps both.
    let mut both = make_req(w.ws, w.group_in, "18100");
    both.protocol = Protocol::TcpUdp;
    let err = svc.create(&both, None).await.expect_err("tcp_udp conflict");
    assert_eq!(code_of(&err), ErrorCode::Conflict);

    // Range overlap conflicts too.
    let mut range = make_req(w.ws, w.group_in, "18099-18105");
    range.protocol = Protocol::Tcp;
    let err = svc.create(&range, None).await.expect_err("range overlap");
    assert_eq!(code_of(&err), ErrorCode::Conflict);
    w.close().await;
}

#[tokio::test]
async fn incompatible_udp_tunnel_writes_fail_without_changing_direct_routes() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let held = node_version(&w.db, w.node_egress).await;
    let mut events = w.state.event_bus.subscribe();
    for (proto, port) in [(Protocol::Udp, "18100"), (Protocol::TcpUdp, "18101")] {
        // UDP requires contiguous hop indices starting at zero. A combined
        // TCP/UDP rule cannot use a tunnel even with a well-formed hop.
        let first = u32::from(proto == Protocol::Udp);
        let route_hops = vec![hop(first, w.node_egress, "egress.example:9002")];
        let mut req = make_req(w.ws, w.group_in, port);
        req.protocol = proto;
        if proto == Protocol::Udp {
            req.outbound_proxy_protocol = relvo_panel_core::dto::enums::OutboundProxyProto::V2;
        }
        req.hops.clone_from(&route_hops);
        let denied = svc.create(&req, None).await.unwrap_err();
        assert_eq!(denied.code, ErrorCode::ValidationFailed);
        assert_eq!(
            denied.params.get("field").map(String::as_str),
            Some("protocol")
        );
        assert_eq!(
            denied.params.get("reason_code").map(String::as_str),
            Some("signed_tunnel_udp_unavailable")
        );
        assert_eq!(denied.message, relvo_proto::SIGNED_TUNNEL_UDP_UNAVAILABLE);
        assert!(
            events.try_recv().is_err(),
            "rejected creation must not publish an update"
        );

        req.hops.clear();
        let direct = svc
            .create(&req, None)
            .await
            .expect("direct UDP is still supported");
        assert_eq!(direct.protocol, proto);
        let event = events
            .try_recv()
            .expect("only the successful direct creation publishes");
        assert_eq!(event.event_type, "route.changed");
        let direct_version = node_version(&w.db, w.node_in).await;
        let patch = RouteUpdateRequest {
            hops: Some(route_hops),
            ..Default::default()
        };
        let denied = svc.update(direct.id, &patch, None).await.unwrap_err();
        assert_eq!(denied.code, ErrorCode::ValidationFailed);
        assert_eq!(denied.message, relvo_proto::SIGNED_TUNNEL_UDP_UNAVAILABLE);
        let saved = svc.get(direct.id).await.unwrap();
        assert_eq!(saved.protocol, proto);
        assert!(saved.hops.is_empty());
        assert_eq!(node_version(&w.db, w.node_in).await, direct_version);
        assert_eq!(node_version(&w.db, w.node_egress).await, held);
        assert!(
            events.try_recv().is_err(),
            "rejected edit must not publish a change"
        );
    }
    w.close().await;
}

#[tokio::test]
async fn managed_udp_tunnel_accepts_native_single_target_and_updates() {
    let w = setup(PolicySpec::default()).await;
    udp_placement::enroll_path(&w).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.protocol = Protocol::Udp;
    req.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    let saved = svc.create(&req, None).await.unwrap();
    assert_eq!(saved.protocol, Protocol::Udp);
    assert_eq!(saved.hops.len(), 1);
    let mut targets = req.targets;
    targets[0].host = "target.example.test".into();
    let patch = RouteUpdateRequest {
        targets: Some(targets),
        ..Default::default()
    };
    svc.update(saved.id, &patch, None).await.unwrap();
    let changed = svc.get(saved.id).await.unwrap();
    assert_eq!(changed.targets[0].host, "target.example.test");
    assert_eq!(changed.hops.len(), 1);
    w.close().await;
}

#[tokio::test]
async fn range_expansion_and_matcher_validation() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();

    let err = svc
        .create(&make_req(w.ws, w.group_in, "18000-18256"), None)
        .await
        .expect_err("257 expanded rejected");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);

    let ok = svc
        .create(&make_req(w.ws, w.group_in, "18100-18109"), None)
        .await
        .expect("range of 10 ok");
    assert_eq!((ok.listen_port_start, ok.listen_port_end), (18100, 18109));

    let err = svc
        .create(&make_req(w.ws, w.group_in, "not-a-port"), None)
        .await
        .expect_err("garbage matcher rejected");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);

    // Reserved port (18080 on the ingress node) rejected for pinned create.
    let mut pinned = make_req(w.ws, w.group_in, "18080");
    pinned.pinned_ingress_node_id = Some(w.node_in);
    let err = svc.create(&pinned, None).await.expect_err("reserved port");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);

    // Outside the ingress pool rejected.
    let err = svc
        .create(&make_req(w.ws, w.group_in, "17000"), None)
        .await
        .expect_err("outside pool");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);

    // SNI matcher validation.
    let mut sni = make_req(w.ws, w.group_in, "svc.example.com");
    sni.matcher_type = MatcherType::TlsSni;
    sni.listen_port_start = 18443;
    sni.listen_port_end = 18443;
    let created = svc.create(&sni, None).await.expect("sni create ok");
    assert_eq!(created.matcher_value, "svc.example.com");

    let mut bad_sni = make_req(w.ws, w.group_in, "bad host!");
    bad_sni.matcher_type = MatcherType::TlsSni;
    bad_sni.listen_port_start = 18444;
    bad_sni.listen_port_end = 18444;
    let err = svc.create(&bad_sni, None).await.expect_err("bad sni");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);
    w.close().await;
}

#[tokio::test]
async fn quota_caps_cumulative() {
    let spec = PolicySpec {
        max_ports: 10,
        ..PolicySpec::default()
    };
    let w = setup(spec).await;
    let svc = w.routes();
    svc.create(&make_req(w.ws, w.group_in, "18100-18105"), None)
        .await
        .expect("6 ports");
    let err = svc
        .create(&make_req(w.ws, w.group_in, "18110-18114"), None)
        .await
        .expect_err("6+5 > 10 cumulative rejected");
    assert_eq!(code_of(&err), ErrorCode::QuotaExceeded);
    assert_eq!(
        err.code.status_code(),
        axum::http::StatusCode::PAYMENT_REQUIRED
    );
    svc.create(&make_req(w.ws, w.group_in, "18110-18113"), None)
        .await
        .expect("6+4 = 10 ok");
    w.close().await;

    let w = setup(PolicySpec {
        max_rules: 1,
        ..PolicySpec::default()
    })
    .await;
    let svc = w.routes();
    svc.create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect("first rule");
    let err = svc
        .create(&make_req(w.ws, w.group_in, "18101"), None)
        .await
        .expect_err("second rule exceeds max_rules=1");
    assert_eq!(code_of(&err), ErrorCode::QuotaExceeded);
    w.close().await;
}

#[tokio::test]
async fn pool_intersection_auto_allocate() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    // Second ingress node with overlapping pool.
    let node2 = Uuid::new_v4();
    seed_node(
        &w.db,
        node2,
        "n-in2",
        "18050-18149",
        "18120",
        "in2.example:9000",
    )
    .await;
    seed_member(&w.db, w.group_in, node2).await;
    // Intersection = 18050..18149 minus reserved {18080, 18120}.
    // Occupy 18050 pinned to node_in.
    let mut occ = make_req(w.ws, w.group_in, "18050");
    occ.pinned_ingress_node_id = Some(w.node_in);
    svc.create(&occ, None).await.expect("occupy 18050");

    let mut auto = make_req(w.ws, w.group_in, "");
    auto.listen_port_start = 0;
    auto.listen_port_end = 0;
    let allocated = svc.create(&auto, None).await.expect("auto allocate");
    assert_eq!(allocated.listen_port_start, 18051);
    assert_eq!(allocated.listen_port_end, 18051);
    w.close().await;
}

#[tokio::test]
async fn loop_rejections_and_via_ok() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();

    // Self-loop: adjacent repeat of the hybrid node.
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.hops = vec![
        hop(0, w.node_hybrid, "hybrid.example:9100"),
        hop(1, w.node_hybrid, "hybrid.example:9101"),
    ];
    let err = svc.create(&req, None).await.expect_err("self loop");
    assert_eq!(code_of(&err), ErrorCode::LoopDetected);

    // Cycle: hybrid -> egress -> hybrid.
    let mut req = make_req(w.ws, w.group_in, "18101");
    req.hops = vec![
        hop(0, w.node_hybrid, "hybrid.example:9100"),
        hop(1, w.node_egress, "egress.example:9101"),
        hop(2, w.node_hybrid, "hybrid.example:9102"),
    ];
    let err = svc.create(&req, None).await.expect_err("cycle");
    assert_eq!(code_of(&err), ErrorCode::LoopDetected);

    // >3 hops rejected as validation.
    let mut req = make_req(w.ws, w.group_in, "18102");
    req.hops = vec![
        hop(0, w.node_hybrid, "hybrid.example:9200"),
        hop(1, w.node_relay, "relay.example:9201"),
        hop(2, w.node_egress, "egress.example:9202"),
        hop(3, w.node_hybrid, "hybrid.example:9203"),
    ];
    let err = svc.create(&req, None).await.expect_err("4 hops");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);

    // via == own endpoint is a direct dial: Ok.
    let mut req = make_req(w.ws, w.group_in, "18103");
    let mut h = hop(0, w.node_egress, "egress.example:9300");
    h.via_endpoint = "egress.example:9300".to_owned();
    req.hops = vec![h];
    svc.create(&req, None).await.expect("via==own ok");

    // Dialing back through the pinned ingress endpoint creates a cycle.
    let mut req = make_req(w.ws, w.group_in, "18104");
    req.pinned_ingress_node_id = Some(w.node_in);
    let mut h = hop(0, w.node_egress, "egress.example:9400");
    h.via_endpoint = "ingress.example:9000".to_owned();
    req.hops = vec![h];
    let err = svc
        .create(&req, None)
        .await
        .expect_err("dial-back to ingress");
    assert_eq!(code_of(&err), ErrorCode::LoopDetected);

    // Hop to the pinned ingress node itself: self-loop.
    let mut req = make_req(w.ws, w.group_in, "18105");
    req.pinned_ingress_node_id = Some(w.node_in);
    req.hops = vec![hop(0, w.node_in, "ingress.example:9500")];
    let err = svc
        .create(&req, None)
        .await
        .expect_err("hop to ingress node");
    assert_eq!(
        code_of(&err),
        ErrorCode::LoopDetected,
        "ingress/hybrid role check may preempt: {err:?}"
    );
    w.close().await;
}

#[tokio::test]
async fn suspended_route_holds_ports() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect("create");
    let suspended = svc.suspend(created.id, None).await.expect("suspend");
    assert_eq!(suspended.lifecycle_state, RouteLifecycleState::Suspended);
    // Idempotent second suspend.
    let again = svc.suspend(created.id, None).await.expect("suspend again");
    assert_eq!(again.lifecycle_state, RouteLifecycleState::Suspended);

    let err = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect_err("suspended still holds port");
    assert_eq!(code_of(&err), ErrorCode::Conflict);

    let resumed = svc.resume(created.id, None).await.expect("resume");
    assert_eq!(resumed.lifecycle_state, RouteLifecycleState::Active);

    svc.delete(created.id, None).await.expect("delete frees");
    svc.create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect("port free after delete");
    w.close().await;
}

#[tokio::test]
async fn quota_allowlist_udp_direct_denials() {
    let other_group = Uuid::new_v4();
    let w = setup(PolicySpec {
        allowed_ingress: vec![other_group],
        ..PolicySpec::default()
    })
    .await;
    let svc = w.routes();
    seed_group(&w.db, other_group, "other", "ingress").await;
    let err = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect_err("ingress not in allowlist");
    assert_eq!(code_of(&err), ErrorCode::Forbidden);
    assert_eq!(err.params.get("kind"), Some(&"ingress".to_owned()));
    w.close().await;

    let w = setup(PolicySpec {
        allow_udp: false,
        allow_direct: false,
        ..PolicySpec::default()
    })
    .await;
    let svc = w.routes();
    udp_placement::enroll_path(&w).await;
    let mut udp = make_req(w.ws, w.group_in, "18100");
    udp.protocol = Protocol::Udp;
    udp.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    let err = svc.create(&udp, None).await.expect_err("udp denied");
    assert_eq!(code_of(&err), ErrorCode::Forbidden);

    let direct = make_req(w.ws, w.group_in, "18101");
    let err = svc.create(&direct, None).await.expect_err("direct denied");
    assert_eq!(code_of(&err), ErrorCode::Forbidden);
    let mut with_hop = make_req(w.ws, w.group_in, "18101");
    with_hop.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    svc.create(&with_hop, None)
        .await
        .expect("hop route allowed");
    w.close().await;
}

#[tokio::test]
async fn legacy_reverse_and_sni_rules_need_repair_before_resume() {
    use relvo_panel_core::entity::route;
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let saved = svc
        .create(&make_req(w.ws, w.group_in, "18110"), None)
        .await
        .unwrap();
    svc.suspend(saved.id, None).await.unwrap();
    for (direction, matcher, value, expected) in [
        ("reverse", "port", "18110", "direction"),
        ("forward", "tls_sni", "*.example.org", "matcher_value"),
    ] {
        route::ActiveModel {
            id: Set(saved.id),
            direction: Set(direction.into()),
            matcher_type: Set(matcher.into()),
            matcher_value: Set(value.into()),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .unwrap();
        let before = node_version(&w.db, w.node_in).await;
        let error = svc.resume(saved.id, None).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::ValidationFailed);
        assert!(error.params.contains_key(expected));
        assert_eq!(node_version(&w.db, w.node_in).await, before);
    }
    let repair = RouteUpdateRequest {
        matcher_value: Some("app.example.org".into()),
        ..Default::default()
    };
    svc.update(saved.id, &repair, None).await.unwrap();
    assert_eq!(
        svc.resume(saved.id, None).await.unwrap().matcher_value,
        "app.example.org"
    );
    w.close().await;
}

#[tokio::test]
async fn proxy_protocol_must_match_transport_and_have_trusted_sources() {
    use relvo_panel_core::dto::{OutboundProxyProto, ProxyProtoMode};
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18110");
    req.outbound_proxy_protocol = OutboundProxyProto::V1;
    for protocol in [Protocol::Udp, Protocol::TcpUdp] {
        req.protocol = protocol;
        assert_eq!(
            svc.create(&req, None).await.unwrap_err().code,
            ErrorCode::ValidationFailed
        );
    }
    req.outbound_proxy_protocol = OutboundProxyProto::Off;
    req.inbound_proxy_protocol = ProxyProtoMode::V1;
    req.trusted_proxies = vec!["192.0.2.1/32".into()];
    for protocol in [Protocol::Udp, Protocol::TcpUdp] {
        req.protocol = protocol;
        assert_eq!(
            svc.create(&req, None).await.unwrap_err().code,
            ErrorCode::ValidationFailed
        );
    }
    req.trusted_proxies.clear();
    req.protocol = Protocol::Tcp;
    req.outbound_proxy_protocol = OutboundProxyProto::V1;
    req.inbound_proxy_protocol = ProxyProtoMode::V2;
    assert_eq!(
        svc.create(&req, None).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    req.trusted_proxies = vec![
        " 192.0.2.1 ".into(),
        "192.0.2.1/32".into(),
        "2001:db8::1".into(),
    ];
    let saved = svc.create(&req, None).await.unwrap();
    assert_eq!(saved.trusted_proxies, ["192.0.2.1/32", "2001:db8::1/128"]);
    assert_eq!(saved.outbound_proxy_protocol, OutboundProxyProto::V1);
    assert_eq!(saved.inbound_proxy_protocol, ProxyProtoMode::V2);
    req.matcher_value = "18111".into();
    req.protocol = Protocol::TcpUdp;
    req.inbound_proxy_protocol = ProxyProtoMode::Auto;
    req.outbound_proxy_protocol = OutboundProxyProto::V2;
    let dual = svc.create(&req, None).await.unwrap();
    assert_eq!(dual.protocol, Protocol::TcpUdp);
    assert_eq!(dual.outbound_proxy_protocol, OutboundProxyProto::V2);
    w.close().await;
}

#[tokio::test]
async fn multiplier_zero_gate_and_ssrf_targets() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.multiplier_override_bps = Some(0);
    let err = svc
        .create(&req, None)
        .await
        .expect_err("0x requires confirm");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);
    assert!(err.params.contains_key("multiplier_override_bps"));
    req.confirm_free_rate = true;
    let free = svc
        .create(&req, None)
        .await
        .expect("explicitly confirmed free traffic");
    assert_eq!(free.multiplier_override_bps, Some(0));
    let edit = RouteUpdateRequest {
        multiplier_override_bps: Some(Some(0)),
        ..Default::default()
    };
    assert_eq!(
        svc.update(free.id, &edit, None).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    svc.delete(free.id, None).await.unwrap();

    let mut req = make_req(w.ws, w.group_in, "18100");
    req.multiplier_override_bps = Some(-1);
    let err = svc.create(&req, None).await.expect_err("negative bps");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);

    let mut req = make_req(w.ws, w.group_in, "18100");
    req.multiplier_override_bps = Some(5000);
    svc.create(&req, None).await.expect("positive override ok");

    // SSRF literal metadata IP without allow_private_lan.
    let mut req = make_req(w.ws, w.group_in, "18110");
    req.targets = vec![TargetDto {
        host: "169.254.169.254".to_owned(),
        port: 80,
        weight: 1,
        dns_policy: None,
        allow_private_lan: false,
    }];
    let err = svc
        .create(&req, None)
        .await
        .expect_err("metadata ip blocked");
    assert_eq!(code_of(&err), ErrorCode::SsrfBlocked);

    let mut req = make_req(w.ws, w.group_in, "18110");
    req.targets = vec![TargetDto {
        host: "10.0.0.5".to_owned(),
        port: 80,
        weight: 1,
        dns_policy: None,
        allow_private_lan: true,
    }];
    req.guard.block_ssrf_private = true;
    assert_eq!(
        svc.create(&req, None).await.unwrap_err().code,
        ErrorCode::SsrfBlocked
    );
    req.guard.block_ssrf_private = false;
    svc.create(&req, None)
        .await
        .expect("private lan allowed when flagged");
    w.close().await;
}

#[tokio::test]
async fn grant_resolution_earliest_expiry_governs_caps() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    // Restrictive policy on a grant expiring sooner wins over the
    // permanent generous grant seeded by setup().
    let restrictive = PolicySpec {
        max_ports: 5,
        ..PolicySpec::default()
    };
    seed_policy_and_grant(
        &w.db,
        w.ws,
        &restrictive,
        Some(chrono::Utc::now() + chrono::Duration::days(1)),
    )
    .await;
    let err = svc
        .create(&make_req(w.ws, w.group_in, "18100-18105"), None)
        .await
        .expect_err("earliest-expiry policy caps at 5 ports");
    assert_eq!(code_of(&err), ErrorCode::QuotaExceeded);
    svc.create(&make_req(w.ws, w.group_in, "18100-18104"), None)
        .await
        .expect("5 ports ok");

    // Workspace whose only grant is expired: fail closed.
    let ws2 = Uuid::new_v4();
    seed_workspace(&w.db, ws2, "ws2").await;
    seed_policy_and_grant(
        &w.db,
        ws2,
        &PolicySpec::default(),
        Some(chrono::Utc::now() - chrono::Duration::days(1)),
    )
    .await;
    let err = svc
        .create(&make_req(ws2, w.group_in, "18200"), None)
        .await
        .expect_err("expired grant fails closed");
    assert_eq!(code_of(&err), ErrorCode::QuotaExceeded);

    // No grants at all: unlimited (headless per-route mode).
    let ws3 = Uuid::new_v4();
    seed_workspace(&w.db, ws3, "ws3").await;
    svc.create(&make_req(ws3, w.group_in, "18201"), None)
        .await
        .expect("no-grant workspace unlimited");
    w.close().await;
}

#[tokio::test]
async fn batch_atomic_rolls_back_best_effort_partial() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let atomic = BatchRoutesRequest {
        mode: BatchMode::Atomic,
        items: vec![
            make_req(w.ws, w.group_in, "18100"),
            make_req(w.ws, w.group_in, "18100"),
        ],
    };
    let err = svc
        .batch(&atomic, None)
        .await
        .expect_err("atomic dup fails");
    assert_eq!(code_of(&err), ErrorCode::Conflict);
    let (_, total) = svc
        .list(Some(w.ws), &PageQuery::default())
        .await
        .expect("list after rollback");
    assert_eq!(total, 0, "atomic batch must roll back fully");

    let best = BatchRoutesRequest {
        mode: BatchMode::BestEffort,
        items: vec![
            make_req(w.ws, w.group_in, "18100"),
            make_req(w.ws, w.group_in, "18000-18256"),
            make_req(w.ws, w.group_in, "18101"),
        ],
    };
    let resp = svc.batch(&best, None).await.expect("best effort");
    assert_eq!(resp.results.len(), 3);
    assert!(resp.results[0].ok && resp.results[0].route_id.is_some());
    assert!(!resp.results[1].ok);
    assert_eq!(
        resp.results[1].error.as_ref().expect("err body").code,
        ErrorCode::ValidationFailed
    );
    assert!(resp.results[2].ok);
    let (_, total) = svc
        .list(Some(w.ws), &PageQuery::default())
        .await
        .expect("list");
    assert_eq!(total, 2);
    w.close().await;
}

#[tokio::test]
async fn update_traffic_adjust_and_extend() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect("create");
    let v1 = node_version(&w.db, w.node_in).await;

    let patch = RouteUpdateRequest {
        remark: Some("hello".into()),
        matcher_value: Some("18200".into()),
        listen_port_start: Some(18200),
        listen_port_end: Some(18200),
        ..RouteUpdateRequest::default()
    };
    let updated = svc.update(created.id, &patch, None).await.expect("update");
    assert_eq!(updated.remark, "hello");
    assert_eq!(updated.listen_port_start, 18200);
    assert_eq!(
        updated.traffic_used_bytes, 0,
        "update must not touch counter"
    );
    assert_eq!(node_version(&w.db, w.node_in).await, v1 + 1);

    let adj = svc
        .adjust_traffic(
            created.id,
            &TrafficAdjustRequest {
                delta_bytes: Some(100),
                reset_used: None,
            },
            None,
        )
        .await
        .expect("adjust +100");
    assert_eq!(adj.traffic_used_bytes, 100);
    let err = svc
        .adjust_traffic(
            created.id,
            &TrafficAdjustRequest {
                delta_bytes: Some(-101),
                reset_used: None,
            },
            None,
        )
        .await
        .expect_err("adjust below zero");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);
    let reset = svc
        .adjust_traffic(
            created.id,
            &TrafficAdjustRequest {
                delta_bytes: None,
                reset_used: Some(true),
            },
            None,
        )
        .await
        .expect("reset used");
    assert_eq!(reset.traffic_used_bytes, 0);

    let extended = svc
        .extend(
            created.id,
            &RouteExtendRequest {
                extend_days: Some(30),
                expires_at: None,
            },
            None,
        )
        .await
        .expect("extend");
    let exp = extended.expires_at.expect("expiry set");
    assert!(exp > chrono::Utc::now() + chrono::Duration::days(29));
    w.close().await;
}

#[tokio::test]
async fn quota_policy_validation() {
    let w = setup(PolicySpec::default()).await;
    let quotas = w.quotas();
    let mut bad = QuotaPolicyCreateRequest {
        name: "x".to_owned(),
        traffic_limit_bytes: 0,
        max_rules: -1,
        max_ports: 0,
        allowed_ingress_group_ids: vec![],
        allowed_egress_group_ids: vec![],
        allow_direct: true,
        allow_udp: true,
        reset_cycle: ResetCycle::default(),
        cutoff_mode: CutoffMode::default(),
    };
    let err = quotas
        .create_policy(&bad, None)
        .await
        .expect_err("negative max_rules");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);
    bad.max_rules = 0;
    bad.allowed_ingress_group_ids = vec![Uuid::new_v4()];
    let err = quotas
        .create_policy(&bad, None)
        .await
        .expect_err("unknown group in allowlist");
    assert_eq!(code_of(&err), ErrorCode::NotFound);
    w.close().await;
}
#[tokio::test]
async fn quota_policy_and_grant_crud() {
    let w = setup(PolicySpec::default()).await;
    let quotas = w.quotas();
    let grant = quotas
        .create_grant(
            &QuotaGrantCreateRequest {
                workspace_id: w.ws,
                policy_id: w.policy_id,
                total_bytes: 500,
                expires_at: None,
                external_ref: Some("g-1".to_owned()),
                metadata: None,
            },
            None,
        )
        .await
        .expect("create grant");
    assert_eq!(grant.used_bytes, 0);

    let dup = quotas
        .create_grant(
            &QuotaGrantCreateRequest {
                workspace_id: w.ws,
                policy_id: w.policy_id,
                total_bytes: 1,
                expires_at: None,
                external_ref: Some("g-1".to_owned()),
                metadata: None,
            },
            None,
        )
        .await
        .expect_err("dup external_ref");
    assert_eq!(code_of(&dup), ErrorCode::Conflict);

    let missing_ws = quotas
        .create_grant(
            &QuotaGrantCreateRequest {
                workspace_id: Uuid::new_v4(),
                policy_id: w.policy_id,
                total_bytes: 1,
                expires_at: None,
                external_ref: None,
                metadata: None,
            },
            None,
        )
        .await
        .expect_err("missing workspace");
    assert_eq!(code_of(&missing_ws), ErrorCode::NotFound);

    let adjusted = adjust_ok(&quotas, grant.id, 200).await;
    assert_eq!(adjusted.used_bytes, 200);
    let err = quotas
        .adjust_grant(
            grant.id,
            &QuotaGrantAdjustRequest { delta_bytes: -201 },
            None,
        )
        .await
        .expect_err("adjust below zero");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);

    let extended = quotas
        .extend_grant(
            grant.id,
            &QuotaGrantExtendRequest {
                extend_days: Some(10),
                expires_at: None,
            },
            None,
        )
        .await
        .expect("extend grant");
    assert!(extended.expires_at.is_some());

    let reset = quotas
        .reset_grant(grant.id, &QuotaGrantResetRequest {}, None)
        .await
        .expect("reset grant");
    assert_eq!(reset.used_bytes, 0);
    assert!(reset.reset_at.is_some(), "monthly cycle sets reset_at");

    let (grants, total) = quotas
        .list_grants(Some(w.ws), &PageQuery::default())
        .await
        .expect("list grants");
    assert_eq!(total, 2, "seeded grant + g-1");
    assert!(grants.iter().any(|g| g.id == grant.id));

    let err = quotas
        .delete_policy(w.policy_id, None)
        .await
        .expect_err("policy still referenced");
    assert_eq!(code_of(&err), ErrorCode::Conflict);

    quotas
        .delete_grant(grant.id, None)
        .await
        .expect("delete grant");
    let err = quotas.get_grant(grant.id).await.expect_err("grant gone");
    assert_eq!(code_of(&err), ErrorCode::NotFound);
    w.close().await;
}

#[tokio::test]
async fn http_routes_smoke_and_authorizer_deny() {
    use axum::body::to_bytes;
    use axum::http::{Request, StatusCode as HttpStatus};
    use tower::ServiceExt as _;

    let w = setup(PolicySpec::default()).await;
    let app = relvo_panel_core::routes::routes::router()
        .merge(relvo_panel_core::routes::quotas::router())
        .with_state(w.state.clone())
        .layer(axum::Extension(subject()));

    let body = json!({
        "workspace_id": w.ws,
        "ingress_group_id": w.group_in,
        "protocol": "tcp",
        "matcher_type": "port",
        "matcher_value": "18100",
        "targets": [{"host": "1.1.1.1", "port": 443}]
    })
    .to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/routes")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.clone()))
                .expect("request"),
        )
        .await
        .expect("oneshot create");
    assert_eq!(resp.status(), HttpStatus::CREATED);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert!(v["data"]["id"].is_string(), "envelope data.id: {v}");

    // Duplicate port over HTTP -> 409 frozen envelope.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/routes")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("oneshot conflict");
    assert_eq!(resp.status(), HttpStatus::CONFLICT);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(v["code"], "CONFLICT");

    // List over HTTP.
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/routes?workspace_id={}", w.ws))
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("oneshot list");
    assert_eq!(resp.status(), HttpStatus::OK);

    // Deny-all authorizer fails closed even with a subject present.
    let (tx, _rx) = broadcast::channel::<PanelEvent>(8);
    let mut deny_state = w.state.clone();
    deny_state.authorizer = Arc::new(DenyAll);
    let _ = tx;
    let app = relvo_panel_core::routes::routes::router()
        .with_state(deny_state)
        .layer(axum::Extension(subject()));
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/routes")
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("oneshot deny");
    assert_eq!(resp.status(), HttpStatus::FORBIDDEN);
    w.close().await;
}

#[tokio::test]
async fn pinned_node_membership_and_missing_refs() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    // Pinned node exists but is not a member of the ingress group.
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.pinned_ingress_node_id = Some(w.node_relay);
    let err = svc.create(&req, None).await.expect_err("pinned not member");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);

    // Missing workspace -> 404.
    let req = make_req(Uuid::new_v4(), w.group_in, "18100");
    let err = svc.create(&req, None).await.expect_err("missing workspace");
    assert_eq!(code_of(&err), ErrorCode::NotFound);

    // Missing ingress group -> 404.
    let req = make_req(w.ws, Uuid::new_v4(), "18100");
    let err = svc.create(&req, None).await.expect_err("missing group");
    assert_eq!(code_of(&err), ErrorCode::NotFound);

    // Import references survive a read by ID and remain unique in this workspace.
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.external_ref = Some("ext-1".to_owned());
    let created = svc.create(&req, None).await.expect("create with reference");
    let found = svc.get(created.id).await.expect("get by ID");
    assert_eq!(found.external_ref, req.external_ref);
    let mut dup = make_req(w.ws, w.group_in, "18101");
    dup.external_ref = Some("ext-1".to_owned());
    let err = svc.create(&dup, None).await.expect_err("dup external_ref");
    assert_eq!(code_of(&err), ErrorCode::Conflict);

    // Role enum import sanity (group fixtures use ER vocabulary).
    assert_eq!(
        serde_json::to_value(NodeGroupRole::Hybrid).expect("ser"),
        json!("hybrid")
    );
    w.close().await;
}

struct WsScopedAuthorizer {
    allowed: Uuid,
}

#[async_trait]
impl PolicyAuthorizer for WsScopedAuthorizer {
    async fn authorize(
        &self,
        _s: &AuthSubject,
        _a: AuthAction,
        _r: AuthResource,
        owner_id: Option<Uuid>,
    ) -> Result<(), ApiError> {
        if owner_id == Some(self.allowed) {
            Ok(())
        } else {
            Err(ApiError::forbidden("workspace scope denied"))
        }
    }
}

async fn set_group_bps(db: &DatabaseConnection, group: Uuid, mode: &str, bps: i32) {
    let model = node_group::Entity::find_by_id(group)
        .one(db)
        .await
        .expect("group")
        .expect("group row");
    let mut active: node_group::ActiveModel = model.into();
    active.multiplier_mode = Set(mode.to_owned());
    active.multiplier_bps = Set(bps);
    active.update(db).await.expect("group update");
}

#[tokio::test]
async fn route_list_defaults_to_session_workspace_for_rows_and_total() {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use relvo_panel_core::services::auth::{ROLE_SUPER_ADMIN, WebSessionAuthorizer};
    use tower::ServiceExt as _;

    let w = setup(PolicySpec::default()).await;
    let other = Uuid::new_v4();
    seed_workspace(&w.db, other, "other").await;
    // Use the actual creation path so both workspace rows are valid and visible.
    let routes = w.routes();
    for (ws, port) in [(w.ws, "18220"), (other, "18221"), (w.ws, "18222")] {
        routes
            .create(&make_req(ws, w.group_in, port), None)
            .await
            .expect("create route");
    }
    let mut state = w.state.clone();
    state.authorizer = Arc::new(WebSessionAuthorizer);
    let app = relvo_panel_core::routes::routes::router().with_state(state);
    let list = |actor: AuthSubject, uri: String| {
        app.clone()
            .layer(axum::Extension(actor))
            .oneshot(Request::get(uri).body(Body::empty()).expect("GET list"))
    };
    let mut member = subject();
    member.tenant_id = Some(w.ws);
    for page in [1, 2] {
        let resp = list(
            member.clone(),
            format!("/api/v1/routes?per_page=1&page={page}"),
        )
        .await
        .expect("list");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 32 * 1024).await.expect("body");
        let v: Value = serde_json::from_slice(&bytes).expect("envelope");
        assert_eq!(v["data"]["total"], 2);
        assert_eq!(v["data"]["items"].as_array().expect("items").len(), 1);
        assert_eq!(v["data"]["items"][0]["workspace_id"], w.ws.to_string());
    }
    // A genuine platform administrator can still list all workspaces.
    let mut platform = subject();
    platform.role = ROLE_SUPER_ADMIN.to_owned();
    let resp = list(platform.clone(), "/api/v1/routes".to_owned())
        .await
        .expect("platform list");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 32 * 1024).await.expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("envelope");
    assert_eq!(v["data"]["total"], 3);
    // An explicit community administrator selection retains the community policy.
    platform.tenant_id = Some(w.ws);
    let resp = list(platform, format!("/api/v1/routes?workspace_id={other}"))
        .await
        .expect("selected");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 32 * 1024).await.expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("envelope");
    assert_eq!(v["data"]["total"], 1);
    let resp = list(subject(), "/api/v1/routes".to_owned())
        .await
        .expect("missing workspace");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    w.close().await;
}

#[tokio::test]
async fn route_list_projects_current_public_hosts_without_changing_edit_revision() {
    use relvo_panel_core::dto::envelope::PageQuery;
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18228");
    req.pinned_ingress_node_id = Some(w.node_in);
    let saved = svc.create(&req, None).await.expect("pinned");
    node::ActiveModel {
        id: Set(w.node_in),
        public_addrs: Set(json!(["203.0.113.100/32"])),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .expect("pin host");
    for expected in ["203.0.113.100", "geo.example"] {
        if expected == "geo.example" {
            node_group::ActiveModel {
                id: Set(w.group_in),
                public_addrs: Set(Some(json!([expected]))),
                ..Default::default()
            }
            .update(&w.db)
            .await
            .expect("group host");
        }
        let (rows, total) = svc
            .list(Some(w.ws), &PageQuery::default())
            .await
            .expect("list");
        assert_eq!(total, 1);
        assert_eq!(rows[0].ingress_public_addrs, [expected]);
        assert_eq!(rows[0].config_revision, saved.config_revision);
    }
    w.close().await;
}

#[tokio::test]
async fn route_list_search_matches_stored_values_within_session_workspace() {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use relvo_panel_core::services::auth::WebSessionAuthorizer;
    use tower::ServiceExt as _;

    let w = setup(PolicySpec::default()).await;
    let other = Uuid::new_v4();
    seed_workspace(&w.db, other, "other").await;

    let routes = w.routes();
    let mut single = make_req(w.ws, w.group_in, "18225");
    single.remark = "primary-list-note".to_owned();
    single.sort_order = 20;
    let single = routes.create(&single, None).await.expect("single port");

    let mut range = make_req(w.ws, w.group_in, "18220-18224");
    range.external_ref = Some("external-list-ref".to_owned());
    range.sort_order = 10;
    let range = routes.create(&range, None).await.expect("port range");

    let mut sni = make_req(w.ws, w.group_in, "svc.matcher.example");
    sni.matcher_type = MatcherType::TlsSni;
    sni.listen_port_start = 18443;
    sni.listen_port_end = 18443;
    let sni = routes.create(&sni, None).await.expect("SNI rule");

    routes
        .create(&make_req(other, w.group_in, "18226"), None)
        .await
        .expect("matching rule in another workspace");

    let mut state = w.state.clone();
    state.authorizer = Arc::new(WebSessionAuthorizer);
    let mut member = subject();
    member.tenant_id = Some(w.ws);
    let app = relvo_panel_core::routes::routes::router()
        .with_state(state)
        .layer(axum::Extension(member));

    for (q, page, total, expected) in [
        ("18225", 1, 1, Some((single.id, "18225"))),
        ("18220-18224", 1, 1, Some((range.id, "18220-18224"))),
        ("18220", 1, 1, Some((range.id, "18220-18224"))),
        ("18224", 1, 1, Some((range.id, "18220-18224"))),
        ("18222", 1, 1, Some((range.id, "18220-18224"))),
        ("18443", 1, 1, Some((sni.id, "svc.matcher.example"))),
        ("1.1.1.1%3A443", 1, 3, Some((sni.id, "svc.matcher.example"))),
        ("%25", 1, 0, None),
        ("LIST-REF", 1, 1, Some((range.id, "18220-18224"))),
        (
            "matcher.example",
            1,
            1,
            Some((sni.id, "svc.matcher.example")),
        ),
        ("list-note", 1, 1, Some((single.id, "18225"))),
        ("list-ref", 1, 1, Some((range.id, "18220-18224"))),
        ("1822", 1, 2, Some((range.id, "18220-18224"))),
        ("1822", 2, 2, Some((single.id, "18225"))),
        ("1822", 3, 2, None),
    ] {
        let uri = format!("/api/v1/routes?q={q}&page={page}&per_page=1");
        let resp = app
            .clone()
            .oneshot(
                Request::get(uri.as_str())
                    .body(Body::empty())
                    .expect("GET list"),
            )
            .await
            .expect("list");
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let bytes = to_bytes(resp.into_body(), 32 * 1024).await.expect("body");
        let body: Value = serde_json::from_slice(&bytes).expect("envelope");
        assert_eq!(body["data"]["total"], total, "{uri}");
        let items = body["data"]["items"].as_array().expect("items");
        if let Some((id, matcher_value)) = expected {
            assert_eq!(items.len(), 1, "{uri}");
            assert_eq!(items[0]["id"], id.to_string(), "{uri}");
            assert_eq!(items[0]["workspace_id"], w.ws.to_string(), "{uri}");
            assert_eq!(items[0]["matcher_value"], matcher_value, "{uri}");
        } else {
            assert!(items.is_empty(), "{uri}");
        }
    }

    w.close().await;
}

#[tokio::test]
async fn batch_http_authorizes_per_workspace() {
    use axum::body::to_bytes;
    use axum::http::{Request, StatusCode as HttpStatus};
    use tower::ServiceExt as _;
    let w = setup(PolicySpec::default()).await;
    let other_ws = Uuid::new_v4();
    seed_workspace(&w.db, other_ws, "other").await;
    let mut state = w.state.clone();
    state.authorizer = Arc::new(WsScopedAuthorizer { allowed: w.ws });
    let app = relvo_panel_core::routes::routes::router()
        .with_state(state)
        .layer(axum::Extension(subject()));
    let item = |ws: Uuid, port: &str| {
        json!({
            "workspace_id": ws, "ingress_group_id": w.group_in,
            "protocol": "tcp", "matcher_type": "port", "matcher_value": port,
            "targets": [{"host": "1.1.1.1", "port": 443}]
        })
    };
    let body = json!({
        "mode": "best_effort",
        "items": [item(w.ws, "18200"), item(other_ws, "18201")]
    })
    .to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/routes/batch")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("oneshot batch");
    assert_eq!(resp.status(), HttpStatus::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let v: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(v["data"]["results"][0]["ok"], json!(true));
    assert_eq!(v["data"]["results"][1]["ok"], json!(false));
    assert_eq!(v["data"]["results"][1]["error"]["code"], "FORBIDDEN");
    let body = json!({
        "mode": "atomic",
        "items": [item(w.ws, "18210"), item(other_ws, "18211")]
    })
    .to_string();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/routes/batch")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .expect("request"),
        )
        .await
        .expect("oneshot atomic");
    assert_eq!(resp.status(), HttpStatus::FORBIDDEN);
    let svc = w.routes();
    let (_, total) = svc
        .list(Some(w.ws), &PageQuery::default())
        .await
        .expect("list");
    assert_eq!(total, 1, "only the authorized best_effort item persisted");
    let (_, total_other) = svc
        .list(Some(other_ws), &PageQuery::default())
        .await
        .expect("list other");
    assert_eq!(total_other, 0);
    w.close().await;
}

#[tokio::test]
async fn loop_seeded_for_every_ingress_member() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let node_in2 = Uuid::new_v4();
    seed_node(&w.db, node_in2, "n-in2", "", "", "in2.example:9000").await;
    seed_member(&w.db, w.group_in, node_in2).await;
    seed_member(&w.db, w.group_egress, node_in2).await;
    // Unpinned: hop onto a (non-first) ingress member self-loops there.
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.hops = vec![hop(0, node_in2, "in2.example:9100")];
    let err = svc
        .create(&req, None)
        .await
        .expect_err("hop to ingress member");
    assert_eq!(code_of(&err), ErrorCode::LoopDetected);
    // Unpinned: via dialing back through a member endpoint.
    let mut req = make_req(w.ws, w.group_in, "18101");
    let mut h = hop(0, w.node_egress, "egress.example:9200");
    h.via_endpoint = "in2.example:9000".to_owned();
    req.hops = vec![h];
    let err = svc
        .create(&req, None)
        .await
        .expect_err("via via member endpoint");
    assert_eq!(code_of(&err), ErrorCode::LoopDetected);
    w.close().await;
}

#[tokio::test]
async fn loop_pinned_object_endpoint_and_unresolved() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    // Pinned node whose tunnel endpoint is {"addr":host,"port":8443}.
    let group_obj = Uuid::new_v4();
    seed_group(&w.db, group_obj, "obj", "ingress").await;
    let node_obj = Uuid::new_v4();
    seed_node(&w.db, node_obj, "n-obj", "18000-18999", "", "10.0.0.7:8443").await;
    seed_member(&w.db, group_obj, node_obj).await;
    let mut req = make_req(w.ws, group_obj, "18100");
    req.pinned_ingress_node_id = Some(node_obj);
    let mut h = hop(0, w.node_egress, "egress.example:9300");
    h.via_endpoint = "10.0.0.7:8443".to_owned();
    req.hops = vec![h];
    let err = svc
        .create(&req, None)
        .await
        .expect_err("dial-back via object port");
    assert_eq!(code_of(&err), ErrorCode::LoopDetected);
    // Pinned node with no resolvable endpoint + hops: validation.
    let group_noep = Uuid::new_v4();
    seed_group(&w.db, group_noep, "noep", "ingress").await;
    let node_noep = Uuid::new_v4();
    seed_node(&w.db, node_noep, "n-noep", "18000-18999", "", "").await;
    seed_member(&w.db, group_noep, node_noep).await;
    let mut req = make_req(w.ws, group_noep, "18110");
    req.pinned_ingress_node_id = Some(node_noep);
    req.hops = vec![hop(0, w.node_egress, "egress.example:9400")];
    let err = svc
        .create(&req, None)
        .await
        .expect_err("unresolved pinned endpoint");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);
    // Same pinned node without hops is fine.
    let mut req = make_req(w.ws, group_noep, "18111");
    req.pinned_ingress_node_id = Some(node_noep);
    svc.create(&req, None).await.expect("no hops needs no seed");
    w.close().await;
}

#[tokio::test]
async fn update_bumps_old_and_new_nodes_keeps_rows() {
    use relvo_panel_core::entity::route_node_status as history;

    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let node_in2 = Uuid::new_v4();
    seed_node(
        &w.db,
        node_in2,
        "n-in2",
        "18000-18999",
        "",
        "in2.example:9000",
    )
    .await;
    seed_member(&w.db, w.group_in, node_in2).await;
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.pinned_ingress_node_id = Some(w.node_in);
    let created = svc.create(&req, None).await.expect("create pinned");
    let (v_old, v_new) = (
        node_version(&w.db, w.node_in).await,
        node_version(&w.db, node_in2).await,
    );
    let patch = RouteUpdateRequest {
        pinned_ingress_node_id: Some(Some(node_in2)),
        ..RouteUpdateRequest::default()
    };
    svc.update(created.id, &patch, None)
        .await
        .expect("switch pinned");
    assert_eq!(
        node_version(&w.db, w.node_in).await,
        v_old + 1,
        "old node bumped"
    );
    assert_eq!(
        node_version(&w.db, node_in2).await,
        v_new + 1,
        "new node bumped"
    );
    let rows = svc.node_status(created.id).await.expect("status");
    let nodes: Vec<Uuid> = rows.iter().map(|r| r.node_id).collect();
    assert_eq!(nodes, [node_in2]);
    let old = history::Entity::find_by_id((created.id, w.node_in))
        .one(&w.db)
        .await
        .unwrap()
        .expect("retained delivery history");
    assert_eq!(old.state, history::WITHDRAWN);
    assert!(old.actual_listen_port.is_none());
    w.close().await;
}

#[tokio::test]
async fn single_field_port_updates() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect("create");
    // Only listen ports supplied.
    let patch = RouteUpdateRequest {
        listen_port_start: Some(18200),
        listen_port_end: Some(18200),
        ..RouteUpdateRequest::default()
    };
    let updated = svc
        .update(created.id, &patch, None)
        .await
        .expect("ports only");
    assert_eq!(updated.listen_port_start, 18200);
    assert_eq!(updated.matcher_value, "18200");
    // Only matcher_value supplied.
    let patch = RouteUpdateRequest {
        matcher_value: Some("18300".to_owned()),
        ..RouteUpdateRequest::default()
    };
    let updated = svc
        .update(created.id, &patch, None)
        .await
        .expect("matcher only");
    assert_eq!(updated.listen_port_start, 18300);
    // Both supplied but disagreeing: validation.
    let patch = RouteUpdateRequest {
        matcher_value: Some("18400".to_owned()),
        listen_port_start: Some(18401),
        listen_port_end: Some(18401),
        ..RouteUpdateRequest::default()
    };
    let err = svc
        .update(created.id, &patch, None)
        .await
        .expect_err("disagree");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);
    w.close().await;
}

#[tokio::test]
async fn concurrent_auto_allocations_get_distinct_ports() {
    let w = setup(PolicySpec::default()).await;
    let state = w.state.clone();
    let mk = || {
        let mut r = make_req(w.ws, w.group_in, "");
        r.listen_port_start = 0;
        r.listen_port_end = 0;
        r
    };
    let (r1, r2) = (mk(), mk());
    // Gate both creates on a barrier so the BEGIN IMMEDIATE
    // transactions genuinely overlap instead of running sequentially.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let st1 = state.clone();
    let b1 = barrier.clone();
    let h1 = tokio::spawn(async move {
        b1.wait().await;
        RouteService::from_state(&st1).create(&r1, None).await
    });
    let st2 = state.clone();
    let h2 = tokio::spawn(async move {
        barrier.wait().await;
        RouteService::from_state(&st2).create(&r2, None).await
    });
    let a = h1.await.expect("task1").expect("create1");
    let b = h2.await.expect("task2").expect("create2");
    assert_ne!(a.listen_port_start, b.listen_port_start);
    let mut ports = vec![a.listen_port_start, b.listen_port_start];
    ports.sort_unstable();
    assert_eq!(ports, vec![18000, 18001]);
    w.close().await;
}

#[tokio::test]
async fn billing_cache_per_leg_factors_and_reject_unbillable_route() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    set_group_bps(&w.db, w.group_in, "sum", 10_000).await;
    set_group_bps(&w.db, w.group_egress, "ingress_only", 20_000).await;
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    let created = svc.create(&req, None).await.expect("create hop route");
    let meta = w
        .state
        .rule_billing_cache
        .get(&created.id)
        .expect("cache entry")
        .clone();
    assert_eq!(
        meta.applied_multiplier_bps, 30_000,
        "sum ingress+egress legs"
    );
    // A broken group must not leave a new route that cannot be billed or deleted.
    set_group_bps(&w.db, w.group_egress, "ingress_only", -5).await;
    let mut req = make_req(w.ws, w.group_in, "18101");
    req.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    let err = svc.create(&req, None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(w.state.rule_billing_cache.len(), 1);
    set_group_bps(&w.db, w.group_egress, "ingress_only", 20_000).await;
    svc.create(&req, None)
        .await
        .expect("failed create released the port");
    w.close().await;
}

#[tokio::test]
async fn egress_allowlist_fails_closed_without_derivable_group() {
    let w = setup(PolicySpec {
        allowed_egress: vec![Uuid::new_v4()],
        ..PolicySpec::default()
    })
    .await;
    let svc = w.routes();
    let err = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect_err("direct underivable egress denied");
    assert_eq!(code_of(&err), ErrorCode::Forbidden);
    let mut req = make_req(w.ws, w.group_in, "18101");
    req.hops = vec![hop(0, Uuid::nil(), "raw.example:9000")];
    let err = svc
        .create(&req, None)
        .await
        .expect_err("nil last hop denied");
    assert_eq!(code_of(&err), ErrorCode::ValidationFailed);
    assert!(err.params.contains_key("hops.node_id"));
    w.close().await;
}

#[tokio::test]
async fn auto_allocate_skips_privileged_ports() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let group_free = Uuid::new_v4();
    seed_group(&w.db, group_free, "free", "ingress").await;
    let node_free = Uuid::new_v4();
    seed_node(&w.db, node_free, "n-free", "", "", "free.example:9000").await;
    seed_member(&w.db, group_free, node_free).await;
    let mut req = make_req(w.ws, group_free, "");
    req.listen_port_start = 0;
    req.listen_port_end = 0;
    let created = svc
        .create(&req, None)
        .await
        .expect("auto allocate unrestricted");
    assert_eq!(created.listen_port_start, 1024);
    w.close().await;
}

#[tokio::test]
async fn tls_sni_single_field_updates_retain_counterpart() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "svc.example.com");
    req.matcher_type = MatcherType::TlsSni;
    req.listen_port_start = 18443;
    req.listen_port_end = 18443;
    let created = svc.create(&req, None).await.expect("sni create");
    // Ports-only update on tls_sni retains the SNI matcher_value.
    let patch = RouteUpdateRequest {
        listen_port_start: Some(18444),
        listen_port_end: Some(18444),
        ..RouteUpdateRequest::default()
    };
    let updated = svc
        .update(created.id, &patch, None)
        .await
        .expect("ports only");
    assert_eq!(updated.matcher_value, "svc.example.com");
    assert_eq!(updated.listen_port_start, 18444);
    // Matcher-only update on tls_sni retains the listen ports.
    let patch = RouteUpdateRequest {
        matcher_value: Some("other.example.com".to_owned()),
        ..RouteUpdateRequest::default()
    };
    let updated = svc
        .update(created.id, &patch, None)
        .await
        .expect("matcher only");
    assert_eq!(updated.matcher_value, "other.example.com");
    assert_eq!(updated.listen_port_start, 18444);
    w.close().await;
}

#[tokio::test]
async fn port_to_tls_sni_switch_retains_stored_ports() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .expect("port create");
    let patch = RouteUpdateRequest {
        matcher_type: Some(MatcherType::TlsSni),
        matcher_value: Some("svc2.example.com".to_owned()),
        ..RouteUpdateRequest::default()
    };
    let updated = svc
        .update(created.id, &patch, None)
        .await
        .expect("switch to sni");
    assert_eq!(updated.matcher_type, MatcherType::TlsSni);
    assert_eq!(updated.matcher_value, "svc2.example.com");
    assert_eq!(updated.listen_port_start, 18100, "stored ports retained");
    w.close().await;
}

#[tokio::test]
async fn billing_cache_stale_entry_evicted_on_failed_resync() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    set_group_bps(&w.db, w.group_in, "sum", 10_000).await;
    set_group_bps(&w.db, w.group_egress, "ingress_only", 20_000).await;
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    let created = svc.create(&req, None).await.expect("create hop route");
    assert!(w.state.rule_billing_cache.contains_key(&created.id));
    set_group_bps(&w.db, w.group_egress, "ingress_only", -5).await;
    let patch = RouteUpdateRequest {
        remark: Some("touch".to_owned()),
        ..RouteUpdateRequest::default()
    };
    svc.update(created.id, &patch, None)
        .await
        .expect("update triggers resync");
    assert!(
        !w.state.rule_billing_cache.contains_key(&created.id),
        "failed re-sync must evict the stale cache entry"
    );
    w.close().await;
}

#[path = "route_crud/grant_shape.rs"]
mod grant_shape;

#[path = "route_crud/pagination.rs"]
mod pagination;

#[path = "route_crud/preview.rs"]
mod preview;

#[path = "route_crud/direct.rs"]
mod direct;

#[path = "route_crud/reverse.rs"]
mod reverse;

#[path = "route_crud/managed.rs"]
mod managed;

#[path = "route_crud/udp_placement.rs"]
mod udp_placement;

#[path = "route_crud/udp_cutoff.rs"]
mod udp_cutoff;

#[path = "route_crud/quota_options.rs"]
mod quota_options;

#[path = "route_crud/automatic.rs"]
mod automatic;
#[path = "route_crud/group_ports.rs"]
mod group_ports;
#[path = "route_crud/ingress_ports.rs"]
mod ingress_ports;
#[path = "route_crud/listener_recheck.rs"]
mod listener_recheck;
#[path = "route_crud/lookup.rs"]
mod lookup;
#[path = "route_crud/snapshot_rows.rs"]
mod snapshot_rows;

#[path = "route_crud/import_ports.rs"]
mod import_ports;

#[path = "route_crud/mapped_targets.rs"]
mod mapped_targets;

#[path = "route_crud/shared_sni.rs"]
mod shared_sni;

#[path = "route_crud/consistency.rs"]
mod consistency;

#[tokio::test]
async fn review_null_should_clear_the_limit() {
    let w = setup(PolicySpec::default()).await;
    let mut req = make_req(w.ws, w.group_in, "18101");
    req.traffic_limit_bytes = Some(0);
    let created = w.routes().create(&req, None).await.unwrap();
    assert_eq!(created.lifecycle_state, RouteLifecycleState::QuotaExceeded);
    let patch =
        serde_json::from_value(json!({"traffic_limit_bytes":null,"remark":"edit"})).unwrap();
    let updated = w.routes().update(created.id, &patch, None).await.unwrap();
    w.close().await;
    assert_eq!(updated.traffic_limit_bytes, None);
}

#[tokio::test]
async fn review_unknown_protocol_should_not_turn_into_tcp() {
    use relvo_panel_core::entity::route;
    let w = setup(PolicySpec::default()).await;
    let req = make_req(w.ws, w.group_in, "18102");
    let created = w.routes().create(&req, None).await.unwrap();
    route::ActiveModel {
        id: Set(created.id),
        protocol: Set("obsolete".into()),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let patch = serde_json::from_value(json!({"remark":"edit"})).unwrap();
    let updated = w.routes().update(created.id, &patch, None).await;
    let row = route::Entity::find_by_id(created.id)
        .one(&w.db)
        .await
        .unwrap()
        .unwrap();
    w.close().await;
    assert!(
        updated.is_err(),
        "remark edit rewrote protocol to {:?}",
        row.protocol
    );
}

#[tokio::test]
async fn reaudit_pinned_direct_snapshot_after_group_removal() {
    use relvo_panel_core::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};
    use relvo_panel_core::services::node_group::NodeGroupService;
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.pinned_ingress_node_id = Some(w.node_in);
    let id = routes.create(&req, None).await.unwrap().id;
    let source = DbSnapshotSource::new(w.db.clone(), "reaudit-pin");
    assert_eq!(source.preview(w.node_in).await.unwrap().rules.len(), 1);
    let error = NodeGroupService::from_state(&w.state)
        .remove_member(w.group_in, w.node_in)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(error.params["route_id"], id.to_string());
    let projected = source.preview(w.node_in).await.unwrap().rules;
    assert_eq!(projected.len(), 1);
    let patch = RouteUpdateRequest {
        remark: Some("cosmetic edit".to_owned()),
        ..Default::default()
    };
    routes.update(id, &patch, None).await.unwrap();
    w.close().await;
}

#[tokio::test]
async fn reaudit_group_expansion_projects_reserved_port() {
    use relvo_panel_core::dto::NodeGroupMemberDto;
    use relvo_panel_core::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};
    use relvo_panel_core::services::node_group::NodeGroupService;
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let id = routes
        .create(&make_req(w.ws, w.group_hybrid, "18080"), None)
        .await
        .unwrap()
        .id;
    let source = DbSnapshotSource::new(w.db.clone(), "reaudit-ports");
    assert_eq!(source.preview(w.node_in).await.unwrap().rules.len(), 0);
    let node_in = node::Entity::find_by_id(w.node_in)
        .one(&w.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(node_in.reserved_ports, "18080");
    let error = NodeGroupService::from_state(&w.state)
        .add_member(
            w.group_hybrid,
            NodeGroupMemberDto {
                group_id: w.group_hybrid,
                node_id: w.node_in,
                priority: 0,
                weight: 1,
                is_backup: false,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(error.params["route_id"], id.to_string());
    let projected = source.preview(w.node_in).await.unwrap().rules;
    assert_eq!(projected.len(), 0);
    let patch = RouteUpdateRequest {
        remark: Some("cosmetic edit".to_owned()),
        ..Default::default()
    };
    routes.update(id, &patch, None).await.unwrap();
    w.close().await;
}

#[tokio::test]
async fn reaudit_foreign_disabled_legacy_guard_does_not_break_healthy_preview() {
    use relvo_panel_core::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};
    use sea_orm::{ConnectionTrait, Statement};
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let healthy = routes
        .create(&make_req(w.ws, w.group_in, "18101"), None)
        .await
        .unwrap();
    let other = routes
        .create(&make_req(w.ws, w.group_hybrid, "18080"), None)
        .await
        .unwrap();
    routes.suspend(other.id, None).await.unwrap();
    let source = DbSnapshotSource::new(w.db.clone(), "audit-legacy-guard");
    let before = source.preview(w.node_in).await.unwrap();
    assert_eq!(before.rules.len(), 1);
    assert_eq!(before.rules[0].rule_id, healthy.id.to_string());
    let r = w.db.execute_raw(Statement::from_sql_and_values(
        w.db.get_database_backend(),
        "UPDATE route SET guard_policy_json=json_set(guard_policy_json, '$.rate_limit.speed_limit_bps', 1000) WHERE id=?",
        [other.id.into()],
    )).await.unwrap();
    assert_eq!(r.rows_affected(), 1);
    let error = relvo_panel_core::services::route::model::check_stored_guards(&w.db)
        .await
        .unwrap_err();
    assert!(error.to_string().contains(&other.id.to_string()));
    let after = source.preview(w.node_in).await;
    w.close().await;
    let view = after.expect("unrelated disabled rule blocked the whole snapshot");
    assert_eq!(view.rules[0].rule_id, healthy.id.to_string());
}

async fn seed_search_member(db: &DatabaseConnection, workspace: Uuid) {
    use relvo_panel_core::entity::{user, workspace_member};
    let member_id = Uuid::new_v4();
    user::ActiveModel {
        id: Set(member_id),
        email: Set("billing_unit@example.org".to_owned()),
        role: Set("user".to_owned()),
        password_hash: Set(String::new()),
        tg_chat_id: Set(String::new()),
        external_ref: Set(Some("uid-search".to_owned())),
        metadata: Set(None),
    }
    .insert(db)
    .await
    .expect("user");
    workspace_member::ActiveModel {
        user_id: Set(member_id),
        workspace_id: Set(workspace),
    }
    .insert(db)
    .await
    .expect("membership");
}

#[tokio::test]
async fn route_list_user_search_is_privileged_and_combines_server_filters() {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use relvo_panel_core::entity::route_node_status;
    use relvo_panel_core::services::auth::{ROLE_SUPER_ADMIN, WebSessionAuthorizer};
    use tower::ServiceExt as _;

    let w = setup(PolicySpec::default()).await;
    let other = Uuid::new_v4();
    seed_workspace(&w.db, other, "off-scope").await;
    seed_search_member(&w.db, w.ws).await;
    let service = w.routes();
    let mut rules = Vec::new();
    for (ws, port) in [
        (w.ws, "18310"),
        (w.ws, "18311"),
        (w.ws, "18312"),
        (other, "18313"),
    ] {
        let mut req = make_req(ws, w.group_in, port);
        req.sort_order = port.parse().expect("numeric");
        req.tags = vec![format!("Edge_{port}")];
        rules.push(service.create(&req, None).await.expect("create"));
    }
    service
        .suspend(rules[2].id, None)
        .await
        .expect("suspend third rule");
    route_node_status::ActiveModel {
        route_id: Set(rules[1].id),
        node_id: Set(w.node_in),
        state: Set("synced".to_owned()),
        last_error: Set(String::new()),
        reported_version: Set(1),
        applied_version: Set(1),
        actual_listen_port: Set(Some(18401)),
        updated_at: Set(chrono::Utc::now()),
    }
    .update(&w.db)
    .await
    .expect("actual port");
    let mut state = w.state.clone();
    state.authorizer = Arc::new(WebSessionAuthorizer);
    let app = relvo_panel_core::routes::routes::router().with_state(state);
    for (admin, query, total, first) in [
        (
            true,
            "q=billing_unit&protocol=tcp&lifecycle_state=active&page=2",
            2,
            Some(1),
        ),
        (true, "q=uid-search&lifecycle_state=suspended", 1, Some(2)),
        (true, "q=uid-search&protocol=udp", 0, None),
        (true, "q=billingXunit", 0, None),
        (false, "q=billing_unit", 0, None),
        (false, "q=uid-search", 0, None),
        (false, "q=18401", 1, Some(1)),
        (false, "q=edge_18311", 1, Some(1)),
        (false, "q=edge_18313", 0, None),
        (false, "q=edgeX18311", 0, None),
        (false, "q=18313", 0, None),
    ] {
        let mut actor = subject();
        if admin {
            actor.role = ROLE_SUPER_ADMIN.to_owned();
        } else {
            actor.tenant_id = Some(w.ws);
        }
        let response = app
            .clone()
            .layer(axum::Extension(actor))
            .oneshot(
                Request::get(format!("/api/v1/routes?per_page=1&{query}"))
                    .body(Body::empty())
                    .expect("GET"),
            )
            .await
            .expect("list");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 32 * 1024)
            .await
            .expect("body");
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let data: Value = serde_json::from_slice(&bytes).expect("page");
        assert_eq!(data["data"]["total"], total, "{query}");
        assert_eq!(
            data["data"]["items"][0]["id"],
            first.map_or(Value::Null, |i: usize| json!(rules[i].id)),
            "{query}"
        );
    }
    w.close().await;
}

#[tokio::test]
async fn extension_pause_survives_manual_actions_deadline_and_traffic_resets() {
    use relvo_panel_core::entity::route;
    use sea_orm::IntoActiveModel;
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18101"), None)
        .await
        .unwrap();
    let id = created.id;
    let mut record = route::Entity::find_by_id(id)
        .one(&w.db)
        .await
        .unwrap()
        .unwrap()
        .into_active_model();
    let locked = RouteLifecycleState::SuspendedExtension;
    record.lifecycle_state = Set(locked);
    record.update(&w.db).await.unwrap();
    assert_eq!(svc.suspend(id, None).await.unwrap().lifecycle_state, locked);
    assert_eq!(
        code_of(&svc.resume(id, None).await.unwrap_err()),
        ErrorCode::Conflict
    );
    let extension = RouteExtendRequest {
        extend_days: Some(30),
        expires_at: None,
    };
    assert_eq!(
        svc.extend(id, &extension, None)
            .await
            .unwrap()
            .lifecycle_state,
        locked
    );
    let reset = TrafficAdjustRequest {
        delta_bytes: None,
        reset_used: Some(true),
    };
    assert_eq!(
        svc.adjust_traffic(id, &reset, None)
            .await
            .unwrap()
            .lifecycle_state,
        locked
    );
    assert_eq!(
        code_of(&svc.resume(id, None).await.unwrap_err()),
        ErrorCode::Conflict
    );
    w.close().await;
}
