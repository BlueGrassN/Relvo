//! Integration tests for node/node-group services + routes on
//! a temp migrated SQLite database, port grammar, SSRF validation,
//! `config_version` bumps, membership transactions and enroll tokens.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use axum::Extension;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, IntoActiveModel, QueryFilter};
use sea_orm_migration::MigratorTrait;
use serde_json::{Value, json};
use tokio::sync::broadcast;
use tower::ServiceExt;
use uuid::Uuid;

use relvo_panel_core::dto::{
    EnrollTokenCreateRequest, NodeCreateRequest, NodeGroupCreateRequest, NodeGroupMemberDto,
    NodeGroupMembersRequest, NodeOrigin, NodeStatus, NodeUpdateRequest, PageQuery,
};
use relvo_panel_core::entity::enroll_token;
use relvo_panel_core::error::{ApiError, ErrorCode};
use relvo_panel_core::migration::{Migrator, connect};
use relvo_panel_core::routes::{node_groups, nodes};
use relvo_panel_core::services::node::ports::PortRange;
use relvo_panel_core::services::node::{
    NodeService, effective_pool_or_default, ensure_port_available, first_available,
    format_port_spec, from_proto_status, hash_enroll_token, intersect_many, parse_port_spec,
    pool_exhausted_error, subtract_ranges, to_proto_status,
};
use relvo_panel_core::services::node_group::NodeGroupService;
use relvo_panel_core::state::AppState;
use relvo_panel_core::traits::{
    AuthAction, AuthResource, AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential,
    PanelEvent, PolicyAuthorizer,
};

struct AllowAll;
struct DenyAll;

#[async_trait]
impl PolicyAuthorizer for AllowAll {
    async fn authorize(
        &self,
        _subject: &AuthSubject,
        _action: AuthAction,
        _resource: AuthResource,
        _owner_id: Option<Uuid>,
    ) -> Result<(), ApiError> {
        Ok(())
    }
}

#[async_trait]
impl PolicyAuthorizer for DenyAll {
    async fn authorize(
        &self,
        _subject: &AuthSubject,
        _action: AuthAction,
        _resource: AuthResource,
        _owner_id: Option<Uuid>,
    ) -> Result<(), ApiError> {
        Err(ApiError::forbidden("denied by test policy"))
    }
}

struct NoExternal;

#[async_trait]
impl ExternalAuthenticator for NoExternal {
    async fn authenticate(
        &self,
        _cred: &ExternalCredential,
    ) -> Result<Option<AuthSubject>, ApiError> {
        Ok(None)
    }
}

struct LocalBus {
    tx: broadcast::Sender<PanelEvent>,
}

#[async_trait]
impl EventBus for LocalBus {
    async fn publish(&self, _event: PanelEvent) -> Result<(), ApiError> {
        Ok(())
    }
    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        self.tx.subscribe()
    }
}

fn subject() -> AuthSubject {
    AuthSubject {
        user_id: Uuid::new_v4(),
        role: "super_admin".to_string(),
        tenant_id: None,
        scopes: Vec::new(),
        auth_method: "test".to_string(),
    }
}

fn temp_db_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "relvo-node-test-{}-{}.db",
        std::process::id(),
        Uuid::new_v4()
    ))
}

fn cleanup(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

async fn migrated_state() -> (AppState, PathBuf) {
    let path = temp_db_path();
    let url = format!("sqlite://{}", path.display());
    let db = connect(&url).await.expect("connect temp db");
    Migrator::up(&db, None).await.expect("migrate temp db");
    let (tx, _rx) = broadcast::channel::<PanelEvent>(16);
    let mut state = AppState::new(
        db,
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(LocalBus { tx }),
        "/tmp/relvo-node-test-secret",
    );
    state.panel_domain = "panel.example.com".to_string();
    state
        .agent_endpoints
        .send_replace(vec!["wss://agent.example.com:9443/agent-ws".into()]);
    (state, path)
}

#[allow(clippy::needless_pass_by_value)]
fn node_req(overrides: Value) -> NodeCreateRequest {
    let mut base = json!({
        "name": "edge-1",
        "port_pool_spec": "20000-20099",
        "reserved_ports": "20010",
        "listen_ips": ["10.0.0.5"],
        "public_addrs": ["edge.example.com"],
        "tunnel_endpoint": {"addr": "10.0.0.5", "port": 8443},
        "ed25519_pubkey": "",
        "node_billing_direction": "nic_tx_only",
        "over_limit_action": "alert"
    });
    if let (Value::Object(base_map), Value::Object(over_map)) = (&mut base, &overrides) {
        for (key, value) in over_map {
            base_map.insert(key.clone(), value.clone());
        }
    }
    serde_json::from_value(base).expect("node create request")
}

#[allow(clippy::needless_pass_by_value)]
fn group_req(overrides: Value) -> NodeGroupCreateRequest {
    let mut base = json!({
        "name": "ingress-g",
        "role": "ingress",
        "billing_direction": "both_sum",
        "multiplier_mode": "ingress_only",
        "multiplier_bps": 10000
    });
    if let (Value::Object(base_map), Value::Object(over_map)) = (&mut base, &overrides) {
        for (key, value) in over_map {
            base_map.insert(key.clone(), value.clone());
        }
    }
    serde_json::from_value(base).expect("group create request")
}

fn member(group_id: Uuid, node_id: Uuid) -> NodeGroupMemberDto {
    NodeGroupMemberDto {
        group_id,
        node_id,
        weight: 100,
        priority: 0,
        is_backup: false,
    }
}

#[test]
fn port_grammar_vectors() {
    // Canonicalization: sort + merge overlapping/adjacent, trim space.
    let parsed = parse_port_spec("21000,20000-20010, 20005-20020 ,20021", "port_pool_spec")
        .expect("valid spec");
    assert_eq!(format_port_spec(&parsed), "20000-20021,21000");
    let spaced = parse_port_spec(" 20000 - 20010 , 20020 ", "port_pool_spec").expect("spaced");
    assert_eq!(format_port_spec(&spaced), "20000-20010,20020");
    assert_eq!(
        parse_port_spec("", "reserved_ports").expect("empty"),
        Vec::<PortRange>::new()
    );

    for bad in [
        "0",
        "65536",
        "20010-20000",
        "20000-",
        "-20000",
        "20000,,20001",
        "20000-20001-20002",
        "abc",
        "20 000",
        "+20000",
        "20000,",
    ] {
        let err = parse_port_spec(bad, "port_pool_spec").expect_err("must reject");
        assert_eq!(err.code, ErrorCode::ValidationFailed, "spec: {bad}");
    }

    // Reserved blacklist subtraction (interval arithmetic, no expansion).
    let pool = parse_port_spec("20000-20009", "port_pool_spec").expect("pool");
    let reserved = parse_port_spec("20003-20005", "reserved_ports").expect("reserved");
    let effective = subtract_ranges(&pool, &reserved);
    assert_eq!(format_port_spec(&effective), "20000-20002,20006-20009");
    assert_eq!(first_available(&effective, &(32768..=60999)), Some(20000));

    // Intersection + ephemeral avoidance on auto-assign.
    let a = parse_port_spec("20000-20099", "port_pool_spec").expect("a");
    let b = parse_port_spec("20050-20149", "port_pool_spec").expect("b");
    let both = intersect_many(&[a.clone(), b]);
    assert_eq!(format_port_spec(&both), "20050-20099");
    let ephemeral_pool = parse_port_spec("40000-40009", "port_pool_spec").expect("eph pool");
    assert_eq!(
        first_available(&ephemeral_pool, &(32768..=60999)),
        None,
        "auto-assign must skip the ephemeral range"
    );
    assert_eq!(
        first_available(
            &a,
            &PortRange {
                start: 20000,
                end: 20009
            }
            .as_range()
        ),
        Some(20010)
    );

    // Allocation errors: conflict 409 vs exhausted 402.
    assert!(ensure_port_available("20000-20099", "20010", 20011).is_ok());
    let conflict = ensure_port_available("20000-20099", "20010", 20010).expect_err("reserved");
    assert_eq!(conflict.code, ErrorCode::Conflict);
    assert_eq!(conflict.code.status_code(), StatusCode::CONFLICT);
    let exhausted = pool_exhausted_error("test");
    assert_eq!(exhausted.code, ErrorCode::QuotaExceeded);
    assert_eq!(exhausted.code.status_code(), StatusCode::PAYMENT_REQUIRED);

    // Empty pool falls back to the documented default (20000-32767).
    let defaulted =
        effective_pool_or_default("", "20000-20010").expect("default pool minus reserved");
    assert_eq!(format_port_spec(&defaulted), "20011-32767");

    // Parse budget: at the bound accepted, beyond it rejected.
    let at_budget = (1..=4096)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    assert!(parse_port_spec(&at_budget, "port_pool_spec").is_ok());
    let over_items = (1..=4097)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let err = parse_port_spec(&over_items, "port_pool_spec").expect_err("over item budget");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    let over_bytes = "20000-20099,".repeat(6000);
    let err = parse_port_spec(&over_bytes, "port_pool_spec").expect_err("over byte budget");
    assert_eq!(err.code, ErrorCode::ValidationFailed);

    // Linear subtraction across a cut spanning multiple base ranges.
    let multi = subtract_ranges(
        &parse_port_spec("100-199,300-399", "port_pool_spec").expect("multi base"),
        &parse_port_spec("150-349", "reserved_ports").expect("spanning cut"),
    );
    assert_eq!(format_port_spec(&multi), "100-149,350-399");
}

#[tokio::test]
async fn node_create_defaults_server_assigned_origin_and_list() {
    let (state, path) = migrated_state().await;
    let svc = NodeService::from_state(&state);

    let req = node_req(json!({
        "port_pool_spec": "20050-20099,20000-20060",
        "public_addrs": ["Edge.Example.COM."],
        "billing_reset_day": 5,
        "billing_timezone": "Asia/Shanghai"
    }));
    let created = svc.create_node(req).await.expect("create node");
    assert_eq!(
        created.origin,
        NodeOrigin::Local,
        "origin is server-assigned"
    );
    assert!(
        created.peer_grant_id.is_none(),
        "peer grant is server-assigned"
    );
    assert_eq!(created.status, NodeStatus::Offline);
    assert_eq!(created.config_version, 0);
    assert_eq!(created.port_pool_spec, "20000-20099", "pool canonicalized");
    assert_eq!(created.public_addrs, json!(["edge.example.com"]));
    assert_eq!(created.billing_reset_day, 5);
    assert_eq!(state.config_version.load(Ordering::SeqCst), 1);

    // Empty pool spec stores the documented default pool.
    let second = svc
        .create_node(node_req(json!({
            "name": "edge-2", "port_pool_spec": "", "reserved_ports": "20000-20010"
        })))
        .await
        .expect("create second node");
    assert_eq!(second.port_pool_spec, "20000-32767");
    let allocated = svc
        .allocate_port_with_ephemeral(second.id, &(32768..=60999))
        .await
        .expect("allocate");
    assert_eq!(allocated, 20011, "reserved blacklist skipped");

    let page = svc
        .list_nodes(&PageQuery::default())
        .await
        .expect("list nodes");
    assert_eq!(page.total, 2);
    assert_eq!(page.items.len(), 2);

    let missing = svc
        .get_node(Uuid::new_v4())
        .await
        .expect_err("missing node");
    assert_eq!(missing.code, ErrorCode::NotFound);

    state.db.close().await.expect("close db");
    cleanup(&path);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn node_validation_ssrf_and_billing() {
    let (state, path) = migrated_state().await;
    let svc = NodeService::from_state(&state);

    let cases: Vec<(Value, ErrorCode)> = vec![
        (
            json!({"billing_timezone": "Mars/Olympus"}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"billing_reset_day": 29}),
            ErrorCode::ValidationFailed,
        ),
        (json!({"billing_reset_day": 0}), ErrorCode::ValidationFailed),
        (
            json!({"monthly_traffic_limit_bytes": -1}),
            ErrorCode::ValidationFailed,
        ),
        (json!({"max_offline_secs": -5}), ErrorCode::ValidationFailed),
        (
            json!({"public_addrs": ["127.0.0.1"]}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"public_addrs": ["169.254.169.254"]}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"public_addrs": ["::ffff:127.0.0.1"]}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"public_addrs": ["10.1.2.3"]}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"public_addrs": ["8.0.0.0/5"]}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"public_addrs": ["128.0.0.0/1"]}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"public_addrs": ["2606:4700:4700::1111/64"]}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"tunnel_endpoint": {"addr": "8.8.8.0/24", "port": 8443}}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"public_addrs": ["localhost"]}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"public_addrs": ["foo.localhost"]}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"public_addrs": ["LOCALHOST."]}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"public_addrs": ["0x7f000001.example.com"]}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"tunnel_endpoint": {"addr": "localhost", "port": 8443}}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"public_addrs": ["https://evil.example.com"]}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"public_addrs": ["bad_host!.com"]}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"public_addrs": ["999.1.1.1"]}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"listen_ips": ["edge.example.com"]}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"listen_ips": "10.0.0.5"}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"tunnel_endpoint": {"addr": "10.0.0.5", "port": 0}}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"tunnel_endpoint": {"addr": "10.0.0.5", "port": 70000}}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"tunnel_endpoint": {"addr": "169.254.169.254", "port": 8443}}),
            ErrorCode::SsrfBlocked,
        ),
        (
            json!({"port_pool_spec": "abc"}),
            ErrorCode::ValidationFailed,
        ),
        (
            json!({"port_pool_spec": "20000-20009", "reserved_ports": "20000-20009"}),
            ErrorCode::ValidationFailed,
        ),
        (json!({"name": "  "}), ErrorCode::ValidationFailed),
    ];
    for (overrides, expected) in cases {
        let err = svc
            .create_node(node_req(overrides.clone()))
            .await
            .expect_err("invalid node must be rejected");
        assert_eq!(err.code, expected, "overrides: {overrides}");
    }

    // Private listen/tunnel addresses are allowed (three-address split).
    let ok = svc
        .create_node(node_req(json!({})))
        .await
        .expect("valid node");
    assert_eq!(ok.listen_ips, json!(["10.0.0.5"]));

    // Host-route CIDRs are accepted as public endpoints.
    let host_route = svc
        .create_node(node_req(json!({
            "name": "host-route", "public_addrs": ["8.8.8.8/32"]
        })))
        .await
        .expect("host-route node");
    assert_eq!(host_route.public_addrs, json!(["8.8.8.8/32"]));

    state.db.close().await.expect("close db");
    cleanup(&path);
}

#[tokio::test]
async fn node_update_bump_lifecycle_and_proto_mapping() {
    let (state, path) = migrated_state().await;
    let svc = NodeService::from_state(&state);
    let node = svc.create_node(node_req(json!({}))).await.expect("create");

    // Successful update bumps exactly one version.
    let updated = svc
        .update_node(
            node.id,
            serde_json::from_value(json!({"name": "edge-renamed"})).expect("update req"),
        )
        .await
        .expect("update node");
    assert_eq!(updated.name, "edge-renamed");
    assert_eq!(updated.config_version, 1);

    // Failed update bumps nothing.
    let bad: NodeUpdateRequest =
        serde_json::from_value(json!({"billing_timezone": "Nope/Zone"})).expect("update req");
    let err = svc.update_node(node.id, bad).await.expect_err("bad update");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    assert_eq!(svc.get_node(node.id).await.expect("get").config_version, 1);

    // Empty update is a no-op (no bump).
    let noop = svc
        .update_node(node.id, NodeUpdateRequest::default())
        .await
        .expect("empty update");
    assert_eq!(noop.config_version, 1);

    // Admin may not force hub-observed / billing-owned states.
    for target in ["online", "paused_quota"] {
        let req: NodeUpdateRequest =
            serde_json::from_value(json!({"status": target})).expect("update req");
        let err = svc
            .update_node(node.id, req)
            .await
            .expect_err("forbidden status");
        assert_eq!(err.code, ErrorCode::ValidationFailed, "target: {target}");
    }

    // Drain/resume lifecycle, each step bumping exactly once.
    let drained = svc.drain_node(node.id).await.expect("drain");
    assert_eq!(drained.status, NodeStatus::Drain);
    assert_eq!(drained.config_version, 2);
    let resumed = svc.resume_node(node.id).await.expect("resume");
    assert_eq!(resumed.status, NodeStatus::Offline);
    assert_eq!(resumed.config_version, 3);
    let redrained: NodeUpdateRequest =
        serde_json::from_value(json!({"status": "drain"})).expect("update req");
    let via_patch = svc
        .update_node(node.id, redrained)
        .await
        .expect("patch drain");
    assert_eq!(via_patch.config_version, 4);

    // Proto boundary mapping (ER <-> proto NodeStatus).
    assert_eq!(
        to_proto_status(NodeStatus::Online),
        relvo_proto::v1::NodeStatus::Online
    );
    assert_eq!(
        to_proto_status(NodeStatus::Drain),
        relvo_proto::v1::NodeStatus::Draining
    );
    assert_eq!(
        to_proto_status(NodeStatus::PausedQuota),
        relvo_proto::v1::NodeStatus::Fused
    );
    assert_eq!(
        from_proto_status(to_proto_status(NodeStatus::PausedQuota)).expect("reverse"),
        NodeStatus::PausedQuota
    );
    assert_eq!(
        from_proto_status(relvo_proto::v1::NodeStatus::Pending).expect("pending maps"),
        NodeStatus::Offline
    );
    assert!(from_proto_status(relvo_proto::v1::NodeStatus::Unspecified).is_err());

    state.db.close().await.expect("close db");
    cleanup(&path);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn group_membership_transactions_and_version_bumps() {
    let (state, path) = migrated_state().await;
    let nodes = NodeService::from_state(&state);
    let groups = NodeGroupService::from_state(&state);

    let a = nodes
        .create_node(node_req(json!({"name": "a"})))
        .await
        .expect("node a");
    let b = nodes
        .create_node(node_req(json!({"name": "b"})))
        .await
        .expect("node b");
    let c_id = Uuid::new_v4();

    let group = groups
        .create_group(group_req(json!({})))
        .await
        .expect("create group");
    assert_eq!(group.overhead_factor_bps, 10_000, "DTO default");
    assert_eq!(group.multiplier_bps, 10_000);

    // Defaults via DTO deserialization: weight 100, priority 0.
    let dto: NodeGroupMemberDto = serde_json::from_value(json!({
        "group_id": group.id, "node_id": a.id
    }))
    .expect("member dto");
    assert_eq!(dto.weight, 100);
    assert_eq!(dto.priority, 0);
    assert!(!dto.is_backup);

    let added = groups.add_member(group.id, dto).await.expect("add member");
    assert_eq!(added.weight, 100);
    assert_eq!(
        nodes.get_node(a.id).await.expect("get a").config_version,
        1,
        "membership add bumps the node version in the same transaction"
    );

    // Duplicate -> Conflict (409), not a leaked 500.
    let dup = groups
        .add_member(group.id, member(group.id, a.id))
        .await
        .expect_err("duplicate");
    assert_eq!(dup.code, ErrorCode::Conflict);
    assert_eq!(dup.code.status_code(), StatusCode::CONFLICT);

    // Missing node/group -> NotFound; weight 0 -> ValidationFailed.
    let missing_node = groups
        .add_member(group.id, member(group.id, c_id))
        .await
        .expect_err("missing node");
    assert_eq!(missing_node.code, ErrorCode::NotFound);
    let missing_group = groups
        .add_member(c_id, member(c_id, b.id))
        .await
        .expect_err("missing group");
    assert_eq!(missing_group.code, ErrorCode::NotFound);
    let mut bad_weight = member(group.id, b.id);
    bad_weight.weight = 0;
    let bad_weight_err = groups
        .add_member(group.id, bad_weight)
        .await
        .expect_err("zero weight");
    assert_eq!(bad_weight_err.code, ErrorCode::ValidationFailed);

    // Replace-all must roll back atomically when one id is bad.
    let a_version_before = nodes.get_node(a.id).await.expect("get a").config_version;
    let bad_replace = groups
        .replace_members(
            group.id,
            NodeGroupMembersRequest {
                members: vec![member(group.id, b.id), member(group.id, c_id)],
            },
        )
        .await
        .expect_err("bad replace");
    assert_eq!(bad_replace.code, ErrorCode::NotFound);
    let members = groups.list_members(group.id).await.expect("list members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].node_id, a.id, "failed replace changed nothing");
    assert_eq!(
        nodes.get_node(a.id).await.expect("get a").config_version,
        a_version_before,
        "failed replace bumped nothing"
    );

    // Successful replace: union of old+new members bumped exactly once.
    let replaced = groups
        .replace_members(
            group.id,
            NodeGroupMembersRequest {
                members: vec![member(group.id, b.id), member(group.id, a.id)],
            },
        )
        .await
        .expect("replace members");
    assert_eq!(replaced.len(), 2);
    assert_eq!(
        nodes.get_node(a.id).await.expect("get a").config_version,
        a_version_before + 1
    );
    assert_eq!(nodes.get_node(b.id).await.expect("get b").config_version, 1);

    // Group scalar update bumps member versions in its transaction.
    let renamed = groups
        .update_group(
            group.id,
            serde_json::from_value(json!({"name": "renamed-g"})).expect("group update"),
        )
        .await
        .expect("update group");
    assert_eq!(renamed.name, "renamed-g");
    assert_eq!(
        nodes.get_node(a.id).await.expect("get a").config_version,
        a_version_before + 2
    );

    // Node delete refused while a member; allowed after removal.
    let delete_err = nodes
        .delete_node(a.id)
        .await
        .expect_err("delete member node");
    assert_eq!(delete_err.code, ErrorCode::Conflict);
    groups
        .remove_member(group.id, a.id)
        .await
        .expect("remove member");
    assert_eq!(
        nodes.get_node(a.id).await.expect("get a").config_version,
        a_version_before + 3,
        "member removal bumps the node version"
    );
    nodes
        .delete_node(a.id)
        .await
        .expect("delete node after removal");
    assert_eq!(
        nodes.get_node(a.id).await.expect_err("gone").code,
        ErrorCode::NotFound
    );

    state.db.close().await.expect("close db");
    cleanup(&path);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn group_validation_delete_and_group_pool_intersection() {
    let (state, path) = migrated_state().await;
    let nodes = NodeService::from_state(&state);
    let groups = NodeGroupService::from_state(&state);

    for overrides in [
        json!({"multiplier_bps": 0}),
        json!({"multiplier_bps": -1}),
        json!({"overhead_factor_bps": 0}),
        json!({"public_addrs": ["127.0.0.1"]}),
    ] {
        let err = groups
            .create_group(group_req(overrides.clone()))
            .await
            .expect_err("invalid group");
        let expected = if overrides.to_string().contains("127.0.0.1") {
            ErrorCode::SsrfBlocked
        } else {
            ErrorCode::ValidationFailed
        };
        assert_eq!(err.code, expected, "overrides: {overrides}");
    }

    let free = groups
        .create_group(group_req(
            json!({"name":"explicit-free","multiplier_bps":0,"confirm_free_rate":true}),
        ))
        .await
        .unwrap();
    assert_eq!(free.multiplier_bps, 0);
    let unchanged = groups
        .update_group(
            free.id,
            serde_json::from_value(json!({"name":"free-updated"})).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unchanged.multiplier_bps, 0);
    groups.delete_group(free.id).await.unwrap();
    let a = nodes
        .create_node(node_req(
            json!({"name": "ga", "port_pool_spec": "20000-20099", "reserved_ports": "20010"}),
        ))
        .await
        .expect("node a");
    let b = nodes
        .create_node(node_req(
            json!({"name": "gb", "port_pool_spec": "20050-20149", "reserved_ports": ""}),
        ))
        .await
        .expect("node b");
    let far = nodes
        .create_node(node_req(
            json!({"name": "far", "port_pool_spec": "30000-30009", "reserved_ports": ""}),
        ))
        .await
        .expect("node far");

    let g1 = groups
        .create_group(group_req(json!({"name": "g1"})))
        .await
        .expect("g1");
    groups
        .add_member(g1.id, member(g1.id, a.id))
        .await
        .expect("add a");
    groups
        .add_member(g1.id, member(g1.id, b.id))
        .await
        .expect("add b");
    let g2 = groups
        .create_group(group_req(json!({"name": "g2"})))
        .await
        .expect("g2");
    groups
        .add_member(g2.id, member(g2.id, far.id))
        .await
        .expect("add far");

    // Strict intersection across every member of every listed group.
    let port = nodes
        .allocate_port_for_groups(&[g1.id], &(32768..=60999))
        .await
        .expect("group allocation");
    assert_eq!(port, 20050);
    let disjoint = nodes
        .allocate_port_for_groups(&[g1.id, g2.id], &(32768..=60999))
        .await
        .expect_err("disjoint intersection");
    assert_eq!(disjoint.code, ErrorCode::QuotaExceeded);
    let missing_group = nodes
        .allocate_port_for_groups(&[Uuid::new_v4()], &(32768..=60999))
        .await
        .expect_err("missing group");
    assert_eq!(missing_group.code, ErrorCode::NotFound);

    // Deleting a group removes memberships and bumps former members.
    let b_version = nodes.get_node(b.id).await.expect("get b").config_version;
    groups.delete_group(g1.id).await.expect("delete group");
    assert_eq!(
        groups.get_group(g1.id).await.expect_err("gone").code,
        ErrorCode::NotFound
    );
    assert_eq!(
        nodes
            .get_node(b.id)
            .await
            .expect("b survives")
            .config_version,
        b_version + 1
    );
    assert_eq!(
        groups
            .list_groups(&PageQuery::default())
            .await
            .expect("list groups")
            .total,
        1
    );

    // Group list q filter.
    let filtered = groups
        .list_groups(&PageQuery {
            page: None,
            per_page: None,
            q: Some("g2".to_string()),
            sort: None,
        })
        .await
        .expect("filtered groups");
    assert_eq!(filtered.total, 1);
    assert_eq!(filtered.items[0].name, "g2");

    state.db.close().await.expect("close db");
    cleanup(&path);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn enroll_token_issue_consume_once_expiry_and_hash_at_rest() {
    let (state, path) = migrated_state().await;
    let svc = NodeService::from_state(&state);
    let node = svc
        .create_node(node_req(json!({})))
        .await
        .expect("create node");
    let cluster_after_create = state.config_version.load(Ordering::SeqCst);

    // Client TTL above the pin is clamped to 900s server-side.
    let issued = svc
        .issue_enroll_token(
            node.id,
            &EnrollTokenCreateRequest {
                ttl_secs: Some(999_999),
            },
        )
        .await
        .expect("issue token");
    let ttl = (issued.expires_at - Utc::now()).num_seconds();
    assert!(ttl <= 900 && ttl > 800, "ttl clamped to 900s, got {ttl}");
    let token = issued.token.expose().to_string();
    assert_eq!(token.len(), 64, "32 random bytes hex-encoded");
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(
        issued
            .install_command
            .expose()
            .contains("panel.example.com")
    );
    assert!(!issued.install_command.expose().contains(&token));
    assert!(issued.install_command.expose().contains("/dev/tty"));
    let debug_rendered = format!("{issued:?}");
    assert!(
        !debug_rendered.contains(&token),
        "token must be redacted in Debug"
    );
    assert_eq!(
        state.config_version.load(Ordering::SeqCst),
        cluster_after_create,
        "token issue is not node configuration"
    );

    // Hash at rest: DB row never contains the plaintext token.
    let rows = enroll_token::Entity::find()
        .filter(enroll_token::Column::NodeId.eq(node.id))
        .all(&state.db)
        .await
        .expect("token rows");
    assert_eq!(rows.len(), 1);
    assert_ne!(rows[0].token_hash, token);
    assert_eq!(rows[0].token_hash, hash_enroll_token(&token));
    assert!(
        !format!("{:?}", rows[0]).contains(&token),
        "entity Debug redacts the hash"
    );
    assert!(rows[0].consumed_at.is_none());

    // One-time consume; replay and unknown tokens fail identically.
    assert_eq!(
        svc.consume_enroll_token(&token).await.expect("consume"),
        node.id
    );
    for replay in [
        token.as_str(),
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    ] {
        let err = svc
            .consume_enroll_token(replay)
            .await
            .expect_err("replay/unknown");
        assert_eq!(err.code, ErrorCode::Unauthorized);
    }

    // Reissue supersedes still-unconsumed tokens.
    let second = svc
        .issue_enroll_token(node.id, &EnrollTokenCreateRequest::default())
        .await
        .expect("issue second");
    let third = svc
        .issue_enroll_token(node.id, &EnrollTokenCreateRequest::default())
        .await
        .expect("issue third");
    assert!(
        svc.consume_enroll_token(second.token.expose())
            .await
            .is_err()
    );
    assert_eq!(
        svc.consume_enroll_token(third.token.expose())
            .await
            .expect("consume third"),
        node.id
    );

    // Expiry boundary at the CAS: expires_at == now is already
    // expired (strict `expires_at > now` in the UPDATE), and the
    // failed CAS must leave the row unconsumed for the instant just
    // before expiry.
    let boundary = svc
        .issue_enroll_token(node.id, &EnrollTokenCreateRequest::default())
        .await
        .expect("issue boundary token");
    let at_expiry = svc
        .consume_enroll_token_at(boundary.token.expose(), boundary.expires_at)
        .await
        .expect_err("consume at expiry instant");
    assert_eq!(at_expiry.code, ErrorCode::Unauthorized);
    let before_expiry = boundary.expires_at - chrono::Duration::seconds(1);
    assert_eq!(
        svc.consume_enroll_token_at(boundary.token.expose(), before_expiry)
            .await
            .expect("consume just before expiry"),
        node.id
    );
    // Expired tokens never consume.
    let expiring = svc
        .issue_enroll_token(node.id, &EnrollTokenCreateRequest::default())
        .await
        .expect("issue expiring");
    let row = enroll_token::Entity::find()
        .filter(enroll_token::Column::NodeId.eq(node.id))
        .filter(enroll_token::Column::ConsumedAt.is_null())
        .one(&state.db)
        .await
        .expect("find pending token")
        .expect("pending token row");
    let mut active = row.into_active_model();
    active.expires_at = sea_orm::Set(Utc::now() - chrono::Duration::seconds(5));
    active.update(&state.db).await.expect("expire token row");
    let err = svc
        .consume_enroll_token(expiring.token.expose())
        .await
        .expect_err("expired token");
    assert_eq!(err.code, ErrorCode::Unauthorized);

    // ttl_secs = 0 rejected; unknown node 404.
    let zero = svc
        .issue_enroll_token(node.id, &EnrollTokenCreateRequest { ttl_secs: Some(0) })
        .await
        .expect_err("zero ttl");
    assert_eq!(zero.code, ErrorCode::ValidationFailed);
    let missing = svc
        .issue_enroll_token(Uuid::new_v4(), &EnrollTokenCreateRequest::default())
        .await
        .expect_err("missing node");
    assert_eq!(missing.code, ErrorCode::NotFound);

    state.db.close().await.expect("close db");
    cleanup(&path);
}

async fn oneshot_json(
    app: axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let payload = match &body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let request = builder.body(payload).expect("request");
    let response = app.oneshot(request).await.expect("oneshot response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body");
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("json response body")
    };
    (status, parsed)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn routes_oneshot_nodes_groups_and_auth() {
    let (state, path) = migrated_state().await;
    let app = || {
        nodes::router()
            .merge(node_groups::router())
            .with_state(state.clone())
            .layer(Extension(subject()))
    };

    // No subject in extensions -> 401 before the service runs.
    let unauthenticated = nodes::router().with_state(state.clone());
    let (status, _) = oneshot_json(unauthenticated, "GET", "/api/v1/nodes", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Create node through the route (201 + envelope).
    let (status, body) = oneshot_json(
        app(),
        "POST",
        "/api/v1/nodes",
        Some(json!({
            "name": "route-node",
            "port_pool_spec": "20000-20099",
            "listen_ips": ["10.0.0.9"],
            "public_addrs": ["route.example.com"],
            "tunnel_endpoint": {"addr": "10.0.0.9", "port": 8443},
            "ed25519_pubkey": "",
            "node_billing_direction": "nic_tx_only",
            "over_limit_action": "alert"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {body}");
    let node_id: Uuid = serde_json::from_value(body["data"]["id"].clone()).expect("node id");
    assert_eq!(body["data"]["status"], "offline");

    // Bad payload -> frozen validation error body shape.
    let (status, body) = oneshot_json(
        app(),
        "POST",
        "/api/v1/nodes",
        Some(json!({
            "name": "x",
            "listen_ips": ["10.0.0.9"],
            "public_addrs": ["127.0.0.1"],
            "tunnel_endpoint": {},
            "ed25519_pubkey": "",
            "node_billing_direction": "nic_tx_only",
            "over_limit_action": "alert"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["code"], "SSRF_BLOCKED");

    // Patch rename + drain lifecycle over HTTP.
    let (status, body) = oneshot_json(
        app(),
        "PATCH",
        &format!("/api/v1/nodes/{node_id}"),
        Some(json!({"name": "route-renamed"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["data"]["config_version"], 1);
    let (status, body) = oneshot_json(
        app(),
        "POST",
        &format!("/api/v1/nodes/{node_id}/drain"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["data"]["status"], "drain");

    // Enroll token over HTTP: wire shows plaintext exactly once.
    let (status, body) = oneshot_json(
        app(),
        "POST",
        &format!("/api/v1/nodes/{node_id}/enroll-token"),
        Some(json!({"ttl_secs": 99999})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {body}");
    let token = body["data"]["token"]
        .as_str()
        .expect("token on wire")
        .to_string();
    let svc = NodeService::from_state(&state);
    assert_eq!(
        svc.consume_enroll_token(&token).await.expect("consume"),
        node_id
    );

    // Group + membership over HTTP, duplicate member -> 409.
    let (status, body) = oneshot_json(
        app(),
        "POST",
        "/api/v1/node-groups",
        Some(json!({
            "name": "route-g", "role": "hybrid",
            "billing_direction": "both_sum", "multiplier_mode": "sum",
            "multiplier_bps": 10000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {body}");
    let group_id: Uuid = serde_json::from_value(body["data"]["id"].clone()).expect("group id");
    let member_body = json!({"group_id": group_id, "node_id": node_id});
    let (status, _) = oneshot_json(
        app(),
        "POST",
        &format!("/api/v1/node-groups/{group_id}/members"),
        Some(member_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = oneshot_json(
        app(),
        "POST",
        &format!("/api/v1/node-groups/{group_id}/members"),
        Some(member_body),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body: {body}");
    assert_eq!(body["code"], "CONFLICT");

    // List endpoint.
    let (status, body) = oneshot_json(app(), "GET", "/api/v1/nodes?page=1&per_page=10", None).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["data"]["total"], 1);

    // Denying authorizer -> 403 with the frozen error shape.
    let deny_state = {
        let mut denied = state.clone();
        denied.authorizer = Arc::new(DenyAll);
        denied
    };
    let denied_app = nodes::router()
        .with_state(deny_state)
        .layer(Extension(subject()));
    let rates_url = format!("/api/v1/nodes/{node_id}/user-rates/{}", Uuid::new_v4());
    let limits = json!({"upload_bps":8, "download_bps":16});
    for (verb, body) in [("GET", None), ("PUT", Some(limits))] {
        let (status, _) = oneshot_json(denied_app.clone(), verb, &rates_url, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, body) =
        oneshot_json(denied_app, "GET", &format!("/api/v1/nodes/{node_id}"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "FORBIDDEN");

    state.db.close().await.expect("close db");
    cleanup(&path);
}

#[path = "node/managed.rs"]
mod managed;

#[tokio::test]
async fn reaudit_node_null_should_clear_monthly_limit() {
    let (state, path) = migrated_state().await;
    let svc = NodeService::from_state(&state);
    let node = svc
        .create_node(node_req(json!({
            "monthly_traffic_limit_bytes":0, "nat_port_map":{"20000":4321},
            "expires_at":"2037-01-01T00:00:00Z", "provider":"example", "max_offline_secs":30
        })))
        .await
        .unwrap();
    let rename = serde_json::from_value(json!({"name":"test-node"})).unwrap();
    let preserved = svc.update_node(node.id, rename).await.unwrap();
    assert_eq!(preserved.monthly_traffic_limit_bytes, Some(0));
    assert_eq!(preserved.nat_port_map, node.nat_port_map);
    assert_eq!(preserved.provider, node.provider);
    assert_eq!(preserved.max_offline_secs, Some(30));
    assert_eq!(preserved.expires_at, node.expires_at);
    let clears = json!({"monthly_traffic_limit_bytes":null, "nat_port_map":null,
        "expires_at":null, "provider":null, "max_offline_secs":null});
    let update: NodeUpdateRequest = serde_json::from_value(clears.clone()).unwrap();
    assert_eq!(serde_json::to_value(&update).unwrap(), clears);
    let new = svc.update_node(node.id, update).await.unwrap();
    let stored = svc.get_node(node.id).await.unwrap();
    for row in [new, stored] {
        assert_eq!(row.monthly_traffic_limit_bytes, None);
        assert_eq!(row.nat_port_map, None);
        assert_eq!(row.expires_at, None);
        assert_eq!(row.provider, None);
        assert_eq!(row.max_offline_secs, None);
    }
    drop(svc);
    drop(state);
    cleanup(&path);
}

#[tokio::test]
async fn group_sources_validate_cas_and_update_node_generation_together() {
    use relvo_panel_core::services::node_group::sources::GroupSources;
    let (state, path) = migrated_state().await;
    let nodes = NodeService::from_state(&state);
    let groups = NodeGroupService::from_state(&state);
    let node = nodes
        .create_node(node_req(json!({"name":"source"})))
        .await
        .unwrap();
    let group = groups.create_group(group_req(json!({}))).await.unwrap().id;
    groups
        .add_member(group, member(group, node.id))
        .await
        .unwrap();
    assert!(groups.sources(group).await.unwrap().revision.is_none());
    let policy = GroupSources {
        allow: vec!["::ffff:192.0.2.9/120".into()],
        deny: vec!["192.0.2.45".into()],
        revision: None,
    };
    let updated = groups.set_sources(group, policy.clone()).await.unwrap();
    assert_eq!(updated.allow, ["192.0.2.0/24"]);
    assert_eq!(groups.sources(group).await.unwrap().deny, ["192.0.2.45/32"]);
    assert_eq!(nodes.get_node(node.id).await.unwrap().config_version, 2);
    assert_eq!(
        groups.set_sources(group, policy).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    let mut bad = updated.clone();
    bad.allow.push("invalid".into());
    assert_eq!(
        groups.set_sources(group, bad).await.unwrap_err().code,
        ErrorCode::BadRequest
    );
    assert_eq!(nodes.get_node(node.id).await.unwrap().config_version, 2);
    let cleared = groups
        .set_sources(
            group,
            GroupSources {
                revision: updated.revision,
                ..GroupSources::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(cleared.revision, updated.revision);
    assert_eq!(groups.sources(group).await.unwrap().allow.len(), 0);
    assert_eq!(nodes.get_node(node.id).await.unwrap().config_version, 3);
    state.db.close().await.unwrap();
    cleanup(&path);
}
