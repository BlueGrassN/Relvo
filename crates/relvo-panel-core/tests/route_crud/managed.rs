//! Node, group and route allocation share a persisted managed listener.
use super::*;
use relvo_crypto::ed25519::{generate_keypair, public_key_to_hex};
use relvo_panel_core::{
    dto::{NodeCreateRequest, NodeGroupMemberDto, NodeGroupMembersRequest, NodeUpdateRequest},
    hub::{SnapshotSource, snapshot_db::DbSnapshotSource},
    services::{node::NodeService, node_group::NodeGroupService},
};
use relvo_proto::v1::TunnelRole;
use sea_orm::{ColumnTrait, QueryFilter};

fn key() -> String {
    public_key_to_hex(&generate_keypair().unwrap().verifying_key())
}

async fn create(w: &World, addr: &str, pool: &str) -> (Uuid, Uuid) {
    let req: NodeCreateRequest = serde_json::from_value(json!({
        "name":addr,"port_pool_spec":pool,"listen_ips":[],"public_addrs":[],
        "ed25519_pubkey":key(),"node_billing_direction":"nic_tx_only","over_limit_action":"alert",
        "tunnel_endpoint":{"mode":"auto_tls","addr":addr}
    }))
    .unwrap();
    let model = NodeService::from_state(&w.state)
        .create_node(req)
        .await
        .unwrap();
    let membership = node_group_member::Entity::find()
        .filter(node_group_member::Column::NodeId.eq(model.id))
        .one(&w.db)
        .await
        .unwrap()
        .unwrap();
    (model.id, membership.group_id)
}

#[tokio::test]
async fn a_single_port_node_can_receive_tls_but_cannot_allocate_its_listener_to_business_rules() {
    let w = setup(PolicySpec::default()).await;
    let (edge, group) = create(&w, "2606:4700:4700::1111", "18122").await;
    let nodes = NodeService::from_state(&w.state);
    assert_eq!(
        nodes.allocate_port(edge).await.unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
    assert!(
        nodes
            .allocate_port_for_groups(&[group], &(32768..=60999))
            .await
            .is_err()
    );
    for port in ["18122", ""] {
        assert!(
            w.routes()
                .create(&make_req(w.ws, group, port), None)
                .await
                .is_err()
        );
    }
    let (ingress, entry) = create(&w, "entry.example", "18123-18125").await;
    let mut req = make_req(w.ws, entry, "");
    req.hops = vec![hop(0, edge, "[2606:4700:4700::1111]:18122")];
    req.targets[0].host = "service.example".into();
    let rule = w.routes().create(&req, None).await.unwrap();
    assert_eq!(rule.listen_port_start, 18123);
    let snapshots = DbSnapshotSource::new(w.db.clone(), "managed");
    for (id, role) in [(edge, TunnelRole::Egress), (ingress, TunnelRole::Ingress)] {
        let view = snapshots
            .project(id, "managed", false)
            .await
            .unwrap()
            .snapshot;
        assert_eq!(view.rules.len(), 1);
        let signed = &view.rules[0];
        assert_eq!(signed.rule_id, rule.id.to_string());
        assert_eq!(
            signed.tunnel_assignment.as_ref().unwrap().role,
            i32::from(role)
        );
        assert_eq!(signed.hops[0].endpoint, "[2606:4700:4700::1111]:18122");
        assert_eq!(signed.targets[0].host, "service.example");
    }
    assert!(
        w.routes()
            .create(&make_req(w.ws, entry, "18124-18125"), None)
            .await
            .is_err()
    );
    assert_eq!(
        w.routes()
            .create(&make_req(w.ws, entry, ""), None)
            .await
            .unwrap()
            .listen_port_start,
        18124
    );
    assert!(
        w.routes()
            .create(&make_req(w.ws, entry, ""), None)
            .await
            .is_err()
    );
    w.close().await;
}

#[tokio::test]
async fn switching_to_managed_honors_pinned_and_group_routes_even_while_suspended() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let routed = svc
        .create(&make_req(w.ws, w.group_in, "18998-18999"), None)
        .await
        .unwrap();
    svc.suspend(routed.id, None).await.unwrap();
    let mut pinned = make_req(w.ws, w.group_in, "18997");
    pinned.pinned_ingress_node_id = Some(w.node_in);
    svc.create(&pinned, None).await.unwrap();
    let managed = NodeService::from_state(&w.state)
        .update_node(
            w.node_in,
            NodeUpdateRequest {
                tunnel_endpoint: Some(json!({"mode":"auto_tls","addr":"entry.example"})),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(managed.tunnel_endpoint["port"], 18996);
    let mut pinned = make_req(w.ws, w.group_in, "18996");
    pinned.pinned_ingress_node_id = Some(w.node_in);
    assert!(svc.create(&pinned, None).await.is_err());
    assert!(
        svc.create(&make_req(w.ws, w.group_in, "18995-18996"), None)
            .await
            .is_err()
    );
    let (edge, _) = create(&w, "exit.example", "18999").await;
    let dto = || NodeGroupMemberDto {
        group_id: w.group_in,
        node_id: edge,
        priority: 0,
        weight: 1,
        is_backup: false,
    };
    let groups = NodeGroupService::from_state(&w.state);
    assert_eq!(
        groups.add_member(w.group_in, dto()).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        groups
            .replace_members(
                w.group_in,
                NodeGroupMembersRequest {
                    members: vec![dto()]
                }
            )
            .await
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let old = groups.list_members(w.group_in).await.unwrap();
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].node_id, w.node_in);
    svc.delete(routed.id, None).await.unwrap();
    groups.add_member(w.group_in, dto()).await.unwrap();
    w.close().await;
}

#[tokio::test]
async fn manual_tcp_hops_require_a_node_and_a_projectable_scheme_on_create_and_update() {
    let w = setup(PolicySpec::default()).await;
    super::udp_placement::enroll_path(&w).await;
    let service = w.routes();
    let source = DbSnapshotSource::new(w.db.clone(), "manual");
    let mut request = make_req(w.ws, w.group_in, "18120");
    let tls = hop(0, w.node_egress, "egress.example:9002");
    request.hops = vec![tls.clone()];
    let saved = service.create(&request, None).await.unwrap();
    let name = relvo_crypto::ca::node_dns_name(*w.node_egress.as_bytes());
    assert_eq!(saved.hops[0].server_name, name);
    let before = node_version(&w.db, w.node_in).await;
    request.matcher_value = "18121".into();
    for (scheme, field) in [
        ("raw", "hops.scheme"),
        ("invalid!", "hops.scheme"),
        ("cdn_wss", "hops.endpoint"),
        ("TLS", "hops.scheme"),
        ("tls", "hops.node_id"),
        ("tls", "hops.server_name"),
        ("wss", "hops.hop_index"),
    ] {
        let mut bad = tls.clone();
        bad.scheme = scheme.into();
        if field == "hops.endpoint" {
            bad.endpoint.push_str("/path#fragment");
        } else if field == "hops.node_id" {
            bad.node_id = Uuid::nil();
            bad.via_endpoint.clone_from(&bad.endpoint);
        } else if field == "hops.hop_index" {
            bad.hop_index = 1;
        } else if field == "hops.server_name" {
            bad.server_name = relvo_crypto::ca::node_dns_name(*w.node_relay.as_bytes());
        }
        request.hops = vec![bad];
        let patch = RouteUpdateRequest {
            hops: Some(request.hops.clone()),
            ..Default::default()
        };
        for err in [
            service.create(&request, None).await.unwrap_err(),
            service.update(saved.id, &patch, None).await.unwrap_err(),
        ] {
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert!(err.params.contains_key(field), "{err:?}");
        }
        assert_eq!(node_version(&w.db, w.node_in).await, before);
    }
    let mut ws = tls;
    ws.scheme = "wss".into();
    request.hops = vec![ws];
    let second = service.create(&request, None).await.unwrap();
    for node in [w.node_in, w.node_egress] {
        let view = source
            .project(node, "manual", false)
            .await
            .unwrap()
            .snapshot;
        assert_eq!(view.rules.len(), 2);
        for (id, scheme) in [(saved.id, "tls"), (second.id, "wss")] {
            let rule = view
                .rules
                .iter()
                .find(|r| r.rule_id == id.to_string())
                .unwrap();
            assert_eq!(rule.hops[0].scheme, scheme);
            assert_eq!(rule.hops[0].server_name, name);
        }
    }
    for (supplied, expected) in [("alias.example", "alias.example"), ("  ", name.as_str())] {
        let mut hop = saved.hops[0].clone();
        hop.server_name = supplied.into();
        let patch = RouteUpdateRequest {
            hops: Some(vec![hop]),
            ..Default::default()
        };
        let updated = service.update(saved.id, &patch, None).await.unwrap();
        assert_eq!(updated.hops[0].server_name, expected);
    }
    w.close().await;
}

async fn assert_exit_withdrawn(db: &DatabaseConnection, id: Uuid, exit: Uuid) {
    use relvo_panel_core::entity::route_node_status;
    let history = route_node_status::Entity::find_by_id((id, exit))
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(history.state, route_node_status::WITHDRAWN);
    assert!(history.applied_version > 0);
    assert!(history.actual_listen_port.is_none());
}

#[tokio::test]
async fn failback_requires_fresh_acks_from_ingress_relay_and_returning_exit() {
    use relvo_panel_core::{
        dto::enums::SyncState,
        hub::{RouteStatusSink, RouteStatusUpsert, db::DbRouteStatusSink, seams::StatusResult},
    };

    let w = setup(PolicySpec::default()).await;
    let service = w.routes();
    let sink = DbRouteStatusSink::new(w.db.clone());
    let source = DbSnapshotSource::new(w.db.clone(), "failback");
    let primary = hop(1, w.node_egress, "egress.example:9002");
    let backup = hop(1, w.node_hybrid, "hybrid.example:9003");
    let hops = |exit| vec![hop(0, w.node_relay, "relay.example:9001"), exit];
    let mut request = make_req(w.ws, w.group_in, "18120");
    request.hops = hops(primary.clone());
    let id = service.create(&request, None).await.unwrap().id;
    let ack = async |node_id| RouteStatusUpsert {
        node_id,
        route_id: id,
        state: "synced".into(),
        last_error: String::new(),
        applied_version: node_version(&w.db, node_id).await,
        actual_listen_port: std::num::NonZeroU16::new(if node_id == w.node_in { 18120 } else { 0 }),
    };
    for (phase, expected) in [
        ("received", SyncState::Received),
        ("bound", SyncState::Bound),
    ] {
        let mut report = ack(w.node_in).await;
        report.state = phase.into();
        if phase == "received" {
            report.actual_listen_port = None;
        }
        sink.upsert_bound(&source, &[report], None).await.unwrap();
        let status = service
            .node_status(id)
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.node_id == w.node_in)
            .unwrap();
        assert_eq!(status.state, expected);
        assert_eq!(status.applied_version, 0);
        assert!(status.desired_version > 0);
        assert_eq!(status.reported_version, status.desired_version);
        assert_ne!(status.config_revision, "");
    }
    for exit in [w.node_egress, w.node_hybrid] {
        for node in [w.node_in, w.node_relay, exit] {
            let status = ack(node).await;
            assert!(matches!(
                sink.upsert_bound(&source, &[status], None).await.unwrap()[..],
                [StatusResult::Stored]
            ));
        }
        let statuses = service.node_status(id).await.unwrap();
        for status in statuses {
            assert_eq!(
                status.actual_listen_port,
                (status.node_id == w.node_in).then_some(18120)
            );
        }
        let old = ack(w.node_relay).await;
        let next = if exit == w.node_egress {
            &backup
        } else {
            &primary
        };
        let patch = RouteUpdateRequest {
            hops: Some(hops(next.clone())),
            ..Default::default()
        };
        let updated = service.update(id, &patch, None).await.unwrap();
        for hop in &updated.hops {
            assert_eq!(
                hop.server_name,
                relvo_crypto::ca::node_dns_name(*hop.node_id.as_bytes())
            );
        }
        assert!(matches!(
            sink.upsert_bound(&source, &[old], None).await.unwrap()[..],
            [StatusResult::Superseded]
        ));
        let states = service.node_status(id).await.unwrap();
        assert_eq!(states.len(), 3);
        assert!(states.iter().all(|s| s.state == SyncState::Pending));
        assert!(states.iter().all(|s| s.actual_listen_port.is_none()));
        assert!(states.iter().all(|s| s.node_id != exit));
        assert_eq!(
            states.iter().filter(|s| s.applied_version > 0).count(),
            if exit == w.node_egress { 2 } else { 3 }
        );
        assert_exit_withdrawn(&w.db, id, exit).await;
    }
    for node in [w.node_in, w.node_egress, w.node_relay] {
        let report = ack(node).await;
        sink.upsert_bound(&source, &[report], None).await.unwrap();
        let states = service.node_status(id).await.unwrap();
        let relay = states.iter().find(|s| s.node_id == w.node_relay).unwrap();
        assert_eq!(relay.state == SyncState::Synced, node == w.node_relay);
    }
    w.close().await;
}

#[tokio::test]
async fn pinned_routes_resolve_the_same_manual_address_as_node_writes() {
    let w = setup(PolicySpec::default()).await;
    let nodes = NodeService::from_state(&w.state);
    let update = |value| NodeUpdateRequest {
        tunnel_endpoint: Some(value),
        ..Default::default()
    };
    let endpoint = json!({"addr":"2606:4700:4700::1111","port":8443});
    let saved = nodes
        .update_node(w.node_in, update(endpoint.clone()))
        .await
        .unwrap();
    assert_eq!(saved.tunnel_endpoint, endpoint);
    for invalid in [
        json!({"ip":"10.1.1.1","port":8443}),
        json!({"host":"in.example","port":8443}),
        json!({"hostname":"in.example","port":8443}),
        json!({"address":"in.example","port":8443}),
        json!({"endpoint":"in.example:8443"}),
        json!({"addr":"in.example","port":"8443"}),
        json!({"addr":"in.example","port":25}),
        json!({"addr":"in.example","port":8443,"host":"other.example"}),
        json!({"addr":"in.example","port":8443,"tunnel_listens":[{"scheme":"raw","addr":"in.example","port":9000}]}),
        json!({"addr":"in.example","port":8443,"tunnel_listens":[{"scheme":"fixture_stream","addr":"in.example","port":9000}]}),
        json!("in.example:8443"),
        json!(["in.example", 8443]),
        json!({"addr":"in.example","port":8443,"tunnel_listens":[["fixture_stream","in.example",9001]]}),
        json!([endpoint]),
    ] {
        let err = nodes
            .update_node(w.node_in, update(invalid))
            .await
            .unwrap_err();
        assert_eq!(err.params["field"], "tunnel_endpoint");
    }
    let mut request = make_req(w.ws, w.group_in, "18123");
    request.pinned_ingress_node_id = Some(w.node_in);
    request.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    request.hops[0].via_endpoint = "[2606:4700:4700::1111]:8443".into();
    let err = w.routes().create(&request, None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::LoopDetected);
    request.hops[0].via_endpoint.clear();
    w.routes()
        .create(&request, None)
        .await
        .expect("manual endpoint is usable");
    w.close().await;
}

#[tokio::test]
async fn direct_group_change_tracks_current_unpinned_recipients_only() {
    let w = setup(PolicySpec::default()).await;
    let routes = w.routes();
    let groups = NodeGroupService::from_state(&w.state);
    let mut input = make_req(w.ws, w.group_hybrid, "18131");
    let id = routes.create(&input, None).await.unwrap().id;
    input = make_req(w.ws, w.group_hybrid, "18132");
    input.pinned_ingress_node_id = Some(w.node_hybrid);
    let pin = routes.create(&input, None).await.unwrap().id;
    let current = async |rule| {
        routes
            .node_status(rule)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.node_id)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let one = [w.node_hybrid].into();
    let two = [w.node_hybrid, w.node_in].into();
    let dto = NodeGroupMemberDto {
        group_id: w.group_hybrid,
        node_id: w.node_in,
        weight: 1,
        priority: 0,
        is_backup: false,
    };
    assert_eq!(current(id).await, one);
    for _ in 0..2 {
        groups
            .add_member(w.group_hybrid, dto.clone())
            .await
            .unwrap();
        assert_eq!(current(id).await, two);
        assert_eq!(current(pin).await, one);
        groups
            .remove_member(w.group_hybrid, w.node_in)
            .await
            .unwrap();
        assert_eq!(current(id).await, one);
        assert_eq!(current(pin).await, one);
    }
    routes.delete(pin, None).await.unwrap();
    groups
        .remove_member(w.group_hybrid, w.node_hybrid)
        .await
        .unwrap();
    assert!(current(id).await.is_empty());
    w.close().await;
}
