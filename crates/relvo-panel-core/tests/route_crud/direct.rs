//! Registered target policy through the public DTOs, router and migrated DB.
use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use relvo_panel_core::entity::route;
use relvo_panel_core::{
    dto::enums::{PortMapMode, TunnelDirection},
    services::node_group::NodeGroupService,
};
use tower::ServiceExt;

fn register(w: &mut World) {
    w.state.target_selector = Some(Arc::new(Selector));
    w.state.assigned_streams = w.state.assigned_streams.with_target_policy(|input| {
        if input.targets.len() <= 3
            && input.protocol == Protocol::Tcp
            && input.direction == TunnelDirection::Forward
            && input.matcher_type == MatcherType::Port
            && input.hops.is_empty()
            && input.egress_bind_ip_override.is_none()
            && input.targets.iter().all(|t| t.weight == 1)
        {
            Ok(())
        } else {
            Err(relvo_panel_core::error::ApiError::bad_request(
                "unsupported test pool",
            ))
        }
    });
}

struct Selector;
#[async_trait]
impl relvo_core::TargetSelector for Selector {
    async fn select_route(
        &self,
        _: Uuid,
        _: &relvo_core::ConnectionContext,
    ) -> Result<relvo_core::RouteDecision, relvo_core::CoreError> {
        panic!("the panel must not dial a pool")
    }
    async fn report_outcome(&self, _: Uuid, _: &str, _: bool, _: Option<u32>) {
        panic!("the panel does not own connections")
    }
}

fn request(w: &World, port: &str) -> RouteCreateRequest {
    let mut req = make_req(w.ws, w.group_in, port);
    req.targets = serde_json::from_value(json!([
        {"host":"Z.Example.","port":8443,"dns_policy":"prefer_v6"},
        {"host":"::ffff:1.1.1.1","port":443,"dns_policy":"v4_only"}
    ]))
    .unwrap();
    req
}

async fn api(w: &World, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = relvo_panel_core::routes::routes::router()
        .merge(relvo_panel_core::routes::batch_ops::router())
        .with_state(w.state.clone())
        .layer(axum::Extension(subject()))
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let json =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    (status, json)
}

pub(super) async fn batch(w: &World, id: Uuid, op: &str, params: Value) -> (StatusCode, Value) {
    api(
        w,
        "POST",
        "/api/v1/routes/batch-ops",
        json!({"mode":"atomic","op":op,"route_ids":[id],"params":params}),
    )
    .await
}

#[tokio::test]
async fn ordered_create_copy_patch_replace_and_resume_need_an_installed_selector() {
    let mut w = setup(PolicySpec::default()).await;
    let mut req = request(&w, "18101");
    let create = "/api/v1/routes";
    let (status, err) = api(&w, "POST", create, json!(req)).await;
    assert!(status.is_client_error(), "{err}");
    assert_eq!(node_version(&w.db, w.node_in).await, 0);
    w.state.target_selector = Some(Arc::new(Selector));
    assert!(
        api(&w, "POST", create, json!(req))
            .await
            .0
            .is_client_error()
    );
    register(&mut w);
    let (status, res) = api(&w, "POST", create, json!(req)).await;
    assert_eq!(status, StatusCode::CREATED, "{res}");
    let id: Uuid = serde_json::from_value(res["data"]["id"].clone()).unwrap();
    let targets = &res["data"]["targets"];
    assert_eq!(targets[0]["host"], "z.example");
    assert_eq!(targets[1]["host"], "1.1.1.1");
    req.targets = serde_json::from_value(targets.clone()).unwrap();
    req.matcher_value = "18102".into();
    req.port_map_mode = PortMapMode::ManyToOne;
    let (status, copy) = api(&w, "POST", create, json!(req)).await;
    assert_eq!(status, StatusCode::CREATED, "{copy}");
    assert_eq!(copy["data"]["targets"], *targets);
    req.targets.reverse();
    let (status, updated) = api(
        &w,
        "PATCH",
        &format!("{create}/{id}"),
        json!({"targets":req.targets}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["data"]["targets"][0], targets[1]);
    let (status, result) = batch(&w, id, "replace_target", json!({"targets":targets})).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let read = w.routes().get(id).await.unwrap();
    assert_eq!(json!(read.targets), *targets);
    assert!(json!(read).get("management").is_none());
    w.routes().suspend(id, None).await.unwrap();
    let version = node_version(&w.db, w.node_in).await;
    w.state.target_selector = None;
    let hidden = w.routes().get(id).await.unwrap();
    assert!(hidden.hops.is_empty() && hidden.targets.is_empty());
    assert_eq!(json!(hidden)["management"], "unavailable");
    assert_eq!(hidden.config_revision, read.config_revision);
    let reduced = json!({"targets":[targets[0]]});
    assert_eq!(
        api(&w, "PATCH", &format!("{create}/{id}"), reduced.clone())
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert!(
        batch(&w, id, "replace_target", reduced)
            .await
            .0
            .is_client_error()
    );
    assert!(w.routes().resume(id, None).await.is_err());
    assert!(batch(&w, id, "resume", json!({})).await.0.is_client_error());
    assert!(
        batch(&w, id, "replace_target", json!({"targets":targets}))
            .await
            .0
            .is_client_error()
    );
    assert_eq!(node_version(&w.db, w.node_in).await, version);
    assert_eq!(
        w.routes().get(id).await.unwrap().lifecycle_state,
        RouteLifecycleState::Suspended
    );
    register(&mut w);
    assert_eq!(json!(w.routes().get(id).await.unwrap().targets), *targets);
    let (status, result) = batch(&w, id, "resume", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(
        w.routes().get(id).await.unwrap().lifecycle_state,
        RouteLifecycleState::Active
    );
    w.close().await;
}

#[tokio::test]
async fn stored_placement_is_opaque_on_reads_and_cannot_be_dropped_by_a_patch() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let id = svc
        .create(&make_req(w.ws, w.group_in, "18101"), None)
        .await
        .unwrap()
        .id;
    let uri = format!("/api/v1/routes/{id}");
    let list = format!("/api/v1/routes?workspace_id={}", w.ws);
    let saved = json!([{
        "hop_index":0, "node_id":w.node_egress, "scheme":"tls", "endpoint":"hidden.example:8443",
        "selection":{"group_id":w.group_egress, "opaque":"provider-option"}
    }]);
    for state in [
        RouteLifecycleState::Suspended,
        RouteLifecycleState::SuspendedExtension,
    ] {
        route::ActiveModel {
            id: Set(id),
            lifecycle_state: Set(state),
            hops_json: Set(saved.clone()),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .unwrap();
        let version = node_version(&w.db, w.node_in).await;
        let (status, detail) = api(&w, "GET", &uri, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        let (status, page) = api(&w, "GET", &list, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        for row in [&detail["data"], &page["data"]["items"][0]] {
            assert_eq!(row["id"], json!(id));
            assert_eq!(row["lifecycle_state"], json!(state));
            assert_eq!(row["management"], "unavailable");
            assert_eq!(row["hops"], json!([]));
            assert_eq!(row["targets"], json!([]));
            assert!(!row.to_string().contains("provider-option"));
            assert!(!row.to_string().contains("hidden.example"));
        }
        let patch = json!({"hops":[], "targets":[{"host":"1.1.1.1","port":443}]});
        assert_eq!(
            api(&w, "POST", &format!("{uri}/preview"), patch.clone())
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(api(&w, "PATCH", &uri, patch).await.0, StatusCode::CONFLICT);
        assert!(svc.resume(id, None).await.is_err());
        let stopped = svc.suspend(id, None).await.unwrap();
        assert!(stopped.hops.is_empty() && stopped.targets.is_empty());
        assert_eq!(node_version(&w.db, w.node_in).await, version);
        let original = route::Entity::find_by_id(id)
            .one(&w.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(original.hops_json, saved);
        assert_eq!(original.lifecycle_state, state);
    }
    w.close().await;
}

#[tokio::test]
async fn every_candidate_is_checked_before_any_write() {
    let mut w = setup(PolicySpec::default()).await;
    register(&mut w);
    let svc = w.routes();
    let req = request(&w, "18103");
    for bad in [
        json!({"host":"Z.EXAMPLE","port":8443}),
        json!({"host":"host:80","port":443}),
        json!({"host":"ip.example","port":0}),
        json!({"host":"ip.example","port":65536}),
        json!({"host":"ip.example","port":25}),
        json!({"host":"ip.example","port":443,"weight":0}),
        json!({"host":"ip.example","port":443,"weight":2}),
        json!({"host":"::ffff:8.8.8.8","port":443,"dns_policy":"v6_only"}),
        json!({"host":"2606:4700:4700::1111","port":443,"dns_policy":"v4_only"}),
        json!({"host":"::ffff:127.0.0.1","port":443}),
        json!({"host":"169.254.169.254","port":443}),
        json!({"host":"10.0.0.5","port":443}),
        json!({"host":"INGRESS.EXAMPLE.","port":18103}),
    ] {
        let mut invalid = req.clone();
        invalid.targets[1] = serde_json::from_value(bad.clone()).unwrap();
        assert!(svc.create(&invalid, None).await.is_err(), "{bad}");
    }
    let mut duplicate = req.clone();
    duplicate.targets[0] = duplicate.targets[1].clone();
    duplicate.targets[0].host = "1.1.1.1".into();
    assert!(svc.create(&duplicate, None).await.is_err());
    let mut loopback = req.clone();
    loopback.targets[1].port = 18103;
    loopback.listen_ip_override = Some("1.1.1.1".into());
    assert_eq!(
        svc.create(&loopback, None).await.unwrap_err().code,
        ErrorCode::LoopDetected
    );
    for forbidden in [
        RouteCreateRequest {
            protocol: Protocol::Udp,
            ..req.clone()
        },
        RouteCreateRequest {
            protocol: Protocol::TcpUdp,
            ..req.clone()
        },
        RouteCreateRequest {
            direction: TunnelDirection::Reverse,
            ..req.clone()
        },
        RouteCreateRequest {
            matcher_type: MatcherType::TlsSni,
            matcher_value: "valid.example".into(),
            ..req.clone()
        },
        RouteCreateRequest {
            matcher_value: "18103-18104".into(),
            ..req.clone()
        },
        RouteCreateRequest {
            hops: vec![hop(0, w.node_egress, "egress.example:9002")],
            ..req.clone()
        },
        RouteCreateRequest {
            egress_bind_ip_override: Some("8.8.8.8".into()),
            ..req.clone()
        },
    ] {
        assert!(svc.create(&forbidden, None).await.is_err());
    }
    assert_eq!(node_version(&w.db, w.node_in).await, 0);
    let mut full = req;
    for i in 2..=3 {
        full.targets.push(TargetDto {
            host: format!("t{i}.example"),
            ..full.targets[0].clone()
        });
    }
    assert!(svc.create(&full, None).await.is_err());
    full.targets.pop();
    assert_eq!(svc.create(&full, None).await.unwrap().targets.len(), 3);
    w.close().await;
}

#[tokio::test]
async fn private_candidates_follow_the_current_group_and_guard_even_for_domains() {
    let mut w = setup(PolicySpec::default()).await;
    register(&mut w);
    let svc = w.routes();
    let mut req = request(&w, "18104");
    req.targets[1].allow_private_lan = true;
    req.targets[1].host = "backup.example".into();
    assert_eq!(
        svc.create(&req, None).await.unwrap_err().code,
        ErrorCode::SsrfBlocked
    );
    let groups = NodeGroupService::from_state(&w.state);
    groups
        .update_group(
            w.group_in,
            serde_json::from_value(json!({"allow_private_targets":true})).unwrap(),
        )
        .await
        .unwrap();
    req.guard.block_ssrf_private = true;
    assert_eq!(
        svc.create(&req, None).await.unwrap_err().code,
        ErrorCode::SsrfBlocked
    );
    req.guard.block_ssrf_private = false;
    req.targets[1].host = "169.254.169.254".into();
    assert_eq!(
        svc.create(&req, None).await.unwrap_err().code,
        ErrorCode::SsrfBlocked
    );
    req.targets[1].host = "10.0.0.5".into();
    let route = svc.create(&req, None).await.unwrap();
    let (status, err) = batch(
        &w,
        route.id,
        "switch_ingress",
        json!({"ingress_group_id":w.group_hybrid}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{err}");
    assert_eq!(err["code"], "SSRF_BLOCKED");
    assert_eq!(
        svc.get(route.id).await.unwrap().ingress_group_id,
        Some(w.group_in)
    );
    svc.suspend(route.id, None).await.unwrap();
    groups
        .update_group(
            w.group_in,
            serde_json::from_value(json!({"allow_private_targets":false})).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        svc.resume(route.id, None).await.unwrap_err().code,
        ErrorCode::SsrfBlocked
    );
    w.close().await;
}

#[tokio::test]
async fn atomic_and_best_effort_never_publish_invalid_backups() {
    let mut w = setup(PolicySpec::default()).await;
    register(&mut w);
    let mut bad = request(&w, "18106");
    bad.targets[1].port = 25;
    let mut batch = BatchRoutesRequest {
        mode: BatchMode::Atomic,
        items: vec![request(&w, "18105"), bad],
    };
    let svc = w.routes();
    assert!(svc.batch(&batch, None).await.is_err());
    assert_eq!(node_version(&w.db, w.node_in).await, 0);
    batch.mode = BatchMode::BestEffort;
    let result = svc.batch(&batch, None).await.unwrap();
    assert!(result.results[0].ok && !result.results[1].ok);
    assert_eq!(node_version(&w.db, w.node_in).await, 1);
    assert_eq!(
        svc.get(result.results[0].route_id.unwrap())
            .await
            .unwrap()
            .targets
            .len(),
        2
    );
    w.close().await;
}

#[tokio::test]
async fn group_public_host_routes_cannot_point_back_to_an_automatic_listener() {
    let mut w = setup(PolicySpec::default()).await;
    register(&mut w);
    NodeGroupService::from_state(&w.state)
        .update_group(
            w.group_in,
            serde_json::from_value(json!({"public_addrs":["1.1.1.1/32"]})).unwrap(),
        )
        .await
        .unwrap();
    let mut req = request(&w, "");
    req.targets[1].port = 18000;
    let svc = w.routes();
    assert_eq!(
        svc.create(&req, None).await.unwrap_err().code,
        ErrorCode::LoopDetected
    );
    req.targets[1].port += 1;
    assert_eq!(
        svc.create(&req, None).await.unwrap().listen_port_start,
        18000
    );
    w.close().await;
}

#[tokio::test]
async fn direct_datagrams_require_a_literal_but_tcp_and_tunnel_names_stay_unresolved() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18107");
    req.targets[0].host = "service.example".into();
    for protocol in [Protocol::Udp, Protocol::TcpUdp] {
        req.protocol = protocol;
        let err = svc.create(&req, None).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert!(err.message.contains("IP literal"));
    }
    assert_eq!(node_version(&w.db, w.node_in).await, 0);
    req.protocol = Protocol::Tcp;
    let route = svc.create(&req, None).await.unwrap();
    assert!(
        svc.update(
            route.id,
            &RouteUpdateRequest {
                protocol: Some(Protocol::TcpUdp),
                ..Default::default()
            },
            None
        )
        .await
        .is_err()
    );
    req.matcher_value = "18108".into();
    req.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    assert_eq!(
        svc.create(&req, None).await.unwrap().targets[0].host,
        "service.example"
    );
    req.hops.clear();
    req.protocol = Protocol::Udp;
    req.matcher_value = "18109".into();
    req.targets[0].host = "1.1.1.1".into();
    let udp = svc.create(&req, None).await.unwrap();
    svc.suspend(udp.id, None).await.unwrap();
    route::ActiveModel {
        id: Set(udp.id),
        target_pool_json: Set(json!([{"host":"legacy.example","port":443}])),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    assert_eq!(
        svc.resume(udp.id, None).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    w.close().await;
}
