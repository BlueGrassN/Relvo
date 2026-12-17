use super::*;
use relvo_panel_core::dto::{PortMapMode, SecretString};
use relvo_panel_core::entity::route;

#[tokio::test]
async fn invalid_expanded_target_ports_never_reach_the_nodes() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut events = w.state.event_bus.subscribe();
    for (protocol, tunnel) in [
        (Protocol::Tcp, false),
        (Protocol::Udp, false),
        (Protocol::TcpUdp, false),
        (Protocol::Tcp, true),
    ] {
        let mut req = make_req(w.ws, w.group_in, "18101-18103");
        req.protocol = protocol;
        if tunnel {
            req.hops.push(hop(0, w.node_egress, "egress.example:9002"));
        }
        for (base, guard) in [(65_535, false), (24, true), (24, false), (25, false)] {
            req.targets[0].port = base;
            req.guard.block_port_25 = guard;
            let err = svc.create(&req, None).await.unwrap_err();
            assert_eq!(err.code, ErrorCode::ValidationFailed);
            assert!(err.params.contains_key("targets.port"), "{err:?}");
        }
    }
    let mut bad = make_req(w.ws, w.group_in, "18101-18103");
    bad.targets[0].port = 65_534;
    let batch = BatchRoutesRequest {
        mode: BatchMode::Atomic,
        items: vec![make_req(w.ws, w.group_in, "18100"), bad],
    };
    let err = svc.batch(&batch, None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    let (_, count) = svc.list(Some(w.ws), &PageQuery::default()).await.unwrap();
    assert_eq!(count, 0);
    assert_eq!(node_version(&w.db, w.node_in).await, 0);
    assert_eq!(node_version(&w.db, w.node_egress).await, 0);
    assert!(events.try_recv().is_err());
    w.close().await;
}

#[tokio::test]
async fn target_range_boundary_and_many_to_one_updates_use_the_actual_mapping() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut edge = make_req(w.ws, w.group_in, "18101-18103");
    edge.targets[0].port = 65_533;
    svc.create(&edge, None).await.expect("last target is 65535");

    for (ports, target) in [("18104-18106", 65_535), ("18107-18109", 24)] {
        let mut req = make_req(w.ws, w.group_in, ports);
        req.port_map_mode = PortMapMode::ManyToOne;
        req.targets[0].port = target;
        let saved = svc.create(&req, None).await.expect("single fixed target");
        let before = node_version(&w.db, w.node_in).await;
        let patch = RouteUpdateRequest {
            port_map_mode: Some(PortMapMode::OneToOne),
            ..Default::default()
        };
        let err = svc.update(saved.id, &patch, None).await.unwrap_err();
        assert!(err.params.contains_key("targets.port"));
        let current = svc.get(saved.id).await.unwrap();
        assert_eq!(current.port_map_mode, PortMapMode::ManyToOne);
        assert_eq!(node_version(&w.db, w.node_in).await, before);
    }
    w.close().await;
}

#[tokio::test]
async fn signed_tcp_hops_require_certificate_only_authentication() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18101");
    req.hops = vec![
        hop(0, w.node_relay, "relay.example:9001"),
        hop(1, w.node_egress, "egress.example:9002"),
    ];
    let mut events = w.state.event_bus.subscribe();
    for scheme in ["tls", "wss"] {
        req.hops[1].scheme = scheme.into();
        req.hops[1].tunnel_credential = Some(SecretString::new("abcd"));
        let err = svc.create(&req, None).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert!(err.params.contains_key("hops.tunnel_credential"));
        assert!(!format!("{err:?}").contains("abcd"));
    }
    assert!(events.try_recv().is_err());
    req.hops[1].tunnel_credential = None;
    let saved = svc.create(&req, None).await.unwrap();
    svc.suspend(saved.id, None).await.unwrap();
    // Simulate a pre-validation row. It cannot resume until corrected.
    let mut legacy = route::Entity::find_by_id(saved.id)
        .one(&w.db)
        .await
        .unwrap()
        .unwrap();
    legacy.hops_json[0]["tunnel_credential"] = json!("abcd");
    let mut patch: route::ActiveModel = legacy.clone().into();
    patch.hops_json = Set(legacy.hops_json);
    patch.update(&w.db).await.unwrap();
    let before = node_version(&w.db, w.node_in).await;
    let err = svc.resume(saved.id, None).await.unwrap_err();
    assert!(err.params.contains_key("hops.tunnel_credential"));
    assert_eq!(node_version(&w.db, w.node_in).await, before);
    let fix = RouteUpdateRequest {
        hops: Some(req.hops),
        ..Default::default()
    };
    svc.update(saved.id, &fix, None).await.unwrap();
    svc.resume(saved.id, None).await.unwrap();
    w.close().await;
}
