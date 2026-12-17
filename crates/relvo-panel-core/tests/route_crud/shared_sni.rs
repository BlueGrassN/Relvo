use super::*;
use relvo_panel_core::dto::enums::ProxyProtoMode;

fn exact(w: &World, name: &str) -> RouteCreateRequest {
    let mut req = make_req(w.ws, w.group_in, name);
    req.matcher_type = MatcherType::TlsSni;
    req.listen_port_start = 18101;
    req.listen_port_end = 18101;
    req
}

#[tokio::test]
async fn only_distinct_exact_names_in_same_workspace_share_a_listener() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let batch = BatchRoutesRequest {
        mode: BatchMode::Atomic,
        items: vec![exact(&w, "A.example"), exact(&w, "b.example")],
    };
    let created = svc.batch(&batch, None).await.expect("same workspace SNI");
    let second = created.results[1].route_id.unwrap();
    assert!(created.results.iter().all(|r| r.ok));

    let mut tenant = exact(&w, "tenant.example");
    tenant.workspace_id = Uuid::new_v4();
    seed_workspace(&w.db, tenant.workspace_id, "other").await;
    let mut proxy = exact(&w, "proxy.example");
    proxy.inbound_proxy_protocol = ProxyProtoMode::V1Only;
    proxy.trusted_proxies = vec!["10.0.0.0/8".into()];
    let mut specific = exact(&w, "specific.example");
    specific.listen_ip_override = Some("1.1.1.2".into());
    let mut allowed = make_req(w.ws, w.group_in, "18101");
    allowed.guard.sni_whitelist = vec!["only.example".into()];
    for req in [
        tenant,
        exact(&w, "a.EXAMPLE"),
        proxy,
        specific,
        allowed,
        make_req(w.ws, w.group_in, "18101"),
    ] {
        let err = svc.create(&req, None).await.unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::Conflict,
            "{:?}: {err:?}",
            req.matcher_value
        );
    }
    let patch = |name: &str| RouteUpdateRequest {
        matcher_value: Some(name.into()),
        ..Default::default()
    };
    let err = svc
        .update(second, &patch("a.example"), None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    svc.update(second, &patch("d.example"), None).await.unwrap();
    svc.create(&exact(&w, "b.example"), None).await.unwrap();
    w.close().await;
}

#[tokio::test]
async fn ordinary_rule_excludes_sni_even_for_a_partial_range_overlap() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    svc.create(&make_req(w.ws, w.group_in, "18100-18101"), None)
        .await
        .unwrap();
    let err = svc.create(&exact(&w, "a.example"), None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    w.close().await;
}

#[tokio::test]
async fn merging_ingress_groups_checks_workspace_and_exact_names_together() {
    use relvo_panel_core::{dto::NodeGroupMemberDto, services::node_group::NodeGroupService};

    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let groups = NodeGroupService::from_state(&w.state);
    svc.create(&exact(&w, "a.example"), None).await.unwrap();
    let other = Uuid::new_v4();
    seed_workspace(&w.db, other, "other").await;
    let member = NodeGroupMemberDto {
        group_id: w.group_hybrid,
        node_id: w.node_in,
        priority: 0,
        weight: 1,
        is_backup: false,
    };
    for (ws, name) in [(other, "b.example"), (w.ws, "A.example")] {
        let mut req = exact(&w, name);
        req.workspace_id = ws;
        req.ingress_group_id = Some(w.group_hybrid);
        let route = svc.create(&req, None).await.unwrap();
        let err = groups
            .add_member(w.group_hybrid, member.clone())
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Conflict);
        svc.delete(route.id, None).await.unwrap();
    }
    let mut sibling = exact(&w, "b.example");
    sibling.ingress_group_id = Some(w.group_hybrid);
    svc.create(&sibling, None).await.unwrap();
    groups.add_member(w.group_hybrid, member).await.unwrap();
    w.close().await;
}
