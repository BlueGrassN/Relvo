//! REST and database reads must share one cutoff and lifecycle vocabulary.
use super::*;
use relvo_panel_core::dto::quota::QuotaPolicyUpdateRequest;
use relvo_panel_core::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};
use sea_orm::ConnectionTrait;

#[test]
fn route_create_update_and_batches_reject_obsolete_fields() {
    let valid = serde_json::to_value(make_req(Uuid::new_v4(), Uuid::new_v4(), "18100")).unwrap();
    assert!(serde_json::from_value::<RouteCreateRequest>(valid.clone()).is_ok());
    for (field, value) in [
        ("cutoff_mode_override", json!("throttle")),
        ("auto_delete_after_days", json!(1)),
        ("max_src_ips_override", json!(3)),
        ("guard", json!({"max_src_ips":1})),
        ("guard", json!({"peek_first_packet":true})),
        ("rate_limit", json!({"speed_limit_bps":1000})),
        ("throttle_up_bps", json!(0)),
        ("throttle_down_bps", json!(1)),
    ] {
        let mut create = valid.clone();
        create[field] = value.clone();
        assert!(serde_json::from_value::<RouteCreateRequest>(create.clone()).is_err());
        assert!(serde_json::from_value::<RouteUpdateRequest>(json!({(field):value})).is_err());
        let batch = json!({"mode":"atomic","items":[valid,create]});
        assert!(serde_json::from_value::<BatchRoutesRequest>(batch).is_err());
    }
}

#[test]
fn quota_policy_create_and_update_have_no_overage_or_bandwidth_options() {
    let valid = json!({"name":"new","traffic_limit_bytes":1000,"max_rules":10,"max_ports":10});
    assert!(serde_json::from_value::<QuotaPolicyCreateRequest>(valid.clone()).is_ok());
    for (field, value) in [
        ("cutoff_mode", json!("throttle")),
        ("bandwidth_up_bps", json!(0)),
        ("max_concurrent_conns", json!(1)),
        ("max_src_ips", json!(1)),
        ("max_concurrent_per_ip", json!(1)),
        ("bandwidth_down_bps", json!(200)),
    ] {
        let mut create = valid.clone();
        create[field] = value.clone();
        assert!(serde_json::from_value::<QuotaPolicyCreateRequest>(create).is_err());
        assert!(
            serde_json::from_value::<QuotaPolicyUpdateRequest>(json!({(field):value})).is_err()
        );
    }
}

#[tokio::test]
async fn invalid_stored_states_never_turn_into_active_routes_or_cutoff_hints() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.bandwidth_up_bps = Some(8_000_000);
    req.bandwidth_down_bps = Some(16_000_000);
    req.rate_limit.default_rate_bps = 12_345;
    req.cutoff_mode_override = Some(CutoffMode::GracefulDrain);
    let id = svc.create(&req, None).await.unwrap().id;
    let saved = svc.get(id).await.unwrap();
    assert_eq!(saved.bandwidth_up_bps, Some(8_000_000));
    assert_eq!(saved.bandwidth_down_bps, Some(16_000_000));
    assert_eq!(saved.rate_limit.default_rate_bps, 12_345);
    assert_eq!(saved.cutoff_mode_override, Some(CutoffMode::GracefulDrain));
    let source = DbSnapshotSource::new(w.db.clone(), "quota-options");
    assert_eq!(source.preview(w.node_in).await.unwrap().rules.len(), 1);
    for sql in [
        "UPDATE route SET lifecycle_state='paused'",
        "UPDATE route SET lifecycle_state='expired'",
        "UPDATE route SET lifecycle_state='quota_exceeded',cutoff_mode_override='throttle'",
    ] {
        w.db.execute_unprepared(sql).await.unwrap();
        assert!(svc.get(id).await.is_err(), "{sql}");
        assert!(
            source.preview(w.node_in).await.unwrap().rules.is_empty(),
            "{sql}"
        );
    }
    w.db.execute_unprepared("UPDATE route SET lifecycle_state='active',cutoff_mode_override=NULL")
        .await
        .unwrap();
    assert!(source.preview(w.node_in).await.is_ok());
    w.db.execute_unprepared("UPDATE quota_policy SET cutoff_mode='throttle'")
        .await
        .unwrap();
    assert!(w.quotas().get_policy(w.policy_id).await.is_err());
    assert!(source.preview(w.node_in).await.is_err());
    w.close().await;
}

#[tokio::test]
async fn nullable_route_fields_can_be_omitted_replaced_and_cleared_together() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let route = svc
        .create(&make_req(w.ws, w.group_in, "18798"), None)
        .await
        .unwrap();
    let values = json!({
        "pinned_ingress_node_id": w.node_in, "external_ref": "demo-edit", "metadata": {"k":"v"},
        "listen_ip_override":"127.0.0.1", "egress_bind_ip_override":"192.0.2.1",
        "tcp_idle_timeout_secs":60, "udp_idle_timeout_secs":61,
        "cutoff_mode_override":"graceful_drain", "multiplier_override_bps": 12000,
        "traffic_limit_bytes":5000, "traffic_alert_pct": 80,
        "bandwidth_up_bps":0, "bandwidth_down_bps":4000,
        "max_concurrent_conns_override": 12, "max_concurrent_per_ip_override": 4,
        "expires_at": "2099-01-01T00:00:00Z"
    });
    let patch = serde_json::from_value(values.clone()).unwrap();
    svc.update(route.id, &patch, None).await.unwrap();
    let remark = serde_json::from_value(json!({"remark":"keep limits"})).unwrap();
    let kept = serde_json::to_value(svc.update(route.id, &remark, None).await.unwrap()).unwrap();
    let mut clears = json!({});
    for (name, expected) in values.as_object().unwrap() {
        assert_eq!(&kept[name], expected, "{name}");
        clears[name] = serde_json::Value::Null;
    }
    let patch: RouteUpdateRequest = serde_json::from_value(clears.clone()).unwrap();
    assert_eq!(serde_json::to_value(&patch).unwrap(), clears);
    let result = serde_json::to_value(svc.update(route.id, &patch, None).await.unwrap()).unwrap();
    for name in values.as_object().unwrap().keys() {
        assert!(result[name].is_null(), "{name}");
    }
    assert_eq!(result["remark"], "keep limits");
    assert_eq!(result["ingress_group_id"], json!(w.group_in));
    w.close().await;
}

#[tokio::test]
async fn invalid_stored_policy_fields_do_not_become_unrestricted() {
    use relvo_panel_core::entity::quota_policy;
    let w = setup(PolicySpec::default()).await;
    for (cycle, ids) in [("unknown", json!([])), ("none", json!(["bad-uuid"]))] {
        quota_policy::ActiveModel {
            id: Set(w.policy_id),
            reset_cycle: Set(cycle.to_owned()),
            allowed_ingress_group_ids: Set(ids),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .unwrap();
        assert!(w.quotas().get_policy(w.policy_id).await.is_err());
    }
    w.close().await;
}

#[tokio::test]
async fn reaudit_direct_bind_must_parse_after_a_successful_save() {
    let w = setup(PolicySpec::default()).await;
    let mut req = make_req(w.ws, w.group_in, "18201");
    req.egress_bind_ip_override = Some(" 192.0.2.1 ".into());
    let saved = w.routes().create(&req, None).await.unwrap();
    assert_eq!(saved.egress_bind_ip_override.as_deref(), Some("192.0.2.1"));
    let source = DbSnapshotSource::new(w.db.clone(), "reaudit");
    let view = source.preview(w.node_in).await.unwrap();
    assert_eq!(
        view.egress_policies[0].egress_bind_ip.as_deref(),
        Some("192.0.2.1")
    );
    w.close().await;
}

#[tokio::test]
async fn reaudit_route_dns_default_must_apply_if_no_target_override() {
    let w = setup(PolicySpec::default()).await;
    let req: RouteCreateRequest = serde_json::from_value(json!({
        "workspace_id": w.ws, "ingress_group_id": w.group_in,
        "protocol": "tcp", "matcher_type": "port", "matcher_value": "18202",
        "targets": [{"host":"example.org","port":443}], "dns_policy":"v6_only"
    }))
    .unwrap();
    let saved = w.routes().create(&req, None).await.unwrap();
    assert!(saved.targets[0].dns_policy.is_none());
    let source = DbSnapshotSource::new(w.db.clone(), "reaudit");
    let view = source.preview(w.node_in).await.unwrap();
    assert_eq!(
        view.rules[0].targets[0].dns_policy,
        i32::from(relvo_proto::v1::DnsPolicy::Ipv6Only)
    );
    let patch = serde_json::from_value(json!({"dns_policy":"v4_only"})).unwrap();
    w.routes().update(saved.id, &patch, None).await.unwrap();
    assert_eq!(
        source.preview(w.node_in).await.unwrap().rules[0].targets[0].dns_policy,
        i32::from(relvo_proto::v1::DnsPolicy::Ipv4Only)
    );
    let patch = serde_json::from_value(
        json!({"targets":[{"host":"example.org","port":443,"dns_policy":"prefer_v6"}]}),
    )
    .unwrap();
    w.routes().update(saved.id, &patch, None).await.unwrap();
    assert_eq!(
        source.preview(w.node_in).await.unwrap().rules[0].targets[0].dns_policy,
        i32::from(relvo_proto::v1::DnsPolicy::AutoIpv6First)
    );
    w.close().await;
}

#[tokio::test]
async fn reaudit_saved_single_tcp_target_must_have_an_eligible_address() {
    use relvo_panel_core::dto::enums::DnsPolicy;
    let w = setup(PolicySpec::default()).await;
    let mut req = make_req(w.ws, w.group_in, "18203");
    req.targets[0].dns_policy = Some(DnsPolicy::V6Only);
    let error = w.routes().create(&req, None).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed);
    assert!(error.params.contains_key("targets.dns_policy"));
    req.targets[0].dns_policy = None;
    req.dns_policy = DnsPolicy::V6Only;
    assert!(w.routes().create(&req, None).await.is_err());
    w.close().await;
}

#[tokio::test]
async fn reaudit_direct_source_and_target_families_must_match() {
    let w = setup(PolicySpec::default()).await;
    let mut req = make_req(w.ws, w.group_in, "18204");
    req.egress_bind_ip_override = Some("2001:db8::100".into());
    let error = w.routes().create(&req, None).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ValidationFailed);
    assert!(error.params.contains_key("egress_bind_ip_override"));
    w.close().await;
}
