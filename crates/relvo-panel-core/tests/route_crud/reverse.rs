//! Reverse hops always dial the current, pinned ingress.
use super::*;
use axum::http::StatusCode;
use relvo_crypto::{
    ca::node_dns_name,
    ed25519::{generate_keypair, public_key_to_hex},
};
use relvo_panel_core::{dto::enums::TunnelDirection, entity::route};

async fn create_reverse(w: &World) -> Uuid {
    for (id, endpoint) in [
        (w.node_in, json!({"addr":"first.example","port":9000})),
        (w.node_hybrid, json!({"addr":"second.example","port":9001})),
        (w.node_egress, Value::Null),
    ] {
        let key = generate_keypair().unwrap();
        node::ActiveModel {
            id: Set(id),
            ed25519_pubkey: Set(public_key_to_hex(&key.verifying_key())),
            tunnel_endpoint: Set(endpoint),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .unwrap();
    }
    let mut req = make_req(w.ws, w.group_in, "18101");
    req.pinned_ingress_node_id = Some(w.node_in);
    req.direction = TunnelDirection::Reverse;
    req.hops = vec![hop(0, w.node_egress, "")];
    w.routes().create(&req, None).await.unwrap().id
}

#[tokio::test]
async fn batch_placement_rebinds_both_fields_to_the_pinned_ingress() {
    let w = setup(PolicySpec::default()).await;
    let id = create_reverse(&w).await;
    let (status, body) = direct::batch(
        &w,
        id,
        "switch_ingress",
        json!({"pinned_ingress_node_id":w.node_hybrid}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let after = w.routes().get(id).await.unwrap();
    let name = node_dns_name(*w.node_hybrid.as_bytes());
    assert_eq!(after.pinned_ingress_node_id, Some(w.node_hybrid));
    assert_eq!(after.hops[0].node_id, w.node_egress);
    assert_eq!(after.hops[0].endpoint, "second.example:9001");
    assert_eq!(after.hops[0].server_name, name);

    // The former ingress is also an eligible exit with its own listener.
    // Switching back to the original exit must work without any listener.
    for exit in [w.node_in, w.node_egress] {
        let (status, body) =
            direct::batch(&w, id, "switch_egress", json!({"egress_node_id":exit})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let after = w.routes().get(id).await.unwrap();
        assert_eq!(after.hops[0].node_id, exit);
        assert_eq!(after.hops[0].endpoint, "second.example:9001");
        assert_eq!(after.hops[0].server_name, name);
    }
    w.close().await;
}

#[tokio::test]
async fn resume_and_expiry_extension_reject_stale_reverse_placement() {
    let w = setup(PolicySpec::default()).await;
    let id = create_reverse(&w).await;
    let routes = w.routes();
    routes.suspend(id, None).await.unwrap();
    node::ActiveModel {
        id: Set(w.node_in),
        tunnel_endpoint: Set(json!({"addr":"moved.example","port":9000})),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let before = node_version(&w.db, w.node_in).await;
    let error = routes.resume(id, None).await.unwrap_err();
    assert!(error.params.contains_key("hops.endpoint"));
    assert_eq!(
        direct::batch(&w, id, "resume", json!({})).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        routes.get(id).await.unwrap().lifecycle_state,
        RouteLifecycleState::Suspended
    );
    route::ActiveModel {
        id: Set(id),
        lifecycle_state: Set(RouteLifecycleState::ExpiredSuspended),
        expires_at: Set(Some(chrono::Utc::now() - chrono::Duration::hours(1))),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let extension = RouteExtendRequest {
        extend_days: Some(1),
        expires_at: None,
    };
    let error = routes.extend(id, &extension, None).await.unwrap_err();
    assert!(error.params.contains_key("hops.endpoint"));
    assert_eq!(
        routes.get(id).await.unwrap().lifecycle_state,
        RouteLifecycleState::ExpiredSuspended
    );
    assert_eq!(node_version(&w.db, w.node_in).await, before);
    w.close().await;
}

#[tokio::test]
async fn resume_requires_an_eligible_exit_and_a_persisted_reverse_binding() {
    let w = setup(PolicySpec::default()).await;
    let id = create_reverse(&w).await;
    let routes = w.routes();
    let saved = routes.suspend(id, None).await.unwrap();
    node::ActiveModel {
        id: Set(w.node_egress),
        status: Set("drain".into()),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let error = routes.resume(id, None).await.unwrap_err();
    assert!(error.params.contains_key("hops.node_id"));
    node::ActiveModel {
        id: Set(w.node_egress),
        status: Set("online".into()),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let mut hops = json!(saved.hops);
    hops[0]["server_name"] = json!("");
    route::ActiveModel {
        id: Set(id),
        hops_json: Set(hops),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let error = routes.resume(id, None).await.unwrap_err();
    assert!(error.params.contains_key("hops.endpoint"));
    // A placement update persists the missing binding before reactivation.
    let (status, body) = direct::batch(
        &w,
        id,
        "switch_egress",
        json!({"egress_node_id":w.node_egress}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let active = routes.resume(id, None).await.unwrap();
    assert_eq!(active.lifecycle_state, RouteLifecycleState::Active);
    assert_eq!(
        active.hops[0].server_name,
        node_dns_name(*w.node_in.as_bytes())
    );
    w.close().await;
}
