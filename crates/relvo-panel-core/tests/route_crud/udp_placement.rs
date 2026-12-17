//! A saved UDP tunnel must be assignable under the same enrolled identities
//! and zero-based hop order that the signed projection will enforce.
use super::*;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use relvo_crypto::ed25519::{generate_keypair, public_key_to_hex};
use relvo_panel_core::hub::{seams::SnapshotSource, snapshot_db::DbSnapshotSource};
use tower::ServiceExt;

async fn enroll(w: &World, id: Uuid) {
    let key = generate_keypair().unwrap();
    node::ActiveModel {
        id: Set(id),
        ed25519_pubkey: Set(public_key_to_hex(&key.verifying_key())),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
}

pub(super) async fn enroll_path(w: &World) {
    for id in [w.node_in, w.node_relay, w.node_egress] {
        enroll(w, id).await;
    }
}

async fn write(app: &Router, url: &str, body: &Value) -> (StatusCode, Value) {
    let builder = if url == "/api/v1/routes" {
        Request::post(url)
    } else {
        Request::patch(url)
    };
    let response = app
        .clone()
        .oneshot(
            builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 65536).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn reject_unassignable_udp_on_both_post_and_patch_without_bumping_the_last_good_view() {
    let w = setup(PolicySpec::default()).await;
    enroll_path(&w).await;
    let app = relvo_panel_core::routes::routes::router()
        .with_state(w.state.clone())
        .layer(axum::Extension(subject()));
    let mut request = make_req(w.ws, w.group_in, "18100");
    request.protocol = Protocol::Udp;
    let end = hop(0, w.node_egress, "egress.example:9002");
    let relay = hop(0, w.node_relay, "relay.example:9001");
    let mut out_of_order = end.clone();
    out_of_order.hop_index = 1;
    let mut gap = end.clone();
    gap.hop_index = 2;
    let mut empty = end.clone();
    empty.node_id = Uuid::nil();
    let mut bad = serde_json::to_value(&request).unwrap();
    bad["hops"] = json!([out_of_order]);
    assert_eq!(
        write(&app, "/api/v1/routes", &bad).await.0,
        StatusCode::BAD_REQUEST
    );
    request.hops = vec![end.clone()];
    let saved = w.routes().create(&request, None).await.unwrap();
    let url = format!("/api/v1/routes/{}", saved.id);
    let baseline = node_version(&w.db, w.node_in).await;
    for hops in [
        vec![out_of_order.clone()],
        vec![relay.clone(), gap],
        vec![relay.clone(), end.clone()],
        vec![empty],
        vec![hop(0, w.node_hybrid, "hybrid.example:9003")],
        vec![end.clone(), out_of_order.clone()],
    ] {
        let (status, detail) = write(&app, &url, &json!({"hops":hops})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{detail}");
        assert_eq!(node_version(&w.db, w.node_in).await, baseline);
        let current = w.routes().get(saved.id).await.unwrap();
        assert_eq!(current.hops.len(), 1);
        assert_eq!(current.hops[0].node_id, w.node_egress);
        assert_eq!(current.hops[0].hop_index, 0);
    }
    let (status, detail) = write(&app, &url, &json!({"hops":[relay,out_of_order]})).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let source = DbSnapshotSource::new(w.db.clone(), "udp-path");
    for node in [w.node_in, w.node_relay, w.node_egress] {
        let snapshot = source
            .project(node, "udp-path", true)
            .await
            .unwrap()
            .snapshot;
        assert!(
            snapshot
                .rules
                .iter()
                .any(|r| r.rule_id == saved.id.to_string())
        );
    }
    w.close().await;
}

#[tokio::test]
async fn udp_requires_eligible_ingress_and_enrolled_local_hops_without_changing_tcp() {
    let w = setup(PolicySpec::default()).await;
    let mut request = make_req(w.ws, w.group_in, "18100");
    request.protocol = Protocol::Udp;
    request.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
    let service = w.routes();
    assert_eq!(
        service.create(&request, None).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    enroll(&w, w.node_egress).await;
    for pinned in [None, Some(w.node_in)] {
        request.pinned_ingress_node_id = pinned;
        assert_eq!(
            service.create(&request, None).await.unwrap_err().code,
            ErrorCode::ValidationFailed
        );
    }
    enroll(&w, w.node_in).await;
    node::ActiveModel {
        id: Set(w.node_egress),
        status: Set("paused".into()),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    assert_eq!(
        service.create(&request, None).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    request.protocol = Protocol::Tcp;
    service.create(&request, None).await.unwrap();
    w.close().await;
}
