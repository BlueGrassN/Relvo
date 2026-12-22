//! Preview exercises the same authorization and placement as committing a route.
use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use tower::ServiceExt;

const CREATE: &str = "/api/v1/routes/preview";

async fn preview(w: &World, role: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let mut actor = subject();
    actor.role = role.to_owned();
    let response = relvo_panel_core::routes::routes::router()
        .with_state(w.state.clone())
        .layer(axum::Extension(actor))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn admission_is_read_only_and_node_ids_require_admin() {
    let w = setup(PolicySpec::default()).await;
    let mut req = make_req(w.ws, w.group_in, "18120");
    req.hops = vec![
        hop(0, w.node_relay, "relay.example:9001"),
        hop(1, w.node_egress, "egress.example:9002"),
    ];
    let mut events = w.state.event_bus.subscribe();
    let (status, res) = preview(&w, "user", CREATE, json!(req)).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    assert_eq!(
        res["data"],
        json!({
            "max_hops":3,"hop_count":2,"listen_port_start":18120,"listen_port_end":18120,
            "affected_node_count":3
        })
    );
    let (status, res) = preview(&w, "super_admin", CREATE, json!(req)).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    let mut expected = vec![w.node_in, w.node_relay, w.node_egress];
    expected.sort_unstable();
    assert_eq!(res["data"]["affected_node_ids"], json!(expected));
    for id in &expected {
        assert_eq!(node_version(&w.db, *id).await, 0);
    }
    assert!(events.try_recv().is_err());
    let created = w.routes().create(&req, None).await.unwrap();
    let (status, res) = preview(&w, "user", CREATE, json!(req)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{res}");

    let mut events = w.state.event_bus.subscribe();
    let uri = format!("/api/v1/routes/{}/preview", created.id);
    let change = json!({
        "expected_config_revision":created.config_revision, "matcher_value":"18121",
        "hops":[hop(0,w.node_hybrid,"hybrid.example:9003")]
    });
    let (status, res) = preview(&w, "super_admin", &uri, change).await;
    assert_eq!(status, StatusCode::OK, "{res}");
    expected.push(w.node_hybrid);
    expected.sort_unstable();
    assert_eq!(res["data"]["affected_node_ids"], json!(expected));
    assert_eq!(res["data"]["listen_port_start"], 18121);
    assert_eq!(res["data"]["hop_count"], 1);
    let saved = w.routes().get(created.id).await.unwrap();
    assert_eq!(created.config_revision, saved.config_revision);
    assert_eq!(saved.listen_port_start, 18120);
    assert_eq!(node_version(&w.db, w.node_hybrid).await, 0);
    assert!(events.try_recv().is_err());
    w.close().await;
}

#[tokio::test]
async fn preview_rejects_loops_stale_revisions_and_unauthorized_access() {
    let mut w = setup(PolicySpec::default()).await;
    let mut req = make_req(w.ws, w.group_in, "18122");
    req.hops = vec![hop(0, w.node_in, "ingress.example:9000")];
    let (status, res) = preview(&w, "user", CREATE, json!(req)).await;
    assert!(status.is_client_error(), "{res}");
    req.hops.clear();
    let route = w.routes().create(&req, None).await.unwrap();
    let uri = format!("/api/v1/routes/{}/preview", route.id);
    let (status, res) = preview(
        &w,
        "user",
        &uri,
        json!({"expected_config_revision":"stale","matcher_value":"18123"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{res}");
    w.state.authorizer = Arc::new(DenyAll);
    for (url, body) in [
        (CREATE, json!(req)),
        (uri.as_str(), json!({"matcher_value":"18123"})),
    ] {
        let (status, res) = preview(&w, "super_admin", url, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{res}");
    }
    w.close().await;
}
