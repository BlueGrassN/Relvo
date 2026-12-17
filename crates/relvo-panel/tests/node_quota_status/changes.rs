//! Changes must apply in the write transaction, before the next sweep or batch.
use super::common::*;
use serde_json::{Value, json};

async fn patch(panel: &Panel, auth: &Auth, path: &str, changes: Value) -> Value {
    let response = authed(auth.client.patch(panel.url(path)), panel, auth)
        .json(&changes)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    envelope_data(&response.json().await.unwrap())
}

#[tokio::test]
async fn exact_limit_resume_and_action_changes_recompute_in_one_revision() {
    let mut panel = Panel::spawn(temp_dir("quota-admin"), SECRET, "").await;
    let auth = panel.login().await;
    let (_, public) = node_keypair();
    let node = rest_create_node(&panel, &auth, node_create_body("meter", &public, None)).await;
    let path = format!("/api/v1/nodes/{}", node.id);
    let zero = json!({"monthly_traffic_limit_bytes": 0, "over_limit_action":"pause"});
    let paused = patch(&panel, &auth, &path, zero.clone()).await;
    assert_eq!(paused["status"], "paused_quota");
    assert_eq!(paused["config_version"], node.config_version + 1);
    let resume = format!("{path}/resume");
    let (code, _) = rest_post_authed(&panel, &auth, &resume, json!({})).await;
    assert_eq!(code, 409);
    // Changing only an unrelated field cannot accidentally clear a pause.
    let same = patch(&panel, &auth, &path, json!({"name":"renamed"})).await;
    assert_eq!(same["status"], "paused_quota");
    assert_eq!(same["config_version"], node.config_version + 2);
    let advisory = patch(&panel, &auth, &path, json!({"over_limit_action":"alert"})).await;
    assert_eq!(advisory["status"], "offline"); // not connected
    assert_eq!(advisory["config_version"], node.config_version + 3);
    let paused = patch(&panel, &auth, &path, zero.clone()).await;
    assert_eq!(paused["status"], "paused_quota");
    let raised = patch(
        &panel,
        &auth,
        &path,
        json!({"monthly_traffic_limit_bytes":1}),
    )
    .await;
    assert_eq!(raised["status"], "offline");
    assert_eq!(raised["config_version"], node.config_version + 5);

    let drain = format!("{path}/drain");
    let (code, _) = rest_post_authed(&panel, &auth, &drain, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(patch(&panel, &auth, &path, zero).await["status"], "drain");
    let (code, _) = rest_post_authed(&panel, &auth, &resume, json!({})).await;
    assert_eq!(code, 409);
    let raised = patch(
        &panel,
        &auth,
        &path,
        json!({"monthly_traffic_limit_bytes":1}),
    )
    .await;
    assert_eq!(raised["status"], "drain", "manual drain must survive");
    let (code, body) = rest_post_authed(&panel, &auth, &resume, json!({})).await;
    assert_eq!(code, 200);
    assert_eq!(envelope_data(&body)["status"], "offline");
    panel.stop().await;
}
