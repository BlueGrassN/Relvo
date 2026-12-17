//! E2E-16: one-time enroll token (once only), `0600` private-key
//! files, Ed25519 challenge skew (±55s pass / ±70s reject over the
//! real hub WS), CSRF cookie blocking cross-site writes.
//!
//! REST seeding (W4 follow-up): the binary now inserts
//! `Extension<AuthSubject>` via session middleware, so node
//! creation and enroll-token issuance go through the real REST
//! API with the bootstrap-admin session cookie (exact `201`s
//! asserted in the harness helpers). Token *consumption* has no
//! REST route (it is the agent enroll seam), so consume-once is
//! still driven through `NodeService::consume_enroll_token` on
//! the same temp DB the binary serves. The skew scenario keeps
//! a SQL-seeded node because it needs a predetermined node id
//! (REST create server-assigns ids).
#[path = "common/mod.rs"]
mod common;

use std::time::Duration;

use common::*;
use uuid::Uuid;

#[tokio::test]
async fn token_once_only_key_perms_and_csrf_block() {
    let dir = temp_dir("e2e16");
    let dir_path = dir.path.clone();
    let mut panel = Panel::spawn(dir, SECRET, "").await;
    let auth = panel.login().await;
    let (_key, pubhex) = node_keypair();

    // CSRF negatives: exact 403 (guard runs ahead of handlers).
    let evil_body = node_create_body("evil-node", &pubhex, None);
    let evil = auth
        .client
        .post(panel.url("/api/v1/nodes"))
        .header("Cookie", auth.cookie_header())
        .header(reqwest::header::ORIGIN, "https://evil.example")
        .json(&evil_body)
        .send()
        .await
        .expect("evil post");
    assert_eq!(evil.status(), 403, "cross-site write must be blocked");
    let no_csrf_body = node_create_body("nocsrf-node", &pubhex, None);
    let no_csrf = auth
        .client
        .post(panel.url("/api/v1/nodes"))
        .header("Cookie", auth.cookie_header())
        .header(reqwest::header::ORIGIN, panel.base())
        .json(&no_csrf_body)
        .send()
        .await
        .expect("nocsrf post");
    assert_eq!(no_csrf.status(), 403, "CSRF-less write must be blocked");

    // Positive case: browser-shaped write (cookie + CSRF echo +
    // same-host Origin) succeeds with the exact handler status
    // `201 Created` (`routes/nodes/handlers.rs::create_node`).
    let (status, value) = rest_post_authed(
        &panel,
        &auth,
        "/api/v1/nodes",
        node_create_body("node-16", &pubhex, None),
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "browser-shaped node create must be exact 201: {value}"
    );
    let created: relvo_panel_core::dto::node::NodeResponse =
        serde_json::from_value(envelope_data(&value)).expect("node response");
    let node_id = created.id;
    assert_eq!(created.name, "node-16");

    // One-time enroll token via REST (exact 201 asserted inside).
    let token = rest_issue_enroll_token(&panel, &auth, node_id).await;
    assert!(token.len() >= 32, "token shape");

    // The unconsumed token gates the pkg cache (previews E2E-23).
    let with_token = reqwest::Client::new()
        .get(panel.url("/install.sh"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("install fetch");
    assert_eq!(with_token.status(), 200, "unconsumed token must fetch");

    // Consume exactly once (service seam; no REST consume route).
    let db = open_db(&dir_path).await;
    let svc = relvo_panel_core::services::node::NodeService::new(db.clone(), "");
    let consumed = svc
        .consume_enroll_token(&token)
        .await
        .expect("first consume");
    assert_eq!(consumed, node_id);
    let second = svc.consume_enroll_token(&token).await;
    assert!(second.is_err(), "token must register only once");
    drop(svc);
    drop(db);

    // After consumption the pkg gate refuses the same token.
    let after = reqwest::Client::new()
        .get(panel.url("/install.sh"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("install fetch after consume");
    assert_eq!(after.status(), 404, "consumed token must no longer fetch");

    // Private-key files are 0600, secret dir 0700.
    let secret_dir = dir_path.join("secrets");
    #[cfg(unix)]
    assert_eq!(file_mode(&secret_dir), 0o700, "secret dir mode");
    let master = secret_dir.join("ca_master.key");
    assert!(master.exists(), "ca_master.key must exist");
    #[cfg(unix)]
    assert_eq!(file_mode(&master), 0o600, "ca_master.key must be 0600");
    let _: Uuid = node_id;

    panel.stop().await;
}

#[tokio::test]
async fn challenge_skew_windows_over_real_ws() {
    let dir = temp_dir("e2e16skew");
    let (key, pubhex) = node_keypair();
    let node_id = uid(16_001);
    {
        let db = migrated_db(&dir.path).await;
        seed_node(
            &db,
            node_id,
            "skew-node",
            &pubhex,
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "24000-24999",
            "",
        )
        .await;
        drop(db);
    }
    let mut panel = Panel::spawn(dir, SECRET, "").await;

    for (offset, expect_accept) in [(-55, true), (55, true), (-70, false), (70, false)] {
        let mut agent = WsAgent::connect(&panel, node_id, &key).await;
        let result = agent.authenticate(node_id, &key, offset).await;
        assert_eq!(
            result.accepted, expect_accept,
            "skew {offset}s accepted={} expected {expect_accept}",
            result.accepted
        );
        if expect_accept {
            assert!(result.cluster_epoch.chars().next().is_some());
            assert!(result.panel_public_key_hex.chars().next().is_some());
        }
        drop(agent);
    }
    // A fresh in-window auth still works after the rejects (the
    // nonce cache did not shadow the node).
    let mut agent = WsAgent::connect(&panel, node_id, &key).await;
    let result = tokio::time::timeout(Duration::from_secs(5), agent.authenticate(node_id, &key, 0))
        .await
        .expect("auth timeout");
    assert!(result.accepted);
    panel.stop().await;
}

#[tokio::test]
async fn enroll_route_unauthenticated_bad_token_and_replay() {
    let dir = temp_dir("e2e-enroll-route");
    let mut panel = Panel::spawn(dir, SECRET, "").await;
    let auth = panel.login().await;
    // Node created with a placeholder key; enrollment replaces it
    // with the agent-minted key's public half.
    let (_placeholder_key, placeholder_hex) = node_keypair();
    let created = rest_create_node(
        &panel,
        &auth,
        node_create_body("enroll-node", &placeholder_hex, None),
    )
    .await;
    let token = rest_issue_enroll_token(&panel, &auth, created.id).await;
    let (agent_key, agent_hex) = node_keypair();
    let csr_pem = relvo_agent::enroll::csr::mint_csr_pem(&agent_key).expect("csr");
    let enroll_url = panel.url("/enroll");
    let body = |tok: &str| {
        serde_json::json!({
            "token": tok,
            "ed25519_pubkey": agent_hex,
            "csr_pem": csr_pem,
        })
    };
    // Bad token: generic 401, nothing consumed (no session/CSRF
    // headers are sent at all — the route is outside both groups).
    let bad = reqwest::Client::new()
        .post(&enroll_url)
        .json(&body("not-a-real-token"))
        .send()
        .await
        .expect("bad enroll post");
    assert_eq!(bad.status(), 401, "bad enroll token must be 401");

    // Valid token, unauthenticated: certificate issued.
    let ok = reqwest::Client::new()
        .post(&enroll_url)
        .json(&body(&token))
        .send()
        .await
        .expect("enroll post");
    let status = ok.status();
    let text = ok.text().await.unwrap_or_default();
    assert_eq!(status, 200, "enroll must succeed unauthenticated: {text}");
    let value: serde_json::Value = serde_json::from_str(&text).expect("enroll json");
    let data = envelope_data(&value);
    assert_eq!(
        data.get("node_id").and_then(serde_json::Value::as_str),
        Some(created.id.to_string().as_str())
    );
    let cert_pem = data
        .get("cert_pem")
        .and_then(serde_json::Value::as_str)
        .expect("cert_pem");
    assert!(
        cert_pem.contains("BEGIN CERTIFICATE"),
        "cert issued: {cert_pem}"
    );
    let ca_pem = data
        .get("ca_bundle_pem")
        .and_then(serde_json::Value::as_str)
        .expect("ca_bundle_pem");
    assert!(ca_pem.contains("BEGIN CERTIFICATE"), "ca bundle issued");
    assert!(
        data.get("agent_endpoints")
            .and_then(serde_json::Value::as_array)
            .is_some(),
        "agent_endpoints array present"
    );

    // Replay of the consumed token: generic 401.
    let replay = reqwest::Client::new()
        .post(&enroll_url)
        .json(&body(&token))
        .send()
        .await
        .expect("replay enroll post");
    assert_eq!(replay.status(), 401, "replayed enroll token must be 401");

    panel.stop().await;
}
