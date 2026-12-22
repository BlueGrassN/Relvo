//! Package-cache tests check that unauthenticated requests for
//! `/install.sh` and binaries receive a disguised 404. An enrollment
//! token or agent signature allows downloads from the offline package
//! directory and access to the generated fallback script. The tests
//! create a node and enrollment token through the REST API and assert
//! HTTP 201 for each operation.
//!
//! The diagnostic tests verify that `diag_bytes` count toward traffic
//! without consuming quota and that the hub forwards progress over
//! WebSocket and SSE. Accounting checks use SQL fixtures with fixed
//! UUIDs for direct `BillingService` assertions. These tests cover
//! panel behavior only. The agent's `DiagJobs` enforces mutual
//! exclusion for throughput diagnostics.
#[path = "common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::*;
use relvo_crypto::ed25519::sign;
use relvo_panel_core::services::billing::BillingService;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{DiagProgressEvent, DiagSegmentResult};
use uuid::Uuid;

const PERIOD: i64 = 1_700_000_000;
const INSTALL_SH: &str = "#!/bin/sh\necho e2e23-offline-installer\n";
const AGENT_BIN: &[u8] = b"e2e23-fake-agent-binary-bytes";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write as _;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

#[tokio::test]
async fn pkg_cache_gates_offline_dir_and_fallback_script() {
    let dir = temp_dir("e2e23");
    let (key, pubhex) = node_keypair();
    let mut panel = Panel::spawn(dir, SECRET, "").await;
    // Node + one-time enroll token through the real REST API
    // (bootstrap-admin session cookie; exact 201s asserted).
    let auth = panel.login().await;
    let created =
        rest_create_node(&panel, &auth, node_create_body("pkg-node", &pubhex, None)).await;
    let node_id = created.id;
    let token = rest_issue_enroll_token(&panel, &auth, node_id).await;
    // Operator-populated offline package dir (no upstream configured).
    std::fs::write(panel.pkg_dir.join("install.sh"), INSTALL_SH).expect("seed install.sh");
    std::fs::write(panel.pkg_dir.join("relvo-agent"), AGENT_BIN).expect("seed agent bin");

    let anon = reqwest::Client::new();
    for path in [
        "/install.sh",
        "/install/relvo-agent",
        "/install/panel-ed25519.pub",
    ] {
        let resp = anon.get(panel.url(path)).send().await.expect("anon fetch");
        assert_eq!(resp.status(), 404, "no-token {path} must be disguised 404");
        let body = resp.text().await.unwrap_or_default();
        assert!(
            !body.contains("e2e23"),
            "disguised 404 leaks nothing: {body}"
        );
    }

    // Valid token: offline local files served verbatim.
    let script = anon
        .get(panel.url("/install.sh"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("token install fetch");
    assert_eq!(script.status(), 200);
    assert_eq!(script.text().await.expect("script body"), INSTALL_SH);
    let bin = anon
        .get(panel.url("/install/relvo-agent"))
        .header("X-Relvo-Install-Token", &token)
        .send()
        .await
        .expect("token bin fetch");
    assert_eq!(bin.status(), 200);
    assert_eq!(bin.bytes().await.expect("bin body").as_ref(), AGENT_BIN);

    // The signing identity is supplied by the actual panel CA, not a
    // substitutable local/mirror artifact. Require the same gate as packages.
    std::fs::write(
        panel.pkg_dir.join("panel-ed25519.pub"),
        "ignored offline file",
    )
    .unwrap();
    let key_response = anon
        .get(panel.url("/install/panel-ed25519.pub"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(key_response.status(), 200);
    let public = key_response.text().await.unwrap();
    assert!(relvo_crypto::ed25519::public_key_from_hex(&public).is_ok());
    // Valid agent signature (no token): fetched by a live agent.
    let ts = chrono::Utc::now().timestamp();
    let sig = sign(&key, format!("relvo-pkg-v1|relvo-agent|{ts}").as_bytes());
    let signed = anon
        .get(panel.url("/install/relvo-agent"))
        .header("X-Agent-Node-Id", node_id.to_string())
        .header("X-Agent-Timestamp", ts.to_string())
        .header("X-Agent-Signature", hex(&sig))
        .send()
        .await
        .expect("signed fetch");
    assert_eq!(signed.status(), 200, "agent signature must fetch");
    assert_eq!(
        signed.bytes().await.expect("signed body").as_ref(),
        AGENT_BIN
    );

    // Bad signature -> disguised 404.
    let bad_sig = sign(&key, b"relvo-pkg-v1|relvo-agent|wrong");
    let bad = anon
        .get(panel.url("/install/relvo-agent"))
        .header("X-Agent-Node-Id", node_id.to_string())
        .header("X-Agent-Timestamp", ts.to_string())
        .header("X-Agent-Signature", hex(&bad_sig))
        .send()
        .await
        .expect("bad signed fetch");
    assert_eq!(bad.status(), 404);

    // Fallback: with no local install.sh the generated script is
    // served to a token holder (still gated for anonymous).
    std::fs::remove_file(panel.pkg_dir.join("install.sh")).expect("remove local script");
    let generated = anon
        .get(panel.url("/install.sh"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("generated fetch");
    assert_eq!(generated.status(), 200);
    let gen_body = generated.text().await.expect("generated body");
    assert_eq!(
        gen_body.as_bytes(),
        include_bytes!("../../../deploy/install.sh")
    );
    panel.stop().await;
}

#[tokio::test]
async fn diag_bytes_counted_not_quota_charged() {
    let dir = temp_dir("e2e23diagbytes");
    let db = migrated_db(&dir.path).await;
    let (ws, policy, group, node, route, grant) =
        (uid(101), uid(102), uid(103), uid(104), uid(105), uid(106));
    seed_workspace(&db, ws).await;
    seed_policy(&db, policy, 10, 100, 0).await;
    seed_group(
        &db,
        group,
        "ingress",
        "both_sum",
        "ingress_only",
        10_000,
        10_000,
    )
    .await;
    seed_node(
        &db,
        node,
        "n1",
        "aabbcc",
        "nic_bidir_rx_plus_tx",
        "alert",
        None,
        "UTC",
        "{}",
        "{}",
    )
    .await;
    seed_member(&db, group, node).await;
    seed_route(&db, route, ws, group, None).await;
    seed_grant(&db, grant, ws, policy, 1_000_000, 0, None, None).await;

    let svc = BillingService::new(db.clone());
    // Direct diagnostics are carried on the ingress sample.
    svc.ingest_and_flush(
        node,
        ingest_batch(
            node,
            1,
            PERIOD,
            vec![ingest_item(route, "ingress", 0, 0, 0, 0, 777_000, PERIOD)],
        ),
    )
    .await
    .expect("diag ingest");
    let diag_stored = query_i64(
        &db,
        "SELECT COALESCE(SUM(diag_bytes),0) AS v FROM traffic_delta WHERE route_id = ?",
        vec![vu(route)],
    )
    .await;
    assert_eq!(diag_stored, 777_000, "diag_bytes counted on the delta row");
    let billed = query_i64(
        &db,
        "SELECT COALESCE(SUM(billed_bytes),0) AS v FROM traffic_delta WHERE route_id = ?",
        vec![vu(route)],
    )
    .await;
    assert_eq!(billed, 0);
    let route_used = query_i64(
        &db,
        "SELECT traffic_used_bytes AS v FROM route WHERE id = ?",
        vec![vu(route)],
    )
    .await;
    assert_eq!(route_used, 0, "diag never charges the route quota");
    let grant_used = query_i64(
        &db,
        "SELECT used_bytes AS v FROM quota_grant WHERE id = ?",
        vec![vu(grant)],
    )
    .await;
    assert_eq!(grant_used, 0, "diag never charges the workspace grant");
    drop(svc);
}

#[tokio::test]
async fn diag_progress_forwards_to_sse_over_real_sockets() {
    let dir = temp_dir("e2e23sse");
    let (key, pubhex) = node_keypair();
    let node = uid(107);
    {
        let db = migrated_db(&dir.path).await;
        seed_node(
            &db,
            node,
            "n-diag",
            &pubhex,
            "nic_bidir_rx_plus_tx",
            "alert",
            None,
            "UTC",
            "{}",
            "{}",
        )
        .await;
        drop(db);
    }
    let mut panel = Panel::spawn(dir, SECRET, "").await;
    let auth = panel.login().await;

    // SSE subscription (cookie session) before the diag event.
    let mut sse = auth
        .client
        .get(panel.url("/api/v1/stream/events"))
        .header("Cookie", auth.cookie_header())
        .send()
        .await
        .expect("sse connect");
    assert!(sse.status().is_success(), "sse: {}", sse.status());

    let mut agent = WsAgent::connect(&panel, node, &key).await;
    let auth = agent.authenticate(node, &key, 0).await;
    assert!(auth.accepted);
    let task_id = format!("e2e23-task-{}", Uuid::new_v4());

    agent
        .send_envelope(&WsAgent::envelope(Payload::DiagProgressEvent(
            DiagProgressEvent {
                task_id: task_id.clone(),
                seq: 1,
                stage_state: i32::from(relvo_proto::v1::DiagStage::Running),
                completed: true,
                throughput_mbps: 42.5,
                segments: vec![DiagSegmentResult {
                    hop_index: 0,
                    from_node_id: node.to_string(),
                    to_label: "self".into(),
                    latency_ms: 1.0,
                    packet_loss_pct: 0.0,
                    reachable: true,
                    error_message: String::new(),
                    ..Default::default()
                }],
                error: None,
                ..Default::default()
            },
        )))
        .await;

    // Bounded poll of the SSE stream until the projected event lands.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut accumulated = String::new();
    while Instant::now() < deadline && !accumulated.contains(&task_id) {
        match tokio::time::timeout(Duration::from_millis(200), sse.chunk()).await {
            Ok(Ok(Some(bytes))) => accumulated.push_str(&String::from_utf8_lossy(&bytes)),
            Ok(Ok(None) | Err(_)) => break,
            Err(_) => {}
        }
    }
    assert!(
        accumulated.contains(&task_id) && accumulated.contains("diag.progress"),
        "diag.progress must reach SSE, got: {accumulated}"
    );
    drop(agent);
    panel.stop().await;
}
