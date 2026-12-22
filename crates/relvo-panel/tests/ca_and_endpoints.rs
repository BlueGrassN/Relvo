//! E2E-22: 30d cert issuance + online renewal (ledger aged via
//! the temp DB, then a fresh `CaService` reloads it), CRL
//! revocation + CRL delivery to a connected WS agent over the
//! real socket (`CrlUpdate` catch-up on `ResumeCheck`), `304
//! UpToDate` reconnect over the real hub WS, panel dial via a
//! real loopback HTTP proxy, and `max_offline_secs` round-trip
//! through REST.
//!
//! Agent-side CRL enforcement is NOT asserted: landed
//! `relvo_agent` exposes no revoked-serial store — runtime
//! `resume_check(crl_version)` merely echoes the caller's
//! version into the snapshot claim (`snapshot/state.rs`), and
//! conn treats `CrlUpdate` as a handler-owned payload. So this
//! file proves signed-CRL *delivery* only (raw-delivery-only);
//! agent rejection awaits a runtime CRL store seam.
#![allow(clippy::too_many_lines)]
#[path = "common/mod.rs"]
mod common;

use std::time::Duration;

use common::*;
use relvo_panel_core::services::ca::CaService;
use relvo_proto::v1::ResumeCheck;
use relvo_proto::v1::control_envelope::Payload;
use sea_orm::ConnectionTrait as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn cert_lifecycle_30d_renewal_and_crl_revoke() {
    let dir = temp_dir("e2e22ca");
    let db = migrated_db(&dir.path).await;
    let secret_dir = dir.path.join("secrets");
    std::fs::create_dir_all(&secret_dir).expect("secret dir");
    let ca = CaService::load_or_create(db.clone(), &secret_dir, "epoch-e2e22")
        .await
        .expect("ca load");
    // Master key file must be 0600 in a 0700 dir (storage seam).
    #[cfg(unix)]
    assert_eq!(file_mode(&secret_dir.join("ca_master.key")), 0o600);

    let node = uid(81);
    let (_key, pubhex) = node_keypair();
    let before = chrono::Utc::now().timestamp();
    let issued = ca
        .issue_node_cert(node, &["node-e2e22.relo".into()], &[], &pubhex)
        .await
        .expect("issue 30d cert");
    let after = chrono::Utc::now().timestamp();
    assert!(
        issued.expires_at_unix >= before + 29 * 86_400
            && issued.expires_at_unix <= after + 31 * 86_400,
        "30d lifetime, got {} (window {before}..{after})",
        issued.expires_at_unix
    );
    assert!(issued.cert_pem.contains("BEGIN CERTIFICATE"));

    // Fresh cert is not due for renewal.
    let not_due = ca
        .renew_if_due(
            node,
            &issued.serial_hex,
            &issued.cert_der,
            &["node-e2e22.relo".into()],
            &[],
            &pubhex,
        )
        .await
        .expect("renew check");
    assert!(not_due.is_none(), "fresh cert must not renew");

    // Age the ledger entry in the temp DB (test arranging DB
    // state; the renewal seam is ledger-expiry driven), then
    // reload a fresh CaService over the same DB + secret dir.
    {
        let rows = db
            .query_all_raw(sea_orm::Statement::from_string(
                sea_orm::DbBackend::Sqlite,
                "SELECT issued_serials_json AS v FROM ca_store WHERE id = 1",
            ))
            .await
            .expect("ledger read");
        let mut ledger: serde_json::Value =
            serde_json::from_str(&rows[0].try_get::<String>("", "v").expect("ledger json"))
                .expect("ledger parse");
        let entry = ledger
            .get_mut(&issued.serial_hex)
            .expect("ledger entry")
            .as_str()
            .expect("ledger string")
            .to_owned();
        let owner = entry.split('|').next().expect("owner").to_owned();
        let aged = format!("{owner}|{}", before + 30 * 86_400 - 25 * 3600);
        ledger
            .as_object_mut()
            .expect("ledger object")
            .insert(issued.serial_hex.clone(), json!(aged));
        exec(
            &db,
            "UPDATE ca_store SET issued_serials_json = ? WHERE id = 1",
            vec![vs(&ledger.to_string())],
        )
        .await;
    }
    let ca2 = CaService::load_or_create(db.clone(), &secret_dir, "epoch-e2e22")
        .await
        .expect("ca reload");
    let renewed = ca2
        .renew_if_due(
            node,
            &issued.serial_hex,
            &issued.cert_der,
            &["node-e2e22.relo".into()],
            &[],
            &pubhex,
        )
        .await
        .expect("renew aged cert")
        .expect("aged cert must renew online");
    assert_ne!(renewed.serial_hex, issued.serial_hex);

    // CRL revocation: second-level — version bumps and the serial
    // lands in the signed CRL update immediately.
    let version_before = ca2.crl_version();
    let outcome = ca2
        .revoke_serial(&renewed.serial_hex)
        .await
        .expect("revoke");
    assert_eq!(ca2.crl_version(), version_before + 1);
    assert!(ca2.is_revoked(&renewed.serial_hex));
    assert!(
        outcome
            .crl_update
            .revoked_serial_hex
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&renewed.serial_hex)),
        "CRL update must carry the revoked serial"
    );
    assert_eq!(outcome.crl_update.cluster_epoch, "epoch-e2e22");
    // Revoked cert can no longer renew.
    let err = ca2
        .renew_if_due(
            node,
            &renewed.serial_hex,
            &renewed.cert_der,
            &["node-e2e22.relo".into()],
            &[],
            &pubhex,
        )
        .await;
    assert!(err.is_err(), "revoked cert renewal must fail");
}

#[tokio::test]
async fn reconnect_unchanged_returns_304_up_to_date() {
    let dir = temp_dir("e2e22ws");
    let (key, pubhex) = node_keypair();
    let node = uid(82);
    {
        let db = migrated_db(&dir.path).await;
        seed_node(
            &db,
            node,
            "n-304",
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

    // First connection: empty claim -> full snapshot.
    let (hash, version, epoch) = {
        let mut agent = WsAgent::connect(&panel, node, &key).await;
        let auth = agent.authenticate(node, &key, 0).await;
        assert!(auth.accepted);
        let epoch = auth.cluster_epoch.clone();
        agent
            .send_envelope(&WsAgent::envelope(Payload::ResumeCheck(ResumeCheck {
                cluster_epoch: epoch.clone(),
                config_version: 0,
                snapshot_hash: vec![],
                crl_version: 0,
                protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
                refresh_crl: false,
            })))
            .await;
        let reply = agent.recv_envelope(Duration::from_secs(5)).await;
        match reply.payload {
            Some(Payload::FullSnapshot(full)) => {
                assert_eq!(full.cluster_epoch, epoch);
                (full.snapshot_hash.clone(), full.config_version, epoch)
            }
            other => panic!("expected FullSnapshot, got {other:?}"),
        }
    };
    assert!(!hash.is_empty(), "full snapshot carries its hash");

    // Reconnect with the exact claim -> 304 UpToDate, zero resend.
    let mut agent = WsAgent::connect(&panel, node, &key).await;
    let auth = agent.authenticate(node, &key, 0).await;
    assert!(auth.accepted);
    agent
        .send_envelope(&WsAgent::envelope(Payload::ResumeCheck(ResumeCheck {
            cluster_epoch: epoch,
            config_version: version,
            snapshot_hash: hash,
            crl_version: 0,
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            refresh_crl: false,
        })))
        .await;
    let reply = agent.recv_envelope(Duration::from_secs(5)).await;
    match reply.payload {
        Some(Payload::UpToDate(up)) => {
            assert_eq!(up.config_version, version);
        }
        other => panic!("expected UpToDate (304), got {other:?}"),
    }
    drop(agent);
    panel.stop().await;
}

#[tokio::test]
async fn panel_dial_via_http_proxy_and_offline_grace_none_roundtrip() {
    let dir = temp_dir("e2e22proxy");
    let mut panel = Panel::spawn(dir, SECRET, "").await;
    let panel_port = panel.port;

    // Real loopback HTTP proxy: accept, rewrite absolute-form to
    // origin-form, splice bytes both ways to the panel.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy bind");
    let proxy_port = proxy_listener.local_addr().expect("proxy addr").port();
    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = proxy_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 65536 {
                    match client.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let mut lines = text.split("\r\n");
                let request_line = lines.next().unwrap_or_default().to_owned();
                let rest: Vec<&str> = lines.collect();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let absolute = parts.next().unwrap_or_default().to_owned();
                let origin_form = absolute
                    .strip_prefix(&format!("http://127.0.0.1:{panel_port}"))
                    .unwrap_or("/api/v1/health")
                    .to_owned();
                let rewritten = format!(
                    "{method} {origin_form} HTTP/1.1\r\n{}\r\n",
                    rest.join("\r\n")
                );
                let Some(mut upstream) = TcpStreamBuf::connect(panel_port).await else {
                    return;
                };
                let _ = upstream.write_all(rewritten.as_bytes()).await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{proxy_port}")).expect("proxy url"))
        .timeout(Duration::from_secs(5))
        .build()
        .expect("proxied client");
    let resp = client
        .get(panel.url("/api/v1/health"))
        .send()
        .await
        .expect("proxied health");
    assert!(
        resp.status().is_success(),
        "panel via proxy: {}",
        resp.status()
    );
    let body: serde_json::Value = resp.json().await.expect("health json");
    assert_eq!(body["status"], "ok");

    // max_offline_secs round-trips through the real REST API:
    // omitted (None = forward indefinitely from the last verified
    // snapshot) stays None on create + GET; an explicit value
    // round-trips as that value.
    let auth = panel.login().await;
    let (_k, pubhex) = node_keypair();
    let created =
        rest_create_node(&panel, &auth, node_create_body("grace-node", &pubhex, None)).await;
    assert!(
        created.max_offline_secs.is_none(),
        "omitted max_offline_secs must round-trip as None"
    );
    let (status, value) =
        rest_get_authed(&panel, &auth, &format!("/api/v1/nodes/{}", created.id)).await;
    assert_eq!(status, reqwest::StatusCode::OK, "node GET: {value}");
    let fetched: relvo_panel_core::dto::node::NodeResponse =
        serde_json::from_value(envelope_data(&value)).expect("node response");
    assert!(fetched.max_offline_secs.is_none(), "GET keeps None grace");
    let (_k2, pubhex2) = node_keypair();
    let capped = rest_create_node(
        &panel,
        &auth,
        node_create_body("capped-node", &pubhex2, Some(3600)),
    )
    .await;
    assert_eq!(capped.max_offline_secs, Some(3600));
    proxy_task.abort();
    panel.stop().await;
}

#[tokio::test]
async fn crl_update_delivered_over_ws_after_revoke_and_restart() {
    // Delivery seam: the binary's `CaService` state is
    // process-local (in-memory `PersistedState` mirrored to the
    // `ca_store` row on commit), and there is no REST revoke
    // route, so a revoke issued through a second `CaService`
    // over the same DB + secret dir becomes visible to the hub
    // after a panel restart on that dir. The agent then learns
    // it over the real socket: `ResumeCheck` with the old
    // `crl_version` gets its primary reply plus a trailing
    // signed `CrlUpdate` (`hub/session.rs::handle_resume`).
    let dir = temp_dir("e2e22crl");
    let dir_path = dir.path.clone();
    let (key, pubhex) = node_keypair();
    let mut panel = Panel::spawn(dir, SECRET, "").await;
    let auth = panel.login().await;
    let created =
        rest_create_node(&panel, &auth, node_create_body("crl-node", &pubhex, None)).await;
    let node = created.id;

    // Baseline connection: capture epoch + panel verifying key
    // exactly as a real agent would pin them.
    let (epoch, panel_pub_hex) = {
        let mut agent = WsAgent::connect(&panel, node, &key).await;
        let result = agent.authenticate(node, &key, 0).await;
        assert!(result.accepted, "baseline auth: {}", result.reason);
        assert_ne!(result.cluster_epoch, "");
        assert_ne!(result.panel_public_key_hex, "");
        agent
            .send_envelope(&WsAgent::envelope(Payload::ResumeCheck(ResumeCheck {
                cluster_epoch: result.cluster_epoch.clone(),
                config_version: 0,
                snapshot_hash: vec![],
                crl_version: 0,
                protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
                refresh_crl: false,
            })))
            .await;
        let reply = agent.recv_envelope(Duration::from_secs(5)).await;
        assert!(
            matches!(reply.payload, Some(Payload::FullSnapshot(_))),
            "baseline resume must answer FullSnapshot, got {:?}",
            reply.payload
        );
        (result.cluster_epoch, result.panel_public_key_hex)
    };

    // Issue + revoke through a `CaService` on the binary's own
    // DB + secret dir (empty epoch = reuse the stored epoch).
    let secret_dir = dir_path.join("secrets");
    let (serial, version_before) = {
        let db = open_db(&dir_path).await;
        let ca = CaService::load_or_create(db.clone(), &secret_dir, "")
            .await
            .expect("ca load over panel db");
        assert_eq!(
            ca.cluster_epoch(),
            epoch,
            "stored epoch must match hub epoch"
        );
        let issued = ca
            .issue_node_cert(node, &["node-crl.relo".into()], &[], &pubhex)
            .await
            .expect("issue cert for crl node");
        let version_before = ca.crl_version();
        let outcome = ca
            .revoke_serial(&issued.serial_hex)
            .await
            .expect("revoke serial");
        assert_eq!(outcome.crl_update.crl_version, version_before + 1);
        drop(ca);
        drop(db);
        (issued.serial_hex, version_before)
    };
    panel.stop().await;
    assert!(!panel.is_running(), "panel must be down before restart");

    // Restart on the same DB + secret dir: the hub reloads the
    // persisted CRL state (version bump + revoked serial).
    let mut panel = Panel::spawn(
        TempDir {
            path: dir_path.clone(),
        },
        SECRET,
        "",
    )
    .await;
    let mut agent = WsAgent::connect(&panel, node, &key).await;
    let result = agent.authenticate(node, &key, 0).await;
    assert!(result.accepted, "post-restart auth: {}", result.reason);
    assert_eq!(result.cluster_epoch, epoch);
    agent
        .send_envelope(&WsAgent::envelope(Payload::ResumeCheck(ResumeCheck {
            cluster_epoch: epoch.clone(),
            config_version: 0,
            snapshot_hash: vec![],
            crl_version: version_before,
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            refresh_crl: false,
        })))
        .await;
    // Primary reply first (fresh hub baseline -> full snapshot),
    // then the trailing CRL catch-up envelope.
    let primary = agent.recv_envelope(Duration::from_secs(5)).await;
    assert!(
        matches!(primary.payload, Some(Payload::FullSnapshot(_))),
        "post-restart resume primary must be FullSnapshot, got {:?}",
        primary.payload
    );
    let catchup = agent.recv_envelope(Duration::from_secs(5)).await;
    let update = match catchup.payload {
        Some(Payload::CrlUpdate(update)) => update,
        other => panic!("expected trailing CrlUpdate over the socket, got {other:?}"),
    };
    assert_eq!(update.crl_version, version_before + 1);
    assert_eq!(update.cluster_epoch, epoch);
    assert!(
        update
            .revoked_serial_hex
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&serial)),
        "delivered CRL must carry revoked serial {serial}: {:?}",
        update.revoked_serial_hex
    );
    // The delivered update verifies under the panel key the
    // agent pinned at auth time (epoch-bound signature).
    let panel_verifying =
        relvo_crypto::ed25519::public_key_from_hex(&panel_pub_hex).expect("panel pubkey hex");
    relvo_panel_core::services::ca::crl::verify_crl_update(&panel_verifying, &update, &epoch)
        .expect("delivered CrlUpdate signature must verify");
    drop(agent);
    panel.stop().await;
}

/// Tiny alias so the proxy task reads naturally.
struct TcpStreamBuf;

impl TcpStreamBuf {
    async fn connect(port: u16) -> Option<tokio::net::TcpStream> {
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()
    }
}
