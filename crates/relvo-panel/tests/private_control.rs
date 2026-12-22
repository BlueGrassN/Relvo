//! Cached public HTTPS alongside the cluster-authenticated control listener.
#[path = "common/mod.rs"]
mod common;
#[path = "private_control/continuity.rs"]
mod continuity;
#[path = "private_control/handover.rs"]
mod handover;
#[path = "private_control/offline.rs"]
mod offline;
#[path = "private_control/offsite.rs"]
mod offsite;
#[path = "private_control/rotation.rs"]
mod rotation;
#[path = "private_control/settings.rs"]
mod settings;

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use common::{
    ADMIN_EMAIL, ADMIN_PASSWORD, SECRET, TempDir, db_url, node_create_body, node_keypair, temp_dir,
};
use relvo_agent::config::AgentConfig;
use relvo_agent::conn::tungstenite::TungsteniteConnection as Ws;
use relvo_agent::enroll::{EnrolledIdentity, enroll_with_client, load_identity};
use relvo_agent::proxy_dial::{ControlDialer, Endpoint, TcpControlDialer, WssControlDialer};
use relvo_crypto::Zeroizing;
use relvo_crypto::ca::MtlsPeerPolicy;
use relvo_crypto::crl::CrlVerifier;
use relvo_panel::assemble::{Assembled, assemble, bootstrap_admin};
use relvo_panel::config::Config;
use relvo_panel::{acme, assets, pkg_cache, router, serve, server};
use relvo_panel_core::dto::EnrollTokenCreateRequest;
use relvo_panel_core::services::node::NodeService;
use relvo_proto::Message;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{AuthResponse, ControlEnvelope, ResumeCheck};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use uuid::Uuid;

#[test]
fn private_settings_validate_both_ports_and_the_exact_mount() {
    let unconfigured = Config::from_toml("panel_domain='test.example:444'").unwrap();
    assert_eq!(
        unconfigured.effective_agent_endpoints(),
        Vec::<String>::new()
    );
    let config = "panel_domain='Test.Example.:444'\nsecret_base_path='/a/b'\nprivate_control_listen='127.0.0.1:8443'";
    let cfg = Config::from_toml(config).unwrap();
    assert_eq!(
        cfg.effective_agent_endpoints(),
        ["wss://test.example:8443/a/b/agent-ws"]
    );
    let forwarded = Config::from_toml(&format!(
        "{config}\nagent_endpoints=['wss://test.example:9443/a/b/agent-ws']"
    ))
    .unwrap();
    assert_eq!(
        forwarded.effective_agent_endpoints(),
        ["wss://test.example:9443/a/b/agent-ws"]
    );
    let many = Config::from_toml(&format!(
        "{config}\nagent_endpoints=['wss://Test.example.:9443/a/b/agent-ws','wss://[2001:db8::1]:8555/a/b/agent-ws','wss://203.0.113.1:443/a/b/agent-ws']"
    )).unwrap();
    assert_eq!(
        many.effective_agent_endpoints(),
        [
            "wss://test.example:9443/a/b/agent-ws",
            "wss://[2001:db8::1]:8555/a/b/agent-ws",
            "wss://203.0.113.1/a/b/agent-ws",
        ]
    );
    for suffix in [
        "agent_endpoints=['wss://A.:443/a/b/agent-ws','wss://a/a/b/agent-ws']",
        "agent_endpoints=['wss://a/a/b/agent-ws','wss://bad.node.relvo.internal:9443/a/b/agent-ws']",
        "agent_endpoints=['wss://a/a/b/agent-ws','wss://0.0.0.0:9443/a/b/agent-ws']",
        "listen='0.0.0.0:8443'",
        "[acme]\nenabled=true\nchallenge_listen='127.0.0.1:8443'",
        "agent_endpoints=['ws://test.example:8443/a/b/agent-ws']",
        "agent_endpoints=['wss://test.example:444/a/b/agent-ws']",
        "agent_endpoints=['wss://test.example:8443/agent-ws']",
        "agent_endpoints=['wss://test.example:8443/a/b/agent-ws?x=1']",
        "[public_control]\nenabled=true",
    ] {
        assert!(
            Config::from_toml(&format!("{config}\n{suffix}")).is_err(),
            "{suffix}"
        );
    }
    for invalid in [
        "agent_endpoints=['wss://test.example:9443/agent-ws']",
        "private_control_listen='127.0.0.1:8443'",
        "private_control_listen='127.0.0.1:0'\npanel_domain='localhost'",
        "private_control_listen='127.0.0.1:443'\npanel_domain='localhost'",
    ] {
        assert!(Config::from_toml(invalid).is_err(), "{invalid}");
    }
}

const BOUND: Duration = Duration::from_secs(6);
struct Panel {
    dir: TempDir,
    assembled: Assembled,
    http: reqwest::Client,
    base: String,
    cookie: String,
    stop: tokio::sync::watch::Sender<bool>,
    job: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Panel {
    async fn start() -> Self {
        Self::start_in(temp_dir("private-control")).await
    }

    async fn start_in(dir: TempDir) -> Self {
        Self::fixture(dir, true).await
    }

    async fn fixture(dir: TempDir, seeded: bool) -> Self {
        Self::fixture_on(dir, seeded, 0).await
    }

    async fn fixture_on(dir: TempDir, seeded: bool, private_port: u16) -> Self {
        #[expect(deprecated, reason = "Relvo selects ring")]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = web.local_addr().unwrap();
        let control = TcpListener::bind(("127.0.0.1", private_port))
            .await
            .unwrap();
        let private = control.local_addr().unwrap();
        let seed = if seeded {
            format!("private_control_listen='{private}'")
        } else {
            String::new()
        };
        let config = Config::from_toml(&format!(
            "listen='{addr}'\npanel_domain='localhost:{}'\nsecret_base_path='{SECRET}'\n{seed}\n[acme]\nenabled=true", addr.port()
        )).unwrap();
        let base = serve::compute_public_base(&config).unwrap();
        // A local leaf in the ACME cache exercises the normal native HTTPS
        // branch. Only the test web client trusts it. No order or external DNS.
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let bundle = format!("{}\n{}", pair.cert.pem(), pair.signing_key.serialize_pem());
        std::fs::write(dir.path.join("issued.pem"), bundle).unwrap();
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(BOUND)
            .tls_certs_only([reqwest::Certificate::from_der(pair.cert.der()).unwrap()])
            .build()
            .unwrap();
        let assembled = assemble(
            &db_url(&dir.path),
            SECRET,
            &config.panel_domain,
            &config.effective_agent_endpoints(),
            &dir.path.join("secrets"),
        )
        .await
        .unwrap();
        let state = &assembled.state;
        bootstrap_admin(
            state,
            ADMIN_EMAIL,
            Some(&Zeroizing::new(ADMIN_PASSWORD.to_owned())),
        )
        .await
        .unwrap();
        let challenges = Arc::new(acme::ChallengeStore::new());
        let tls = serve::prepare_tls(&config, &dir.path, &challenges, async { Ok(false) })
            .await
            .unwrap();
        let (stop, rx) = server::shutdown_channel();
        let app = router::build_router(
            state.clone(),
            assembled.hub.clone(),
            &Arc::new(assets::AssetSource::Embed),
            &Arc::new(pkg_cache::PkgCacheConfig {
                dir: dir.path.join("cache"),
                upstream_url: None,
                upstream_pins: std::collections::HashMap::new(),
                public_base: Some(base.clone()),
            }),
            challenges,
            rx,
        );
        drop(control);
        let tls = tls
            .with_private_control(&config, state, &assembled.hub)
            .await
            .unwrap();
        let job = tokio::spawn(tls.serve(web, app, stop.clone(), BOUND, || async { false }));
        let login = http
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let cookie = login
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|h| h.to_str().unwrap().split(';').next().unwrap())
            .collect::<Vec<_>>()
            .join("; ");
        Self {
            dir,
            assembled,
            http,
            base,
            cookie,
            stop,
            job,
        }
    }

    fn nodes(&self) -> NodeService {
        NodeService::from_state(&self.assembled.state)
    }

    async fn enroll(&self, name: &str) -> Arc<EnrolledIdentity> {
        let (_, key) = node_keypair();
        let body = serde_json::from_value(node_create_body(name, &key, None)).unwrap();
        let node = self.nodes().create_node(body).await.unwrap();
        self.enroll_existing(node.id, name).await
    }

    async fn enroll_existing(&self, node_id: Uuid, name: &str) -> Arc<EnrolledIdentity> {
        let issued = self
            .nodes()
            .issue_enroll_token(node_id, &EnrollTokenCreateRequest { ttl_secs: None })
            .await
            .unwrap();
        let mut config = AgentConfig::from_toml_str(&format!(
            "agent_endpoints=['{}/agent-ws']\n[enroll]\nbase_url='{}'\n[identity]\nstate_dir='{name}'",
            self.base.replace("https://", "wss://"), self.base
        )).unwrap();
        let identity = enroll_with_client(
            &self.http,
            &self.base,
            Zeroizing::new(issued.token.expose().to_owned()),
            &config,
            &self.dir.path,
        )
        .await
        .unwrap();
        assert_eq!(identity.node_id, node_id);
        assert_ne!(identity.agent_endpoints, config.agent_endpoints);
        assert_eq!(
            identity.agent_endpoints,
            self.assembled.state.control_endpoints()
        );
        config.agent_endpoints.clear();
        let loaded = load_identity(&config, &self.dir.path).unwrap();
        assert_eq!(loaded.agent_endpoints, identity.agent_endpoints);
        Arc::new(loaded)
    }

    async fn rest(&self, path: &str) -> Value {
        self.http
            .get(format!("{}/api/v1/nodes{path}", self.base))
            .header("cookie", &self.cookie)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["data"]
            .clone()
    }

    async fn public_counts(&self, online: usize, offline: usize) {
        let public = self
            .http
            .get(format!("{}/api/v1/status-page", self.base))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        let data = &public["data"];
        assert_eq!(data["node_counts"]["online"], online);
        assert_eq!(data["node_counts"]["offline"], offline);
        for node in data["nodes"].as_array().unwrap() {
            assert!(
                node.as_object()
                    .unwrap()
                    .keys()
                    .all(|key| matches!(key.as_str(), "status" | "updated_at" | "name"))
            );
        }
    }

    async fn status(&self, id: Uuid, connected: bool, expected: &str) {
        timeout(BOUND, async {
            while self.assembled.hub.is_connected(id) != connected
                || self.assembled.state.hub_registry.contains_key(&id) != connected
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("hub and REST registry converge");
        assert_eq!(self.rest(&format!("/{id}")).await["status"], expected);
        let list = self.rest("?sort=-status").await;
        let entry = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == id.to_string())
            .unwrap();
        assert_eq!(entry["status"], expected);
    }

    fn dialer(&self, id: &Arc<EnrolledIdentity>) -> WssControlDialer {
        let ca = self.assembled.state.ca_service.as_ref().unwrap();
        let crl = Arc::new(CrlVerifier::new(ca.panel_verifying_key()));
        crl.update(&ca.current_snapshot().unwrap()).unwrap();
        WssControlDialer::new(
            Arc::new(MtlsPeerPolicy::new(crl)),
            id.clone(),
            TcpControlDialer::default(),
        )
    }
}

async fn send(ws: &mut Ws, payload: Payload) {
    let envelope = ControlEnvelope {
        payload: Some(payload),
        ..Default::default()
    };
    ws.send_message(&envelope.encode_to_vec()).await.unwrap();
}

async fn read(ws: &mut Ws) -> Payload {
    let bytes = timeout(BOUND, ws.recv_message()).await.unwrap().unwrap();
    ControlEnvelope::decode(bytes.as_slice())
        .unwrap()
        .payload
        .unwrap()
}

async fn auth(ws: &mut Ws, id: &EnrolledIdentity, expected: bool) {
    let Payload::Challenge(challenge) = read(ws).await else {
        panic!("challenge")
    };
    let signature = relvo_crypto::ed25519::sign_challenge(
        &id.signing_key,
        &id.node_id_string(),
        &challenge.nonce.as_slice().try_into().unwrap(),
        challenge.server_unix,
        &challenge.cluster_epoch,
    );
    send(
        ws,
        Payload::AuthResponse(AuthResponse {
            node_id: id.node_id_string(),
            signature: signature.to_vec(),
            client_unix: challenge.server_unix,
            cluster_epoch: challenge.cluster_epoch,
            nonce: challenge.nonce,
            ..Default::default()
        }),
    )
    .await;
    let Payload::AuthResult(result) = read(ws).await else {
        panic!("auth result")
    };
    assert_eq!(result.accepted, expected);
}

async fn signed_resume(ws: &mut Ws, ca: &relvo_panel_core::services::ca::CaService) {
    send(
        ws,
        Payload::ResumeCheck(ResumeCheck {
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            ..Default::default()
        }),
    )
    .await;
    let Payload::FullSnapshot(snapshot) = read(ws).await else {
        panic!("snapshot")
    };
    relvo_agent::snapshot::verify::verify_full(
        &snapshot,
        &ca.panel_verifying_key(),
        &relvo_agent::snapshot::verify::VerifyOptions::default(),
        Utc::now().timestamp(),
    )
    .unwrap();
    let Payload::CrlUpdate(update) = read(ws).await else {
        panic!("signed CRL")
    };
    relvo_panel_core::services::ca::crl::verify_crl_update(
        &ca.panel_verifying_key(),
        &update,
        ca.cluster_epoch(),
    )
    .unwrap();
}

async fn connect(dialer: &WssControlDialer, endpoint: &Endpoint) -> Ws {
    let stream = dialer.dial(endpoint, &[]).await.unwrap();
    Ws::client_handshake(stream, endpoint, 8 * 1024 * 1024)
        .await
        .unwrap()
}

async fn check_transport(panel: &Panel, dialer: &WssControlDialer, endpoint: &Endpoint) {
    let public = format!("{}/agent-ws", panel.base);
    assert_eq!(panel.http.get(&public).send().await.unwrap().status(), 404);
    assert!(
        dialer
            .dial(
                &Endpoint::parse(&public.replace("https://", "wss://")).unwrap(),
                &[]
            )
            .await
            .is_err()
    );
    let ca = panel.assembled.state.ca_service.as_ref().unwrap();
    let anonymous = reqwest::Client::builder()
        .timeout(BOUND)
        .no_proxy()
        .tls_certs_only([reqwest::Certificate::from_pem(ca.root_cert_pem().as_bytes()).unwrap()])
        .build()
        .unwrap();
    assert!(
        anonymous
            .get(endpoint.url.replace("wss://", "https://"))
            .send()
            .await
            .is_err()
    );
    let mut wrong = endpoint.clone();
    wrong.server_name = "wrong.example".into();
    assert!(dialer.dial(&wrong, &[]).await.is_err());
    assert!(dialer.dial(endpoint, &[[7; 32]]).await.is_err());
    let mut private = dialer.dial(endpoint, &[]).await.unwrap();
    private.write_all(format!("GET {SECRET}/api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut response = String::new();
    timeout(BOUND, private.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
}

#[tokio::test]
async fn tls_enrollment_signed_resume_status_disconnect_reconnect_and_revocation() {
    let panel = Panel::start().await;
    let a = panel.enroll("first").await;
    let b = panel.enroll("second").await;
    let id = a.node_id;
    let endpoint = Endpoint::parse(&a.agent_endpoints[0]).unwrap();
    let dialer = panel.dialer(&a);
    check_transport(&panel, &dialer, &endpoint).await;
    let ca = panel.assembled.state.ca_service.as_ref().unwrap();
    let mut bad = connect(&dialer, &endpoint).await;
    auth(&mut bad, &b, false).await;
    panel.status(b.node_id, false, "offline").await;
    let mut first = connect(&dialer, &endpoint).await;
    panel.status(id, false, "offline").await;
    panel.public_counts(0, 2).await;
    auth(&mut first, &a, true).await;
    panel.status(id, true, "online").await;
    panel.public_counts(1, 1).await;
    assert_eq!(
        panel.rest("?sort=-status&per_page=1").await["items"][0]["id"],
        id.to_string()
    );
    signed_resume(&mut first, ca).await;

    let mut replacement = connect(&dialer, &endpoint).await;
    auth(&mut replacement, &a, true).await;
    assert!(timeout(BOUND, first.recv_message()).await.unwrap().is_err());
    panel.status(id, true, "online").await;
    panel.nodes().drain_node(id).await.unwrap();
    panel.status(id, true, "drain").await;
    drop(replacement);
    panel.status(id, false, "drain").await;
    panel.public_counts(0, 1).await;
    panel.nodes().resume_node(id).await.unwrap();
    panel.status(id, false, "offline").await;
    let mut again = connect(&dialer, &endpoint).await;
    auth(&mut again, &a, true).await;
    panel.status(id, true, "online").await;
    common::exec(
        &panel.assembled.state.db,
        "UPDATE node SET status='paused_quota' WHERE id=?",
        vec![common::vu(id)],
    )
    .await;
    panel.status(id, true, "paused_quota").await;
    ca.revoke_serial(&a.serial_hex()).await.unwrap();
    panel.status(id, false, "paused_quota").await;
    if let Ok(tls) = dialer.dial(&endpoint, &[]).await {
        assert!(Ws::client_handshake(tls, &endpoint, 4096).await.is_err());
    }
    let mut live = connect(&panel.dialer(&b), &endpoint).await;
    auth(&mut live, &b, true).await;
    panel.status(b.node_id, true, "online").await;
    panel.stop.send_replace(true);
    timeout(BOUND, panel.job).await.unwrap().unwrap().unwrap();
    assert!(timeout(BOUND, live.recv_message()).await.unwrap().is_err());
    assert!(!panel.assembled.hub.is_connected(b.node_id));
}
