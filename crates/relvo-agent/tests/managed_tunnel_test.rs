//! Operator TOML through the actual relvo-agent executable; loopback only.
//! A successful authenticated socket is not a claim of route authorization.
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use relvo_agent::config::AgentConfig;
use relvo_agent::conn::{CrlApplyTarget, now_unix};
use relvo_agent::enroll::{PersistedIdentity, persist_identity};
use relvo_crypto::ca::{MtlsPeerPolicy, RootCa, node_dns_name};
use relvo_crypto::crl::{CrlVerifier, wire_crl_payload};
use relvo_crypto::ed25519::{generate_keypair, private_key_to_pem, public_key_to_hex, sign};
use relvo_proto::v1::CrlUpdate;
use relvo_transport::TunnelEndpoint;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use uuid::Uuid;

fn reserve() -> TcpListener {
    TcpListener::bind(("127.0.0.1", 0)).unwrap()
}

struct Fixture {
    root: PathBuf,
    agent: Uuid,
    client: TransportRegistry,
    // A fixture-owned loopback endpoint: the agent never dials a real panel.
    _panel: TcpListener,
}

impl Fixture {
    fn new(tls: SocketAddr, wss: SocketAddr) -> Self {
        let root = std::env::temp_dir().join(format!("relvo-managed-tunnel-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let now = std::time::SystemTime::now().into();
        let ca = RootCa::generate("isolated-test-ca", now).unwrap();
        let node_key = generate_keypair().unwrap();
        let panel_key = generate_keypair().unwrap();
        let panel = reserve();
        let agent = Uuid::new_v4();
        let endpoint = format!("wss://{}", panel.local_addr().unwrap());
        let text = format!(
            r#"agent_endpoints = ["{endpoint}"]
panel_public_key_hex = "{}"
[identity]
state_dir = "state"
[[tunnel_listens]]
scheme = "tls"
listen_addr = "{tls}"
[[tunnel_listens]]
scheme = "wss"
listen_addr = "{wss}"
"#,
            public_key_to_hex(&panel_key.verifying_key())
        );
        fs::write(root.join("agent.toml"), &text).unwrap();
        let config = AgentConfig::from_toml_str(&text).unwrap();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let certificate = ca
            .issue_node_for_key(
                *agent.as_bytes(),
                &[],
                &[ip],
                now,
                &node_key.verifying_key(),
            )
            .unwrap();
        let identity = PersistedIdentity {
            node_id: agent,
            cert_pem: certificate.pem(),
            ca_bundle_pem: ca.certificate_pem(),
            agent_endpoints: vec![endpoint],
            expires_at: None,
        };
        persist_identity(
            &config,
            &root,
            &identity,
            private_key_to_pem(&node_key).unwrap().as_bytes(),
        )
        .unwrap();
        let verifier = Arc::new(CrlVerifier::new(panel_key.verifying_key()));
        let target = CrlApplyTarget::new(verifier.clone());
        target.set_wire_persist_path(root.join("state/crl-wire.json"));
        let issued = now_unix();
        let update = CrlUpdate {
            cluster_epoch: "test".into(),
            crl_version: 1,
            issued_at_unix: issued,
            panel_signature: sign(&panel_key, &wire_crl_payload("test", 1, issued, &[])).to_vec(),
            ..Default::default()
        };
        target
            .apply(&panel_key.verifying_key(), "test", &update)
            .unwrap();
        let peer = ca
            .issue_node(*Uuid::new_v4().as_bytes(), &[], &[], now)
            .unwrap();
        let client_tls =
            TlsTransportModule::new(&MtlsPeerPolicy::new(verifier), &ca.certificate_pem(), &peer)
                .unwrap();
        let mut client = TransportRegistry::new();
        client.register_private(
            client_tls.clone(),
            WssTransportModule::new(client_tls, "/").unwrap(),
        );
        Self {
            root,
            agent,
            client,
            _panel: panel,
        }
    }

    fn spawn(&self) -> Process {
        self.spawn_with_flags(&[])
    }

    fn spawn_with_flags(&self, flags: &[&str]) -> Process {
        let child = Command::new(env!("CARGO_BIN_EXE_relvo-agent"))
            .args(flags)
            .arg("--config")
            .arg(self.root.join("agent.toml"))
            .env("TOKIO_WORKER_THREADS", "2")
            .env("RUST_LOG", "info")
            .stdout(Stdio::null())
            .stderr(fs::File::create(self.root.join("agent.log")).unwrap())
            .spawn()
            .unwrap();
        Process(child)
    }

    fn log(&self) -> String {
        fs::read_to_string(self.root.join("agent.log")).unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_binds_authenticated_tls_and_wss_from_toml() {
    let reservation = [reserve(), reserve()];
    let tls = reservation[0].local_addr().unwrap();
    let wss = reservation[1].local_addr().unwrap();
    let fixture = Fixture::new(tls, wss);
    drop(reservation);
    let mut process = fixture.spawn();
    for (scheme, addr) in [("tls", tls), ("wss", wss)] {
        let peer = TunnelEndpoint {
            scheme: scheme.into(),
            endpoint: addr.to_string(),
            via_endpoint: None,
            server_name: Some(node_dns_name(*fixture.agent.as_bytes())),
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: std::collections::HashMap::new(),
        };
        let result = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                assert!(process.0.try_wait().unwrap().is_none(), "{}", fixture.log());
                if let Ok(session) = fixture.client.connect_hop(&peer, fixture.agent).await {
                    assert_eq!(session.peer_node_id(), Some(fixture.agent));
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(result.is_ok(), "no {scheme} session: {}", fixture.log());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_exits_nonzero_and_drops_partial_set_on_bind_failure() {
    let reservation = reserve();
    let first = reservation.local_addr().unwrap();
    let occupied = reserve();
    let fixture = Fixture::new(first, occupied.local_addr().unwrap());
    drop(reservation);
    let mut process = fixture.spawn();
    let status = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("configured listener failure must not look like a running agent");
    assert!(!status.success());
    assert!(
        fixture.log().contains("binding wss tunnel listener"),
        "{}",
        fixture.log()
    );
    assert!(TcpListener::bind(first).is_ok());
}

#[test]
fn listeners_are_optional_and_invalid_settings_fail_closed() {
    let base = "[identity]\nstate_dir='state'\n";
    assert!(
        AgentConfig::from_toml_str(base)
            .unwrap()
            .tunnel_listens
            .is_empty()
    );
    let listen = |scheme: &str, addr: &str| {
        format!("[[tunnel_listens]]\nscheme='{scheme}'\nlisten_addr='{addr}'\n")
    };
    for bad in [
        listen("raw", "127.0.0.1:443"),
        listen("tls", "localhost:443"),
        listen("wss", "127.0.0.1:0"),
        listen("tls", "[::1]:443") + &listen("wss", "[::1]:443"),
        (1..=17)
            .map(|n| listen("tls", &format!("127.0.0.1:{n}")))
            .collect(),
    ] {
        assert!(AgentConfig::from_toml_str(&format!("{base}{bad}")).is_err());
    }
}

#[test]
fn tunnel_concurrency_is_operator_configurable_and_bounded() {
    let base = "[identity]\nstate_dir='state'\n";
    assert_eq!(
        AgentConfig::from_toml_str(base)
            .unwrap()
            .tunnel_max_connections,
        relvo_core::tunnel_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS
    );
    for limit in [1, 512, relvo_agent::config::MAX_TUNNEL_CONNECTIONS] {
        let config =
            AgentConfig::from_toml_str(&format!("tunnel_max_connections={limit}\n{base}")).unwrap();
        assert_eq!(config.tunnel_max_connections, limit);
    }
    for bad in ["0", "-1", "16385", "99999999", "'512'"] {
        assert!(
            AgentConfig::from_toml_str(&format!("tunnel_max_connections={bad}\n{base}")).is_err()
        );
    }
    let two = "[[tunnel_listens]]\nscheme='tls'\nlisten_addr='127.0.0.1:443'\n[[tunnel_listens]]\nscheme='wss'\nlisten_addr='127.0.0.1:444'\n";
    assert!(AgentConfig::from_toml_str(&format!("tunnel_max_connections=1\n{base}{two}")).is_err());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires scripts/test-loopback-netns.sh agent-memory"]
fn low_memory_agent_idle_rss() {
    assert_eq!(
        fs::read_link("/proc/self/ns/net").unwrap().as_os_str(),
        std::env::var_os("RELVO_TEST_NETNS").expect("isolated loopback namespace")
    );
    let reservation = [reserve(), reserve()];
    let tls = reservation[0].local_addr().unwrap();
    let wss = reservation[1].local_addr().unwrap();
    let fixture = Fixture::new(tls, wss);
    drop(reservation);
    let mut process = fixture.spawn_with_flags(&["--low-memory"]);
    let started = std::time::Instant::now();
    // Check readiness without a data connection or a real control endpoint.
    let listeners_ready = || {
        let table = fs::read_to_string("/proc/net/tcp").unwrap();
        [tls, wss].into_iter().all(|addr| {
            let local = format!("0100007F:{:04X}", addr.port());
            table.lines().any(|row| {
                let mut parts = row.split_ascii_whitespace();
                parts.nth(1) == Some(&*local) && parts.nth(1) == Some("0A")
            })
        })
    };
    while !listeners_ready() {
        assert!(process.0.try_wait().unwrap().is_none(), "{}", fixture.log());
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "listener timeout"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut samples = [0_u64; 5];
    for sample in &mut samples {
        std::thread::sleep(Duration::from_millis(500));
        assert!(process.0.try_wait().unwrap().is_none(), "{}", fixture.log());
        let status = fs::read_to_string(format!("/proc/{}/status", process.0.id())).unwrap();
        *sample = status
            .lines()
            .find_map(|row| row.strip_prefix("VmRSS:"))
            .unwrap()
            .split_ascii_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
    }
    eprintln!("Agent --low-memory idle VmRSS KiB, TLS+WSS listeners active: {samples:?}");
    assert!(samples.iter().all(|n| *n > 0 && *n <= 15 * 1024));
}
