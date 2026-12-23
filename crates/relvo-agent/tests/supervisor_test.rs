//! `P0-1` supervisor integration test (loopback only).
//!
//! A fake WS panel (hand-rolled server framing from `conn::ws`, the
//! same harness as `conn_test`) drives the production
//! `supervisor::run` assembly: challenge/auth → signed
//! `FullSnapshot` with one direct TCP echo rule → acknowledged statuses and
//! real echoed bytes through the supervisor-owned runtime → panel
//! stays connected → periodic low-volume report before any disconnect or
//! quota hint → disconnect → unacknowledged sequence is replayed on reconnect. Plus the
//! late-bound sink drop-before-set unit check and the service
//! render `--config` check.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prost::Message as _;
use relvo_agent::config::{AgentConfig, IdentityConfig};
use relvo_agent::conn::ws::WsConnection;
use relvo_agent::conn::{make_envelope, now_unix};
use relvo_agent::enroll::{EnrolledIdentity, persist::pem_block_der};
use relvo_agent::service::render::{ServiceSpec, render_openrc, render_procd, render_systemd};
use relvo_agent::snapshot::canonical::full_snapshot_hash;
use relvo_agent::supervisor::{LateBoundSink, SupervisorConfig, run};
use relvo_core::dns::DnsResolver;
use relvo_core::{ConnectionContext, CoreError, RouteDecision, TargetSelector};
use relvo_crypto::ca::{NodeCertificate, RootCa};
use relvo_crypto::ed25519::{
    NonceCache, SigningKey, generate_keypair, private_key_to_pem, public_key_to_hex, sign,
    verify_challenge,
};
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    AuthResult, Challenge, ControlEnvelope, CutoffMode, DnsPolicy, FullSnapshot, PortMapMode,
    Protocol, ResumeCheck, RouteLifecycleState, RuleSpec, SyncState, TargetSpec, UpToDate,
};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

#[path = "supervisor/resume.rs"]
mod resume;

const NODE_ID: Uuid = Uuid::from_u128(1);
const RULE_A: &str = "00000000-0000-7000-8000-0000000000a1";
const EPOCH: &str = "epoch-1";

fn fixture_identity() -> Arc<EnrolledIdentity> {
    let now = std::time::SystemTime::now().into();
    let ca = RootCa::generate("ephemeral supervisor test CA", now).unwrap();
    let signing_key = generate_keypair().unwrap();
    let leaf = ca
        .issue_node_for_key(
            *NODE_ID.as_bytes(),
            &[],
            &[std::net::Ipv4Addr::LOCALHOST.into()],
            now,
            &signing_key.verifying_key(),
        )
        .unwrap();
    let pem = private_key_to_pem(&signing_key).unwrap();
    let der = relvo_crypto::Zeroizing::new(pem_block_der(&pem, "PRIVATE KEY").unwrap());
    let certificate = NodeCertificate::from_pem(&leaf.pem(), &der).unwrap();
    Arc::new(EnrolledIdentity::new(
        NODE_ID,
        signing_key,
        certificate,
        ca.certificate_pem(),
        Vec::new(),
    ))
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relvo-sup-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn wait_until<F: Fn() -> bool>(what: &str, predicate: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !predicate() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn local_lan_ip() -> String {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("8.8.8.8:80").unwrap();
    socket.local_addr().unwrap().ip().to_string()
}

async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

fn direct_rule(listen_port: u16, echo_port: u16) -> RuleSpec {
    RuleSpec {
        rule_id: RULE_A.to_owned(),
        user_id: "user-1".to_owned(),
        version: 1,
        lifecycle_state: i32::from(RouteLifecycleState::Active),
        protocol: i32::from(Protocol::Tcp),
        listen_addr: "127.0.0.1".to_owned(),
        listen_port_start: u32::from(listen_port),
        listen_port_end: u32::from(listen_port),
        port_map_mode: i32::from(PortMapMode::PortToPort),
        cutoff_mode: i32::from(CutoffMode::KeepExisting),
        targets: vec![TargetSpec {
            host: local_lan_ip(),
            port: u32::from(echo_port),
            weight: 1,
            dns_policy: i32::from(DnsPolicy::System),
            allow_private_lan: true,
        }],
        ..Default::default()
    }
}

fn sign_full(full: &mut FullSnapshot, key: &SigningKey) {
    full.snapshot_hash = full_snapshot_hash(full).to_vec();
    full.panel_signature = sign(key, &full.snapshot_hash).to_vec();
}

/// Recording selector returned by the test selector factory: wraps
/// the handler's static decision unchanged and records every
/// per-connection consultation. Manual `Pin<Box<dyn Future>>` impl
/// (the trait is `#[async_trait]`-expanded; this crate has no
/// direct `async-trait` dependency).
struct RecordingSelector {
    base: RouteDecision,
    calls: Arc<Mutex<Vec<Uuid>>>,
}

impl TargetSelector for RecordingSelector {
    fn select_route<'life0, 'life1, 'async_trait>(
        &'life0 self,
        rule_id: Uuid,
        _ctx: &'life1 ConnectionContext,
    ) -> Pin<Box<dyn Future<Output = Result<RouteDecision, CoreError>> + Send + 'async_trait>>
    where
        Self: 'async_trait,
        'life0: 'async_trait,
        'life1: 'async_trait,
    {
        Box::pin(async move {
            self.calls.lock().unwrap().push(rule_id);
            Ok(self.base.clone())
        })
    }

    fn report_outcome<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _rule_id: Uuid,
        _endpoint: &'life1 str,
        _ok: bool,
        _rtt_ms: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
    where
        Self: 'async_trait,
        'life0: 'async_trait,
        'life1: 'async_trait,
    {
        Box::pin(async move {})
    }
}

#[derive(Default)]
struct PanelOutcome {
    auth_verified: Vec<bool>,
    resumes: Vec<ResumeCheck>,
    received: Vec<ControlEnvelope>,
}

struct PanelShared {
    outcome: Arc<Mutex<PanelOutcome>>,
    kill_first_session: Arc<AtomicBool>,
    panel_signing: SigningKey,
    expected_pubkey: relvo_crypto::ed25519::VerifyingKey,
    snapshot: FullSnapshot,
}

fn envelope(payload: Payload) -> ControlEnvelope {
    make_envelope(payload, "", "", now_unix())
}

async fn send_env(ws: &mut WsConnection, envelope: &ControlEnvelope) {
    ws.send_message(&envelope.encode_to_vec()).await.unwrap();
}

fn record_received(shared: &PanelShared, bytes: &[u8]) {
    if let Ok(env) = ControlEnvelope::decode(bytes) {
        shared.outcome.lock().unwrap().received.push(env);
    }
}

async fn require_same_session_recovery(
    ws: &mut WsConnection,
    shared: &PanelShared,
    initial: &ControlEnvelope,
) {
    if let Some(Payload::ResumeCheck(check)) = &initial.payload
        && check.config_version != 0
    {
        assert!(
            check.snapshot_hash.is_empty(),
            "failed startup must request a signed full"
        );
        return;
    }
    // Simulate a lost base. No new configuration event or reconnect will
    // deliver the full view until the agent asks for a checkpoint.
    let mut delta = relvo_proto::v1::SignedDeltaBatch {
        cluster_epoch: EPOCH.into(),
        base_version: 0,
        target_version: 1,
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    delta.snapshot_hash = relvo_agent::snapshot::canonical::delta_snapshot_hash(&delta).to_vec();
    delta.panel_signature = sign(&shared.panel_signing, &delta.snapshot_hash).to_vec();
    send_env(ws, &envelope(Payload::SignedDeltaBatch(delta))).await;
    let request = tokio::time::timeout(Duration::from_secs(5), ws.recv_message())
        .await
        .expect("missing checkpoint request")
        .unwrap();
    let request = ControlEnvelope::decode(request.as_slice()).unwrap();
    assert_eq!(request.pro_extensions, initial.pro_extensions);
    assert!(matches!(request.payload, Some(Payload::ResumeCheck(check))
        if check.cluster_epoch.is_empty() && check.snapshot_hash.is_empty()
            && check.protocol_revision == relvo_proto::CONTROL_PROTOCOL_REVISION));
}

async fn run_session(stream: TcpStream, session: usize, shared: Arc<PanelShared>) {
    let Ok(mut ws) = WsConnection::server_handshake(Box::new(stream), 1 << 20).await else {
        return;
    };
    let nonce = [40_u8 + u8::try_from(session).unwrap_or(0); 32];
    send_env(
        &mut ws,
        &envelope(Payload::Challenge(Challenge {
            nonce: nonce.to_vec(),
            server_unix: now_unix(),
            cluster_epoch: EPOCH.into(),
        })),
    )
    .await;
    let auth_env = match tokio::time::timeout(Duration::from_secs(5), ws.recv_message()).await {
        Ok(Ok(bytes)) => match ControlEnvelope::decode(bytes.as_slice()) {
            Ok(env) => env,
            Err(_) => return,
        },
        _ => return,
    };
    let Some(Payload::AuthResponse(auth)) = auth_env.payload.clone() else {
        return;
    };
    let cache = NonceCache::new(1024);
    let signature: [u8; 64] = auth.signature.as_slice().try_into().unwrap_or([0_u8; 64]);
    let verified = verify_challenge(
        &shared.expected_pubkey,
        NODE_ID.to_string().as_str(),
        &nonce,
        auth.client_unix,
        &auth.cluster_epoch,
        &signature,
        now_unix(),
        &cache,
    )
    .is_ok();
    shared.outcome.lock().unwrap().auth_verified.push(verified);
    send_env(
        &mut ws,
        &envelope(Payload::AuthResult(AuthResult {
            accepted: verified,
            reason: String::new(),
            panel_public_key_hex: public_key_to_hex(&shared.panel_signing.verifying_key()),
            cluster_epoch: EPOCH.into(),
        })),
    )
    .await;
    if !verified {
        return;
    }
    let resume_env = match tokio::time::timeout(Duration::from_secs(5), ws.recv_message()).await {
        Ok(Ok(bytes)) => match ControlEnvelope::decode(bytes.as_slice()) {
            Ok(env) => env,
            Err(_) => return,
        },
        _ => return,
    };
    let resume = match &resume_env.payload {
        Some(Payload::ResumeCheck(resume)) => resume.clone(),
        _ => ResumeCheck::default(),
    };
    shared.outcome.lock().unwrap().resumes.push(resume.clone());
    if session == 1 {
        require_same_session_recovery(&mut ws, &shared, &resume_env).await;
        send_env(
            &mut ws,
            &envelope(Payload::FullSnapshot(shared.snapshot.clone())),
        )
        .await;
        loop {
            if shared.kill_first_session.load(Ordering::SeqCst) {
                break;
            }
            match tokio::time::timeout(Duration::from_millis(50), ws.recv_message()).await {
                Ok(Ok(bytes)) => record_received(&shared, &bytes),
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
        // Dropping `ws` here kills the link; the panel accepts the
        // supervisor's reconnect as session 2.
    } else {
        let mut reply = envelope(Payload::UpToDate(UpToDate {
            config_version: resume.config_version,
            crl_version: resume.crl_version,
        }));
        reply.msg_id = format!("resume-{session}");
        reply.correlation_id = "reconnected".into();
        send_env(&mut ws, &reply).await;
        loop {
            match tokio::time::timeout(Duration::from_millis(200), ws.recv_message()).await {
                Ok(Ok(bytes)) => record_received(&shared, &bytes),
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
    }
}

async fn run_panel(listener: TcpListener, shared: Arc<PanelShared>) {
    let mut session = 0_usize;
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        session += 1;
        run_session(stream, session, shared.clone()).await;
    }
}

#[test]
fn late_bound_sink_drops_and_counts_before_set() {
    let sink = LateBoundSink::new();
    assert!(!sink.is_set());
    sink.send(ControlEnvelope::default());
    sink.send(ControlEnvelope::default());
    assert_eq!(sink.dropped_count(), 2);
}

#[test]
fn service_render_carries_config_argument() {
    let spec = ServiceSpec::agent();
    assert!(
        render_systemd(&spec)
            .contains("ExecStart=/usr/local/bin/relvo-agent --config /etc/relvo/agent.toml"),
        "{}",
        render_systemd(&spec)
    );
    assert!(
        render_openrc(&spec).contains("command_args=\"--config /etc/relvo/agent.toml\""),
        "{}",
        render_openrc(&spec)
    );
    assert!(
        render_openrc(&spec).contains(
            "start_pre() {\n\tcheckpath -f -m 0600 -o \"$command_user\" \"$output_log\"\n}"
        )
    );
    assert!(
        render_procd(&spec)
            .contains("\"/etc/relvo/relvo-agent\" \"$PROG\" --config /etc/relvo/agent.toml"),
        "{}",
        render_procd(&spec)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "linear supervisor snapshot/echo/resend scenario"
)]
async fn supervisor_applies_snapshot_echoes_and_resends_after_reconnect() {
    let dir = temp_dir();
    let echo_port = spawn_echo_server().await;
    let listen_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    };
    let hop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop_listen_addr = hop_listener.local_addr().unwrap();
    let mut inbound = direct_rule(hop_listen_addr.port(), echo_port);
    let inbound_id = Uuid::new_v4().to_string();
    inbound.rule_id.clone_from(&inbound_id);
    inbound.hops = vec![relvo_proto::v1::HopSpec {
        node_id: NODE_ID.to_string(),
        scheme: "tls".into(),
        endpoint: "127.0.0.1:443".into(),
        ..Default::default()
    }];
    // Keep the socket reserved while choosing ports; after release the role
    // gate (not an incidental EADDRINUSE) must prevent a client listener.
    drop(hop_listener);
    let panel_signing = generate_keypair().unwrap();
    let mut snapshot = FullSnapshot {
        cluster_epoch: EPOCH.to_owned(),
        config_version: 1,
        rules: vec![direct_rule(listen_port, echo_port), inbound],
        required_extensions: vec!["supervisor-test-ext".to_owned()],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_full(&mut snapshot, &panel_signing);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = listener.local_addr().unwrap();
    let identity = fixture_identity();
    let shared = Arc::new(PanelShared {
        outcome: Arc::new(Mutex::new(PanelOutcome::default())),
        kill_first_session: Arc::new(AtomicBool::new(false)),
        panel_signing: panel_signing.clone(),
        expected_pubkey: identity.signing_key.verifying_key(),
        snapshot,
    });
    let panel_handle = tokio::spawn(run_panel(listener, shared.clone()));

    let agent_config = AgentConfig {
        agent_endpoints: vec![format!("ws://{panel_addr}")],
        panel_spki_pins: Vec::new(),
        panel_public_key_hex: Some(public_key_to_hex(&panel_signing.verifying_key())),
        enroll: None,
        identity: IdentityConfig {
            state_dir: dir.clone(),
            key_file: None,
            cert_file: None,
            ca_file: None,
            node_id_file: None,
            endpoints_file: None,
        },
        control_proxy: None,
        max_offline_secs: None,
        websockets: relvo_agent::config::WebSockets::default(),
        source_audit: None,
        tunnel_listens: Vec::new(),
        tunnel_max_connections: relvo_core::tunnel_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        agent_version: Some("supervisor-test".into()),
    };
    let tunnel_factory: relvo_agent::runtime::TunnelFactory = Arc::new(|| {
        DnsResolver::new()
            .ok()
            .map(|dns| (TransportRegistry::new(), dns))
    });
    let factory_seen: Arc<Mutex<Vec<Uuid>>> = Arc::new(Mutex::new(Vec::new()));
    let selector_calls: Arc<Mutex<Vec<Uuid>>> = Arc::new(Mutex::new(Vec::new()));
    let factory_seen_in = factory_seen.clone();
    let selector_calls_in = selector_calls.clone();
    let selector_factory: Option<Arc<relvo_core::engine::SelectorFactory>> = Some(Arc::new(
        move |route: &RouteDecision| -> Arc<dyn TargetSelector> {
            factory_seen_in.lock().unwrap().push(route.rule_id);
            Arc::new(RecordingSelector {
                base: route.clone(),
                calls: selector_calls_in.clone(),
            })
        },
    ));
    let cfg = SupervisorConfig {
        agent_config,
        identity,
        transports: Arc::new(TransportRegistry::new()),
        pipes: Arc::new(PipePool::new(16, 65_536)),
        tunnel_factory,
        config_path: None,
        known_extensions: vec!["supervisor-test-ext".to_owned()],
        selector_factory,
        crl_verifier: Arc::new(relvo_crypto::crl::CrlVerifier::new(
            panel_signing.verifying_key(),
        )),
    };
    let supervisor_handle = tokio::spawn(run(cfg));

    let hop_outcome = shared.outcome.clone();
    wait_until(
        "receiving hop without a signed role reports failure",
        || {
            hop_outcome.lock().unwrap().received.iter().any(|env| {
                matches!(&env.payload, Some(Payload::RouteStatusReport(r))
                if r.rule_id == inbound_id && r.sync_state == i32::from(SyncState::Failed)
                    && r.actual_listen_port == 0 && r.error.as_ref().is_some_and(|e|
                        e.message.contains("signed tunnel role")))
            })
        },
    )
    .await;
    let unused = TcpListener::bind(hop_listen_addr)
        .await
        .expect("no unintended ingress bind");
    drop(unused);

    // Snapshot applied and ACKed with an Applied status.
    let outcome1 = shared.outcome.clone();
    wait_until("route status ACK applied", || {
        outcome1.lock().unwrap().received.iter().any(|env| {
            matches!(&env.payload, Some(Payload::RouteStatusReport(report))
                if report.sync_state == i32::from(SyncState::Applied)
                    && report.actual_listen_port == u32::from(listen_port))
        })
    })
    .await;

    let phases: Vec<_> = outcome1
        .lock()
        .unwrap()
        .received
        .iter()
        .filter_map(|env| match &env.payload {
            Some(Payload::RouteStatusReport(report)) if report.rule_id == RULE_A => {
                Some((report.sync_state, report.actual_listen_port))
            }
            _ => None,
        })
        .take(3)
        .collect();
    assert_eq!(
        phases,
        vec![
            (i32::from(SyncState::Received), 0),
            (i32::from(SyncState::Bound), u32::from(listen_port)),
            (i32::from(SyncState::Applied), u32::from(listen_port)),
        ]
    );
    assert!(!outcome1.lock().unwrap().received.iter().any(|env|matches!(&env.payload,
        Some(Payload::RouteStatusReport(report)) if report.rule_id==inbound_id && report.sync_state==i32::from(SyncState::Bound))));
    // Real bytes through the supervisor-owned engine.
    let mut stream = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    stream.write_all(b"hello-sup1").await.unwrap();
    let mut buf = vec![0_u8; 10];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf, b"hello-sup1");

    // Selector-factory plumbing: the factory was consulted when the
    // manager minted the handler, and its recording selector (wrapping
    // the static decision unchanged, hence the echo above) was
    // consulted for the connection.
    let expected_rule = Uuid::parse_str(RULE_A).unwrap();
    let seen = factory_seen.lock().unwrap().clone();
    assert!(
        seen.contains(&expected_rule),
        "selector_factory was not consulted: {seen:?}"
    );
    let calls = selector_calls.lock().unwrap().clone();
    assert!(
        calls.contains(&expected_rule),
        "recording selector was not consulted: {calls:?}"
    );
    drop(stream);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A quiet connected node must report these 10 bytes on the real
    // production timer, without a quota hint, disconnect or shutdown.
    let first_report = || {
        shared
            .outcome
            .lock()
            .unwrap()
            .received
            .iter()
            .find_map(|env| match &env.payload {
                Some(Payload::TrafficBatchReport(report))
                    if report.items.iter().any(|item| {
                        item.rule_id == RULE_A && item.raw_in == 10 && item.raw_out == 10
                    }) =>
                {
                    Some(report.clone())
                }
                _ => None,
            })
    };
    wait_until(
        "periodic low-volume traffic on the first live session",
        || first_report().is_some(),
    )
    .await;
    let periodic = first_report().unwrap();
    assert_eq!(shared.outcome.lock().unwrap().resumes.len(), 1);

    // The first report was deliberately not ACKed. The next 7 bytes are
    // sent separately just before disconnect; reconnect must not fold them
    // into the already handed-off sequence.
    let mut second = TcpStream::connect(("127.0.0.1", listen_port))
        .await
        .unwrap();
    second.write_all(b"offline").await.unwrap();
    let mut offline_echo = [0; 7];
    tokio::time::timeout(Duration::from_secs(5), second.read_exact(&mut offline_echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&offline_echo, b"offline");
    drop(second);
    tokio::time::sleep(Duration::from_millis(300)).await;
    shared.kill_first_session.store(true, Ordering::SeqCst);
    wait_until("distinct offline traffic and original sequence replay after reconnect", || {
        let outcome = shared.outcome.lock().unwrap();
        outcome.resumes.len() >= 2
            && outcome.received.iter().filter(|env| {
                matches!(&env.payload, Some(Payload::TrafficBatchReport(report)) if *report == periodic)
            }).count() >= 2
            && outcome.received.iter().any(|env| {
                matches!(&env.payload, Some(Payload::TrafficBatchReport(report))
                    if report.seq_id != periodic.seq_id && report.items.iter().any(|item|
                        item.rule_id == RULE_A && item.raw_in == 7 && item.raw_out == 7))
            })
    }).await;

    supervisor_handle.abort();
    panel_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
