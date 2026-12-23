//! Shared-seeded `CrlVerifier` proofs (loopback only):
//! - wire-CRL persist round-trip: apply → `crl-wire.json` (0600) →
//!   fresh verifier seeds from file at boot; corrupt/expired files
//!   fail closed, missing file is a clean unseeded boot.
//! - factory policy shares the verifier: a wire-applied revocation
//!   rejects the revoked client cert and still accepts a valid one.
//! - unseeded exemption is control-plane-only and bounded: empty
//!   verifier + explicit opt-in dials (chain+pin still enforced),
//!   tunnel policy without the flag rejects, and after seeding a
//!   revoked panel cert is rejected even on the control policy.
//! - supervisor wss seeded boot: the initially-empty shared
//!   verifier is seeded from the persisted wire snapshot before
//!   the first `wss://` dial, and the dial + auth session succeeds
//!   against a real-TLS fake panel.
//! - bridge drop counter increments on queue-full for both
//!   snapshot (error) and non-snapshot (warn) classes.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use relvo_agent::config::{AgentConfig, IdentityConfig};
use relvo_agent::conn::crl_apply::{CrlSeedError, seed_verifier_from_wire_file};
use relvo_agent::conn::ws::WsConnection;
use relvo_agent::conn::{ControlHandler, CrlApplyTarget, make_envelope, now_unix};
use relvo_agent::enroll::EnrolledIdentity;
use relvo_agent::proxy_dial::{
    ControlDialer, Endpoint, TcpControlDialer, WssControlDialer, hex_encode,
};
use relvo_agent::snapshot::canonical::full_snapshot_hash;
use relvo_agent::supervisor::{BridgeHandler, SupervisorConfig, run};
use relvo_core::dns::DnsResolver;
use relvo_crypto::ca::{MtlsPeerPolicy, NodeCertificate, RootCa};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex, wire_crl_payload};
use relvo_crypto::ed25519::{
    NonceCache, SigningKey, generate_keypair, private_key_from_pem, public_key_to_hex, sign,
    verify_challenge,
};
use relvo_crypto::pinning::spki_sha256;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    AuthResult, Challenge, ControlEnvelope, CrlUpdate, FullSnapshot, Heartbeat, ResumeCheck,
};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const NODE_ID: Uuid = Uuid::from_u128(1);
const EPOCH: &str = "epoch-1";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIN65IbpQecYopYpvvNLYzn0Y/8NEryyLo34sIoYje5WL\n-----END PRIVATE KEY-----\n";
const KEY_DER_HEX: &str = "302e020100300506032b657004220420deb921ba5079c628a58a6fbcd2d8ce7d18ffc344af2c8ba37e2c2286237b958b";

fn hex_decode(input: &str) -> Vec<u8> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relvo-crlseed-{}", Uuid::new_v4()));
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

fn wire_update(panel_key: &SigningKey, version: u64, issued: i64, serials: &[String]) -> CrlUpdate {
    CrlUpdate {
        crl_version: version,
        revoked_serial_hex: serials.to_vec(),
        panel_signature: sign(
            panel_key,
            &wire_crl_payload(EPOCH, version, issued, serials),
        )
        .to_vec(),
        issued_at_unix: issued,
        cluster_epoch: EPOCH.to_string(),
    }
}

fn agent_identity(root: &RootCa, loopback: IpAddr) -> Arc<EnrolledIdentity> {
    agent_identity_at(root, loopback, std::time::SystemTime::now())
}

fn agent_identity_at(
    root: &RootCa,
    loopback: IpAddr,
    at: std::time::SystemTime,
) -> Arc<EnrolledIdentity> {
    let now = at.into();
    let signing_key = private_key_from_pem(KEY_PEM).unwrap();
    let issued = root
        .issue_node_for_key(
            *NODE_ID.as_bytes(),
            &[],
            &[loopback],
            now,
            &signing_key.verifying_key(),
        )
        .unwrap();
    let certificate = NodeCertificate::from_pem(&issued.pem(), &hex_decode(KEY_DER_HEX)).unwrap();
    Arc::new(EnrolledIdentity::new(
        NODE_ID,
        signing_key,
        certificate,
        root.certificate_pem(),
        Vec::new(),
    ))
}

#[test]
fn wire_persist_round_trip_seeds_fresh_verifier() {
    let dir = temp_dir();
    let panel_key = generate_keypair().unwrap();
    let now = std::time::SystemTime::now().into();
    let root = RootCa::generate("relvo-crlseed-ca", now).unwrap();
    let revoked = root.issue_node([9; 16], &[], &[], now).unwrap();
    let valid = root.issue_node([10; 16], &[], &[], now).unwrap();
    let revoked_serial = certificate_serial_hex(revoked.certificate_der().as_ref()).unwrap();
    let issued = now_unix();
    let upd = wire_update(&panel_key, 7, issued, std::slice::from_ref(&revoked_serial));

    let path = dir.join("crl-wire.json");
    let target = CrlApplyTarget::new(Arc::new(CrlVerifier::new(panel_key.verifying_key())));
    target.set_wire_persist_path(path.clone());
    assert_eq!(
        target
            .apply(&panel_key.verifying_key(), EPOCH, &upd)
            .unwrap(),
        7
    );
    assert!(path.exists(), "wire snapshot must persist on apply");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "persisted wire CRL must be 0600");
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["epoch"], EPOCH);
    assert_eq!(value["version"], 7);
    assert_eq!(value["issued_at_unix"], issued);
    assert_eq!(value["revoked_serial_hex"][0], revoked_serial);
    assert_eq!(value["panel_signature_hex"].as_str().unwrap().len(), 128);

    let fresh = CrlVerifier::new(panel_key.verifying_key());
    assert_eq!(fresh.current_version(), 0);
    assert_eq!(
        seed_verifier_from_wire_file(&fresh, &path, &panel_key.verifying_key()).unwrap(),
        Some(7)
    );
    assert_eq!(fresh.current_version(), 7);
    assert!(matches!(
        fresh.check_certificate_at(revoked.certificate_der().as_ref(), issued),
        Err(relvo_crypto::CryptoError::CertificateRevoked(_))
    ));
    fresh
        .check_certificate_at(valid.certificate_der().as_ref(), issued)
        .unwrap();

    // Missing file = clean unseeded boot; corrupt/expired fail closed.
    let missing = CrlVerifier::new(panel_key.verifying_key());
    assert_eq!(
        seed_verifier_from_wire_file(
            &missing,
            &dir.join("absent.json"),
            &panel_key.verifying_key()
        )
        .unwrap(),
        None
    );
    let corrupt_path = dir.join("corrupt.json");
    std::fs::write(&corrupt_path, b"not json").unwrap();
    assert!(matches!(
        seed_verifier_from_wire_file(&missing, &corrupt_path, &panel_key.verifying_key()),
        Err(CrlSeedError::Corrupt)
    ));
    let stale = wire_update(&panel_key, 1, issued - 8 * 24 * 60 * 60, &[]);
    let stale_path = dir.join("stale.json");
    let stale_target = CrlApplyTarget::new(Arc::new(CrlVerifier::new(panel_key.verifying_key())));
    // Sanity: the live-apply path also rejects the stale snapshot.
    assert!(
        stale_target
            .apply(&panel_key.verifying_key(), EPOCH, &stale)
            .is_err()
    );
    let stale_value = serde_json::json!({
        "epoch": EPOCH,
        "version": 1,
        "issued_at_unix": issued - 8 * 24 * 60 * 60,
        "revoked_serial_hex": [],
        "panel_signature_hex": hex_encode(&stale.panel_signature),
    });
    std::fs::write(&stale_path, serde_json::to_vec(&stale_value).unwrap()).unwrap();
    assert!(matches!(
        seed_verifier_from_wire_file(&missing, &stale_path, &panel_key.verifying_key()),
        Err(CrlSeedError::Expired)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

async fn try_tls_handshake(
    server_config: Arc<rustls::ServerConfig>,
    client_config: Arc<rustls::ClientConfig>,
) -> bool {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let accepted = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp)).await;
            matches!(accepted, Ok(Ok(_)))
        } else {
            false
        }
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::IpAddress(IpAddr::from([127, 0, 0, 1]).into());
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let client_ok = matches!(
        tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp)).await,
        Ok(Ok(_))
    );
    let server_ok = server.await.unwrap_or(false);
    client_ok && server_ok
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn factory_policy_shares_verifier_revocation() {
    let now = std::time::SystemTime::now().into();
    let root = RootCa::generate("relvo-factory-ca", now).unwrap();
    let panel_key = generate_keypair().unwrap();
    let shared = Arc::new(CrlVerifier::new(panel_key.verifying_key()));
    // Factory policy: the SAME Arc, and never the unseeded exemption.
    let factory_policy = Arc::new(MtlsPeerPolicy::new(Arc::clone(&shared)));
    let loopback = IpAddr::from([127, 0, 0, 1]);
    let server = root.issue_node([2; 16], &[], &[loopback], now).unwrap();
    let server_config = Arc::new(
        factory_policy
            .server_config(&root.certificate_pem(), &server)
            .unwrap(),
    );
    let valid_client = root.issue_node([3; 16], &[], &[loopback], now).unwrap();
    let revoked_client = root.issue_node([4; 16], &[], &[loopback], now).unwrap();
    let revoked_serial = certificate_serial_hex(revoked_client.certificate_der().as_ref()).unwrap();

    let target = CrlApplyTarget::new(Arc::clone(&shared));
    target
        .apply(
            &panel_key.verifying_key(),
            EPOCH,
            &wire_update(&panel_key, 1, now_unix(), &[]),
        )
        .unwrap();
    let client_config = |cert: &NodeCertificate| {
        Arc::new(
            factory_policy
                .client_config(&root.certificate_pem(), cert)
                .unwrap(),
        )
    };
    assert!(
        try_tls_handshake(Arc::clone(&server_config), client_config(&revoked_client)).await,
        "pre-revocation handshake must succeed"
    );
    target
        .apply(
            &panel_key.verifying_key(),
            EPOCH,
            &wire_update(&panel_key, 2, now_unix(), &[revoked_serial]),
        )
        .unwrap();
    assert!(
        !try_tls_handshake(Arc::clone(&server_config), client_config(&revoked_client)).await,
        "revoked client must be rejected through the factory policy"
    );
    assert!(
        try_tls_handshake(server_config, client_config(&valid_client)).await,
        "valid client must still be accepted"
    );
}

async fn attempt(
    policy: Arc<MtlsPeerPolicy>,
    identity: Arc<EnrolledIdentity>,
    server_config: Arc<rustls::ServerConfig>,
    server_pin: [u8; 32],
) -> bool {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp)).await;
        }
    });
    let dialer = WssControlDialer::new(policy, identity, TcpControlDialer::direct());
    let endpoint = Endpoint::parse(&format!("wss://{addr}")).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        dialer.dial(&endpoint, &[server_pin]),
    )
    .await;
    server.abort();
    matches!(result, Ok(Ok(_)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unseeded_exemption_is_control_only_and_bounded() {
    let now = std::time::SystemTime::now().into();
    let root = RootCa::generate("relvo-exempt-ca", now).unwrap();
    let panel_key = generate_keypair().unwrap();
    let loopback = IpAddr::from([127, 0, 0, 1]);
    let server = root.issue_node([2; 16], &[], &[loopback], now).unwrap();
    let server_pin = spki_sha256(server.certificate_der().as_ref()).unwrap();
    let server_serial = certificate_serial_hex(server.certificate_der().as_ref()).unwrap();
    // Panel side: seeded-empty verifier (its own Arc).
    let panel_verifier = Arc::new(CrlVerifier::new(panel_key.verifying_key()));
    panel_verifier
        .update(&CrlSnapshot::sign(&panel_key, 1, now_unix(), &[]).unwrap())
        .unwrap();
    let panel_policy = Arc::new(MtlsPeerPolicy::new(panel_verifier));
    let server_config = Arc::new(
        panel_policy
            .server_config(&root.certificate_pem(), &server)
            .unwrap(),
    );
    let identity = agent_identity(&root, loopback);
    // Control policy: empty verifier + explicit exemption dials.
    let control_policy = Arc::new(MtlsPeerPolicy::new(Arc::new(CrlVerifier::new(
        panel_key.verifying_key(),
    ))));
    control_policy.set_allow_unseeded_crl(true);
    assert!(
        attempt(
            Arc::clone(&control_policy),
            Arc::clone(&identity),
            Arc::clone(&server_config),
            server_pin,
        )
        .await,
        "exempted control dial with valid chain+pin must succeed"
    );

    // Tunnel policy: empty verifier, no exemption -> rejected.
    let tunnel_policy = Arc::new(MtlsPeerPolicy::new(Arc::new(CrlVerifier::new(
        panel_key.verifying_key(),
    ))));
    assert!(
        !attempt(
            tunnel_policy,
            Arc::clone(&identity),
            Arc::clone(&server_config),
            server_pin,
        )
        .await,
        "unseeded tunnel policy must fail closed"
    );

    // After seeding revokes the panel cert, the exemption is over:
    // the control policy rejects too.
    let revoked_at = now_unix();
    let seeded_verifier = Arc::new(CrlVerifier::new(panel_key.verifying_key()));
    let revoking = wire_update(&panel_key, 1, revoked_at, &[server_serial]);
    seeded_verifier
        .update_wire(
            EPOCH,
            1,
            revoked_at,
            &revoking.revoked_serial_hex,
            &revoking.panel_signature,
            &panel_key.verifying_key(),
        )
        .unwrap();
    let seeded_control_policy = Arc::new(MtlsPeerPolicy::new(seeded_verifier));
    seeded_control_policy.set_allow_unseeded_crl(true);
    assert!(
        !attempt(seeded_control_policy, identity, server_config, server_pin).await,
        "revoked panel cert must be rejected even with the exemption armed"
    );
}

#[tokio::test]
async fn bridge_handler_counts_drops_on_both_paths() {
    let (handler, mut rx) = BridgeHandler::channel(1);
    let snapshot_env = || {
        make_envelope(
            Payload::FullSnapshot(FullSnapshot::default()),
            "",
            "",
            now_unix(),
        )
    };
    handler.on_envelope(snapshot_env()).await;
    assert_eq!(handler.dropped_count(), 0);
    handler.on_envelope(snapshot_env()).await;
    assert_eq!(handler.dropped_count(), 1, "snapshot drop must count");
    handler
        .on_envelope(make_envelope(
            Payload::Heartbeat(Heartbeat::default()),
            "",
            "",
            now_unix(),
        ))
        .await;
    assert_eq!(handler.dropped_count(), 2, "non-snapshot drop must count");
    assert!(!handler.on_sync(snapshot_env(), 9).await);
    assert_eq!(handler.dropped_count(), 3, "a full bridge must fail sync");
    let queued = rx.recv().await.unwrap();
    assert!(matches!(
        queued,
        relvo_agent::supervisor::BridgeEvent::Envelope(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::too_many_lines,
    reason = "linear supervisor wss seeded-boot scenario"
)]
async fn supervisor_wss_seeded_boot_dials_and_authenticates() {
    let dir = temp_dir();
    let now = std::time::SystemTime::now().into();
    let root = RootCa::generate("relvo-seedboot-ca", now).unwrap();
    let loopback = IpAddr::from([127, 0, 0, 1]);
    let server = root.issue_node([2; 16], &[], &[loopback], now).unwrap();
    let server_pin = spki_sha256(server.certificate_der().as_ref()).unwrap();
    let panel_key = generate_keypair().unwrap();
    let panel_verifier = Arc::new(CrlVerifier::new(panel_key.verifying_key()));
    panel_verifier
        .update(&CrlSnapshot::sign(&panel_key, 1, now_unix(), &[]).unwrap())
        .unwrap();
    let panel_policy = Arc::new(MtlsPeerPolicy::new(panel_verifier));
    let server_config = Arc::new(
        panel_policy
            .server_config(&root.certificate_pem(), &server)
            .unwrap(),
    );
    let identity = agent_identity_at(
        &root,
        loopback,
        std::time::SystemTime::now() - Duration::from_hours(48),
    );
    let old_serial = identity.serial_hex();
    let renewed = || {
        root.issue_node_for_key(
            *NODE_ID.as_bytes(),
            &[],
            &[loopback],
            now,
            &identity.signing_key.verifying_key(),
        )
        .unwrap()
    };
    let fresh = renewed();
    let expected_serial = certificate_serial_hex(fresh.der().as_ref()).unwrap();
    let current = identity.clone();
    let reply = |cert_pem| {
        Payload::CertRenewResponse(relvo_proto::v1::CertRenewResponse {
            cert_pem,
            ca_bundle_pem: root.certificate_pem(),
            ..Default::default()
        })
    };
    let unrequested = reply(renewed().pem());
    let requested = reply(fresh.pem());

    // Persisted wire CRL (v7, revoking an unrelated dummy leaf) —
    // written through the production persist path.
    let dummy = root.issue_node([11; 16], &[], &[], now).unwrap();
    let dummy_serial = certificate_serial_hex(dummy.certificate_der().as_ref()).unwrap();
    let wire_path = dir.join("crl-wire.json");
    let persist_target = CrlApplyTarget::new(Arc::new(CrlVerifier::new(panel_key.verifying_key())));
    persist_target.set_wire_persist_path(wire_path);
    persist_target
        .apply(
            &panel_key.verifying_key(),
            EPOCH,
            &wire_update(&panel_key, 7, now_unix(), &[dummy_serial]),
        )
        .unwrap();

    // A seeded CRL is not a signed routing baseline. Even a panel with no
    // rules must send a signed full view on the first authenticated session.
    let mut initial = FullSnapshot {
        cluster_epoch: EPOCH.into(),
        config_version: 1,
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    initial.snapshot_hash = full_snapshot_hash(&initial).to_vec();
    initial.panel_signature = sign(&panel_key, &initial.snapshot_hash).to_vec();

    // Fake panel over real TLS.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel_addr = listener.local_addr().unwrap();
    let outcome: Arc<std::sync::Mutex<(bool, Option<ResumeCheck>)>> =
        Arc::new(std::sync::Mutex::new((false, None)));
    let panel_outcome = Arc::clone(&outcome);
    let panel_pubkey_hex = public_key_to_hex(&panel_key.verifying_key());
    let expected_pubkey = identity.signing_key.verifying_key();
    let panel_handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let acceptor = TlsAcceptor::from(server_config);
        let Ok(tls) = acceptor.accept(tcp).await else {
            return;
        };
        let Ok(mut ws) = WsConnection::server_handshake(Box::new(tls), 1 << 20).await else {
            return;
        };
        let nonce = [55_u8; 32];
        let challenge = make_envelope(
            Payload::Challenge(Challenge {
                nonce: nonce.to_vec(),
                server_unix: now_unix(),
                cluster_epoch: EPOCH.into(),
            }),
            "",
            "",
            now_unix(),
        );
        if ws.send_message(&challenge.encode_to_vec()).await.is_err() {
            return;
        }
        let Ok(Ok(bytes)) = tokio::time::timeout(Duration::from_secs(10), ws.recv_message()).await
        else {
            return;
        };
        let Ok(auth_env) = ControlEnvelope::decode(bytes.as_slice()) else {
            return;
        };
        let Some(Payload::AuthResponse(auth)) = auth_env.payload.clone() else {
            return;
        };
        let cache = NonceCache::new(64);
        let signature: [u8; 64] = auth.signature.as_slice().try_into().unwrap_or([0_u8; 64]);
        let verified = verify_challenge(
            &expected_pubkey,
            NODE_ID.to_string().as_str(),
            &nonce,
            auth.client_unix,
            &auth.cluster_epoch,
            &signature,
            now_unix(),
            &cache,
        )
        .is_ok();
        panel_outcome.lock().unwrap().0 = verified;
        let result = make_envelope(
            Payload::AuthResult(AuthResult {
                accepted: verified,
                reason: String::new(),
                panel_public_key_hex: panel_pubkey_hex,
                cluster_epoch: EPOCH.into(),
            }),
            "",
            "",
            now_unix(),
        );
        if ws.send_message(&result.encode_to_vec()).await.is_err() {
            return;
        }
        let Ok(Ok(bytes)) = tokio::time::timeout(Duration::from_secs(10), ws.recv_message()).await
        else {
            return;
        };
        let check = ControlEnvelope::decode(bytes.as_slice()).unwrap();
        let Some(Payload::ResumeCheck(resume)) = check.payload else {
            panic!("expected initial resume check");
        };
        assert_eq!(resume.config_version, 0);
        assert!(resume.cluster_epoch.is_empty() && resume.snapshot_hash.is_empty());
        assert_eq!(resume.crl_version, 7);
        panel_outcome.lock().unwrap().1 = Some(resume);
        let full = make_envelope(
            Payload::FullSnapshot(initial),
            &check.correlation_id,
            &check.msg_id,
            now_unix(),
        );
        ws.send_message(&full.encode_to_vec()).await.unwrap();
        let request = ws.recv_message().await.unwrap();
        let request = ControlEnvelope::decode(request.as_slice()).unwrap();
        assert!(matches!(request.payload, Some(Payload::CertRenewRequest(r))
            if r.current_serial_hex == old_serial));
        // An unrelated error cannot cancel the pending request. A late
        // response bearing a valid, distinct leaf must not displace it.
        for (payload, reply_to) in [
            (
                Payload::ErrorDetail(relvo_proto::v1::ErrorDetail::default()),
                "other",
            ),
            (unrequested, "previous-request"),
            (requested, request.msg_id.as_str()),
        ] {
            let msg = make_envelope(payload, "", reply_to, now_unix());
            ws.send_message(&msg.encode_to_vec()).await.unwrap();
        }
        loop {
            if let Ok(Err(_)) =
                tokio::time::timeout(Duration::from_millis(200), ws.recv_message()).await
            {
                break;
            }
        }
    });

    let agent_verifier = Arc::new(CrlVerifier::new(panel_key.verifying_key()));
    assert_eq!(agent_verifier.current_version(), 0, "verifier starts empty");
    let agent_config = AgentConfig {
        agent_endpoints: vec![format!("wss://{panel_addr}")],
        panel_spki_pins: vec![hex_encode(&server_pin)],
        panel_public_key_hex: Some(public_key_to_hex(&panel_key.verifying_key())),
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
        tunnel_max_connections: relvo_core::tunnel_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        tunnel_listens: Vec::new(),
        agent_version: Some("crl-seed-test".into()),
    };
    let tunnel_factory: relvo_agent::runtime::TunnelFactory = Arc::new(|| {
        DnsResolver::new()
            .ok()
            .map(|dns| (TransportRegistry::new(), dns))
    });
    let cfg = SupervisorConfig {
        agent_config,
        identity,
        transports: Arc::new(TransportRegistry::new()),
        pipes: Arc::new(PipePool::new(16, 65_536)),
        tunnel_factory,
        config_path: None,
        known_extensions: Vec::new(),
        selector_factory: None,
        crl_verifier: Arc::clone(&agent_verifier),
    };
    let supervisor_handle = tokio::spawn(run(cfg));
    let outcome_wait = Arc::clone(&outcome);
    wait_until("wss auth verified and resume sent", || {
        let outcome = outcome_wait.lock().unwrap();
        outcome.0 && outcome.1.is_some()
    })
    .await;
    assert_eq!(
        agent_verifier.current_version(),
        7,
        "boot seeding must install the persisted wire snapshot before the first dial"
    );
    wait_until("signed initial view persisted", || {
        std::fs::metadata(dir.join("snapshot.wal")).is_ok_and(|file| file.len() > 0)
    })
    .await;
    wait_until("current WSS certificate renewal", || {
        current.serial_hex() == expected_serial
    })
    .await;
    supervisor_handle.abort();
    panel_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
