//! Control connection and enrollment tests use ephemeral loopback
//! ports (`127.0.0.1:0`) without external network access.
//!
//! The fake panel speaks the in-house WS framing from `conn::ws`
//! as the SERVER side; the production client in the connection
//! loop now uses tungstenite (`conn::tungstenite`), so every
//! session test below is also a hand-rolled-server /
//! tungstenite-client interop proof. A dedicated reverse test
//! drives the hand-rolled client against a tungstenite server.
//! Challenge verification, resume handling, endpoint-update
//! verification, enroll persistence, proxy dialing, and pin
//! checking all exercise production code paths and `relvo-crypto`
//! primitives. Certificate fixtures are throwaway OpenSSL Ed25519
//! material generated for these tests (CA + leaf whose CN is the
//! test node id's `node_dns_name`); the `wss` interop tests mint a
//! runtime CA via `relvo-crypto` (leaf with a `127.0.0.1` IP SAN)
//! so the pinned-TLS dialer can be exercised end to end.

#[path = "conn/resume.rs"]
mod resume;
#[path = "conn/stop.rs"]
mod stop;

use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use prost::Message as _;
use relvo_agent::config::{
    AgentConfig, ControlProxyConfig, EnrollConfig, IdentityConfig, ProxyKind,
};
use relvo_agent::conn::ws::{WsConnection, accept_key_for, encode_frame_masked, sha1_digest};
use relvo_agent::conn::{
    Backoff, ConnConfig, ControlHandler, ControlLoop, CrlApplyTarget, EndpointsState, ResumeState,
    StaticResumeState, decide_up_to_date, endpoints_sign_input, load_last_epoch, make_envelope,
    now_unix, reply_envelope, verify_endpoints_update,
};
use relvo_agent::enroll::{
    EnrollError, EnrolledIdentity, enroll_client, enroll_with_client, enroll_with_client_keypair,
    load_identity,
};
use relvo_agent::proxy_dial::{
    BoxedControlStream, ControlDialer, Endpoint, PinnedServerCertVerifier, ProxyDialError,
    TcpControlDialer, WssControlDialer, hex_encode, parse_spki_pin,
};
use relvo_crypto::Zeroizing;
use relvo_crypto::ca::{MtlsPeerPolicy, NodeCertificate, RootCa};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex, wire_crl_payload};
use relvo_crypto::ed25519::{
    NonceCache, SigningKey, VerifyingKey, generate_keypair, private_key_from_pem,
    public_key_to_hex, sign, verify_challenge,
};
use relvo_crypto::pinning::spki_sha256;
use relvo_crypto::pinning::verify_spki_pin;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    AuthResult, Challenge, ControlEnvelope, CrlUpdate, DiagProgressEvent, EndpointsUpdate,
    ResumeCheck, UpToDate,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

const NODE_ID: Uuid = Uuid::from_u128(1);
const EPOCH: &str = "epoch-1";
const FIXTURE_PIN_HEX: &str = "d2da41508e7adcbe1bf10d85441927b43beec12b8828ea1329abd51883441f9d";
const FIXTURE_CERT_DER_HEX: &str = "3082018d30820133a0030201020214092a3ae06662309aa444e70a36868ed16faf3b25300a06082a8648ce3d040302301c311a301806035504030c1172656c766f2d70696e2d66697874757265301e170d3236313231303038333631315a170d3336313230373038333631315a301c311a301806035504030c1172656c766f2d70696e2d666978747572653059301306072a8648ce3d020106082a8648ce3d030107034200043fcdb32d7142d31e6af113d5b5179994671818f55ad4f10bc9ee62520f826b7b5fc47ba6ec08372977838b96a5104b963337a0f9f2e3e150363ee77e8bf4c438a3533051301d0603551d0e041604146a926ff26a81cd613badbb706d19a67fe941c57f301f0603551d230418301680146a926ff26a81cd613badbb706d19a67fe941c57f300f0603551d130101ff040530030101ff300a06082a8648ce3d04030203480030450220429c6f2d4b26fd4394acb2ed3ee6ea536451a780499199f73daaed3645116de20221008838d2ba6e207d3b216e506498b4ce4bf3864f86f197f522b1754788151847 0f";
const CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBRDCB96ADAgECAhRNekhzHsqSEExL6VC1iZDfodEQPTAFBgMrZXAwGDEWMBQG\nA1UEAwwNcmVsdm8tdGVzdC1jYTAeFw0yNjEyMTAwODQ4MDZaFw0zNjEyMDcwODQ4\nMDZaMBgxFjAUBgNVBAMMDXJlbHZvLXRlc3QtY2EwKjAFBgMrZXADIQCyB3K0+ZuZ\npbq6puwM0HVBCYwH73ULwKL4BGbVtADl9aNTMFEwHQYDVR0OBBYEFKr69NJZbXJ0\n80OxCEI6VWUKtIBfMB8GA1UdIwQYMBaAFKr69NJZbXJ080OxCEI6VWUKtIBfMA8G\nA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EA9KAbuvwuh0OIH+/N9wEybdcBQX+4Lp3N\neqyGHlJYvu9jpykU8ZPnLUabYe0QMlmbbcqGur20Q0H6CKS6V1UDBA==\n-----END CERTIFICATE-----\n";
const LEAF_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBWzCCAQ2gAwIBAgIUDf/+iWogR1iV+aN5uXW8CaoWBagwBQYDK2VwMBgxFjAU\nBgNVBAMMDXJlbHZvLXRlc3QtY2EwHhcNMjYxMjEwMDg0ODA2WhcNMjcwMTA5MDg0\nODA2WjA/MT0wOwYDVQQDDDQwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw\nMS5ub2RlLnJlbHZvLmludGVybmFsMCowBQYDK2VwAyEA361OtFcPylzuXpnFhPyT\n+fchZJJ3Vfmk3Y0hyme+a3ajQjBAMB0GA1UdDgQWBBRmMROqUGdQbJqp0FQAiKjB\nxQx8MDAfBgNVHSMEGDAWgBSq+vTSWW1ydPNDsQhCOlVlCrSAXzAFBgMrZXADQQDf\nopHrqASz7WRB8fXC+Zexjtr5HvI35iycNp2w/DopmzZWKxbwKc0mwVo7CA0gSUQr\nK6AbYfM0bmJ2cGHwcU4H\n-----END CERTIFICATE-----\n";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIN65IbpQecYopYpvvNLYzn0Y/8NEryyLo34sIoYje5WL\n-----END PRIVATE KEY-----\n";
const KEY_DER_HEX: &str = "302e020100300506032b657004220420deb921ba5079c628a58a6fbcd2d8ce7d18ffc344af2c8ba37e2c2286237b958b";

fn hex_decode(input: &str) -> Vec<u8> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn test_identity() -> Arc<EnrolledIdentity> {
    let signing_key = private_key_from_pem(KEY_PEM).unwrap();
    let der = hex_decode(KEY_DER_HEX);
    let certificate = NodeCertificate::from_pem(LEAF_PEM, &der).unwrap();
    Arc::new(EnrolledIdentity::new(
        NODE_ID,
        signing_key,
        certificate,
        CA_PEM.to_string(),
        Vec::new(),
    ))
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relvo-w101-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn wait_until<F: Fn() -> bool>(what: &str, predicate: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !predicate() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// ---------------------------------------------------------------------
// Framing / crypto anchors

#[test]
fn sha1_and_accept_key_rfc_vectors() {
    assert_eq!(
        hex_encode(&sha1_digest(b"")),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        hex_encode(&sha1_digest(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    // RFC 6455 section 1.3 example.
    assert_eq!(
        accept_key_for("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn masked_frame_golden_bytes() {
    // RFC 6455 section 5.7 masked "Hello" (binary variant: 0x82).
    let frame = encode_frame_masked(0x2, b"Hello", Some([0x37, 0xfa, 0x21, 0x3d]));
    assert_eq!(
        frame,
        vec![
            0x82, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
        ]
    );
}

#[test]
fn spki_pin_parse_and_verify_against_fixture() {
    let der = hex_decode(FIXTURE_CERT_DER_HEX);
    let pin: [u8; 32] = parse_spki_pin(FIXTURE_PIN_HEX).unwrap();
    verify_spki_pin(&der, &pin).unwrap();
    assert!(verify_spki_pin(&der, &[0_u8; 32]).is_err());
    assert!(parse_spki_pin(&FIXTURE_PIN_HEX.to_uppercase()).is_err());
    assert!(parse_spki_pin("abcd").is_err());
}

#[derive(Debug)]
struct OkVerifier;

impl ServerCertVerifier for OkVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[test]
fn pinned_verifier_accepts_matching_pin_and_rejects_wrong_pin() {
    let der = hex_decode(FIXTURE_CERT_DER_HEX);
    let cert = CertificateDer::from(der.clone());
    let server_name = ServerName::IpAddress(IpAddr::from([127, 0, 0, 1]).into());
    let now = rustls::pki_types::UnixTime::now();
    let good = PinnedServerCertVerifier::new(
        Arc::new(OkVerifier),
        vec![parse_spki_pin(FIXTURE_PIN_HEX).unwrap()],
    );
    good.verify_server_cert(&cert, &[], &server_name, &[], now)
        .unwrap();
    let bad = PinnedServerCertVerifier::new(Arc::new(OkVerifier), vec![[7_u8; 32]]);
    assert!(
        bad.verify_server_cert(&cert, &[], &server_name, &[], now)
            .is_err()
    );
    let open = PinnedServerCertVerifier::new(Arc::new(OkVerifier), Vec::new());
    open.verify_server_cert(&cert, &[], &server_name, &[], now)
        .unwrap();
}

// ---------------------------------------------------------------------
// Pure decision helpers

#[test]
fn resume_decision_and_backoff_bounds() {
    let local = ResumeState {
        cluster_epoch: EPOCH.into(),
        config_version: 3,
        snapshot_hash: vec![9_u8; 32],
        crl_version: 2,
    };
    let matching = UpToDate {
        config_version: 3,
        crl_version: 2,
    };
    let stale = UpToDate {
        config_version: 4,
        crl_version: 2,
    };
    assert_eq!(
        decide_up_to_date(&local, &matching),
        relvo_agent::conn::ResumeDecision::UpToDate
    );
    assert_eq!(
        decide_up_to_date(&local, &stale),
        relvo_agent::conn::ResumeDecision::Mismatch
    );

    let backoff = Backoff::default();
    assert_eq!(backoff.delay(0, 0.0), Duration::ZERO);
    assert_eq!(backoff.delay(0, 1.0), Duration::from_secs(1));
    assert_eq!(backoff.delay(10, 1.0), Duration::from_secs(60));
    assert_eq!(backoff.delay(10, 0.5), Duration::from_secs(30));
    assert_eq!(backoff.delay(10_000, 1.0), Duration::from_secs(60));
    for attempt in 0..40_u32 {
        for frac in [0.0, 0.25, 1.0, 2.0, f64::NAN] {
            assert!(backoff.delay(attempt, frac) <= Duration::from_secs(60));
        }
    }
}

fn signed_endpoints_update(
    panel_key: &SigningKey,
    endpoints: Vec<String>,
    pins: Vec<String>,
    issued_at_unix: i64,
    corrupt: bool,
) -> EndpointsUpdate {
    signed_endpoints_update_epoch(panel_key, endpoints, pins, issued_at_unix, corrupt, EPOCH)
}

fn signed_endpoints_update_epoch(
    panel_key: &SigningKey,
    endpoints: Vec<String>,
    pins: Vec<String>,
    issued_at_unix: i64,
    corrupt: bool,
    epoch: &str,
) -> EndpointsUpdate {
    let mut update = EndpointsUpdate {
        agent_endpoints: endpoints,
        panel_spki_pins: pins,
        epoch: 7,
        cluster_epoch: epoch.to_string(),
        panel_signature: Vec::new(),
        issued_at_unix,
    };
    let mut signature = sign(panel_key, &endpoints_sign_input(&update));
    if corrupt {
        signature[0] ^= 1;
    }
    update.panel_signature = signature.to_vec();
    update
}

fn endpoints_state() -> EndpointsState {
    EndpointsState {
        endpoints: Vec::new(),
        pins: Vec::new(),
        pins_hex: Vec::new(),
        panel_key: None,
        cluster_epoch: EPOCH.to_string(),
        last_epoch: 0,
        epoch_state_path: None,
    }
}

fn with_numeric_epoch(update: &mut EndpointsUpdate, panel_key: &SigningKey, epoch: u64) {
    update.epoch = epoch;
    update.panel_signature = sign(panel_key, &endpoints_sign_input(update)).to_vec();
}
#[test]
fn endpoints_update_verification_fail_closed_cases() {
    let panel = generate_keypair().unwrap();
    let public = panel.verifying_key();
    let now = now_unix();
    let pins = vec![FIXTURE_PIN_HEX.to_string()];
    let good = signed_endpoints_update(
        &panel,
        vec!["wss://panel.example:443".into()],
        pins.clone(),
        now,
        false,
    );
    let mut state = endpoints_state();
    let verified = verify_endpoints_update(&good, &public, EPOCH, now, &mut state).unwrap();
    assert_eq!(verified.epoch, 7);
    assert_eq!(state.last_epoch, 7);
    assert_eq!(
        verified.endpoints,
        vec!["wss://panel.example:443".to_string()]
    );

    for endpoints in [
        Vec::new(),
        vec!["wss://panel.example:443".into(); relvo_proto::MAX_CONTROL_ENDPOINTS + 1],
    ] {
        let invalid = signed_endpoints_update(&panel, endpoints, pins.clone(), now, false);
        let mut unchanged = endpoints_state();
        assert!(verify_endpoints_update(&invalid, &public, EPOCH, now, &mut unchanged).is_err());
        assert_eq!(unchanged.last_epoch, 0);
    }

    // Corrupted signature.
    let bad_sig = signed_endpoints_update(
        &panel,
        vec!["wss://panel.example:443".into()],
        pins.clone(),
        now,
        true,
    );
    assert!(
        verify_endpoints_update(&bad_sig, &public, EPOCH, now, &mut endpoints_state()).is_err()
    );
    // Stale (outside +-300s).
    let replayed = signed_endpoints_update(
        &panel,
        vec!["wss://panel.example:443".into()],
        pins.clone(),
        now - 1000,
        false,
    );
    assert!(
        verify_endpoints_update(&replayed, &public, EPOCH, now, &mut endpoints_state()).is_err()
    );
    // Uppercase pin rejects the whole update even with valid signature.
    let bad_pin = signed_endpoints_update(
        &panel,
        vec!["wss://panel.example:443".into()],
        vec![FIXTURE_PIN_HEX.to_uppercase()],
        now,
        false,
    );
    assert!(
        verify_endpoints_update(&bad_pin, &public, EPOCH, now, &mut endpoints_state()).is_err()
    );
    // Plaintext endpoint rejects.
    let bad_ep = signed_endpoints_update(
        &panel,
        vec!["http://panel.example:443".into()],
        pins.clone(),
        now,
        false,
    );
    assert!(verify_endpoints_update(&bad_ep, &public, EPOCH, now, &mut endpoints_state()).is_err());
    // Empty epoch rejects.
    let no_epoch = signed_endpoints_update_epoch(
        &panel,
        vec!["wss://panel.example:443".into()],
        pins,
        now,
        false,
        "",
    );
    assert!(
        verify_endpoints_update(&no_epoch, &public, EPOCH, now, &mut endpoints_state()).is_err()
    );
    // Validly signed but from a previous epoch: whole-update reject.
    let old_epoch = signed_endpoints_update_epoch(
        &panel,
        vec!["wss://panel.example:443".into()],
        vec![FIXTURE_PIN_HEX.to_string()],
        now,
        false,
        "epoch-0",
    );
    assert!(
        verify_endpoints_update(&old_epoch, &public, EPOCH, now, &mut endpoints_state()).is_err()
    );
}

#[test]
fn endpoints_update_stale_numeric_epoch_replay_rejected_and_persisted() {
    let panel = generate_keypair().unwrap();
    let public = panel.verifying_key();
    let now = now_unix();
    let pins = vec![FIXTURE_PIN_HEX.to_string()];
    let mut update = signed_endpoints_update(
        &panel,
        vec!["wss://panel.example:443".into()],
        pins,
        now,
        false,
    );
    with_numeric_epoch(&mut update, &panel, 7);
    let dir = temp_dir();
    let epoch_path = dir.join("endpoints-epoch.txt");
    let mut state = endpoints_state();
    state.set_epoch_state_path(epoch_path.clone()).unwrap();
    // Equal-epoch replay is rejected (epoch must strictly advance).
    let verified = verify_endpoints_update(&update, &public, EPOCH, now, &mut state).unwrap();
    assert_eq!(verified.epoch, 7);
    assert_eq!(load_last_epoch(&epoch_path).unwrap(), 7);
    assert!(verify_endpoints_update(&update, &public, EPOCH, now, &mut state).is_err());
    // A newer epoch advances and persists.
    with_numeric_epoch(&mut update, &panel, 8);
    verify_endpoints_update(&update, &public, EPOCH, now, &mut state).unwrap();
    assert_eq!(load_last_epoch(&epoch_path).unwrap(), 8);
    // Restart: a fresh state reloads the persisted epoch and still
    // rejects the replayed epoch-8 update.
    let mut restarted = endpoints_state();
    restarted.set_epoch_state_path(epoch_path.clone()).unwrap();
    assert_eq!(restarted.last_epoch, 8);
    assert!(verify_endpoints_update(&update, &public, EPOCH, now, &mut restarted).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// Config validation

#[test]
fn config_validation_rejects_bad_inputs_and_redacts_password() {
    let valid = r#"
agent_endpoints = ["wss://panel.example:443", "wss://backup.example:8443/control"]
panel_spki_pins = ["d2da41508e7adcbe1bf10d85441927b43beec12b8828ea1329abd51883441f9d"]
max_offline_secs = 3600
[enroll]
base_url = "https://panel.example:8443"
[identity]
state_dir = "state"
[control_proxy]
kind = "socks5"
host = "127.0.0.1"
port = 1080
username = "operator"
password = "hunter2-secret"
"#;
    let config = AgentConfig::from_toml_str(valid).unwrap();
    let debug = format!("{:?}", config.control_proxy.as_ref().unwrap());
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("hunter2-secret"));
    assert_eq!(config.agent_endpoints.len(), 2);

    for enabled in [true, false] {
        let obsolete = format!("allow_plaintext_raw = {enabled}\n{valid}");
        assert!(AgentConfig::from_toml_str(&obsolete).is_err());
    }
    // Unknown field.
    assert!(AgentConfig::from_toml_str(&format!("{valid}\nbogus_field = 1\n")).is_err());
    // Plaintext endpoint.
    assert!(
        AgentConfig::from_toml_str(
            "agent_endpoints = [\"http://panel.example:443\"]\n[identity]\nstate_dir = \"s\"\n"
        )
        .is_err()
    );
    // Uppercase pin.
    assert!(AgentConfig::from_toml_str(
        "panel_spki_pins = [\"646C0B795447BC3092CBA34473215F0FE8D3FE60162B14842903D869B29C50E3\"]\n[identity]\nstate_dir = \"s\"\n"
    )
    .is_err());
    // Short pin.
    assert!(
        AgentConfig::from_toml_str("panel_spki_pins = [\"abcd\"]\n[identity]\nstate_dir = \"s\"\n")
            .is_err()
    );
    // HTTP enroll origin rejected at config layer.
    assert!(
        AgentConfig::from_toml_str(
            "[enroll]\nbase_url = \"http://panel.example\"\n[identity]\nstate_dir = \"s\"\n"
        )
        .is_err()
    );
    // Password without username rejected.
    assert!(AgentConfig::from_toml_str(
        "[identity]\nstate_dir = \"s\"\n[control_proxy]\nkind = \"http\"\nhost = \"127.0.0.1\"\nport = 8080\npassword = \"x\"\n"
    )
    .is_err());
}

#[test]
fn config_load_is_size_bounded() {
    let dir = temp_dir();
    let path = dir.join("agent.toml");
    let mut text = String::from("[identity]\nstate_dir = \"s\"\n#");
    text.push_str(&"x".repeat(300 * 1024));
    std::fs::write(&path, text).unwrap();
    match AgentConfig::load(&path) {
        Err(relvo_agent::config::ConfigError::TooLarge) => {}
        other => panic!("expected TooLarge, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// Fake panel + client loop harness

type EndpointUpdates = Vec<(Vec<String>, Vec<String>)>;

#[derive(Default)]
struct CollectingHandler {
    envelopes: Arc<Mutex<Vec<ControlEnvelope>>>,
    states: Arc<Mutex<Vec<bool>>>,
    endpoint_updates: Arc<Mutex<EndpointUpdates>>,
}

impl ControlHandler for CollectingHandler {
    fn on_envelope<'a>(
        &'a self,
        envelope: ControlEnvelope,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let envelopes = self.envelopes.clone();
        Box::pin(async move {
            envelopes.lock().unwrap().push(envelope);
        })
    }

    fn on_connection_state<'a>(
        &'a self,
        connected: bool,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let states = self.states.clone();
        Box::pin(async move {
            states.lock().unwrap().push(connected);
        })
    }

    fn on_endpoints_updated<'a>(
        &'a self,
        endpoints: &[String],
        pins_hex: &[String],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let updates = self.endpoint_updates.clone();
        let endpoints = endpoints.to_vec();
        let pins_hex = pins_hex.to_vec();
        Box::pin(async move {
            updates.lock().unwrap().push((endpoints, pins_hex));
        })
    }
}

#[derive(Default)]
struct PanelOutcome {
    auth_verified: Option<bool>,
    resume: Option<ResumeCheck>,
    received: Vec<ControlEnvelope>,
    done: bool,
}

struct PanelScript {
    expected_pubkey: VerifyingKey,
    panel_key: SigningKey,
    skew_secs: i64,
    resend_challenge_after_resume: bool,
    endpoints_update: Option<EndpointsUpdate>,
}

async fn send_env(ws: &mut WsConnection, envelope: &ControlEnvelope) {
    ws.send_message(&envelope.encode_to_vec()).await.unwrap();
}

async fn recv_env(ws: &mut WsConnection) -> Option<ControlEnvelope> {
    match tokio::time::timeout(Duration::from_secs(3), ws.recv_message()).await {
        Ok(Ok(bytes)) => ControlEnvelope::decode(bytes.as_slice()).ok(),
        _ => None,
    }
}

fn envelope(payload: Payload) -> ControlEnvelope {
    make_envelope(payload, "", "", now_unix())
}

async fn run_fake_panel(
    listener: TcpListener,
    script: PanelScript,
    outcome: Arc<Mutex<PanelOutcome>>,
) {
    let Ok((tcp, _)) = listener.accept().await else {
        return;
    };
    run_fake_panel_on_stream(Box::new(tcp), script, outcome).await;
}

#[allow(clippy::too_many_lines, reason = "linear fake-panel script")]
async fn run_fake_panel_on_stream(
    stream: BoxedControlStream,
    script: PanelScript,
    outcome: Arc<Mutex<PanelOutcome>>,
) {
    let Ok(mut ws) = WsConnection::server_handshake(stream, 1 << 20).await else {
        return;
    };
    let nonce = [42_u8; 32];
    let challenge = Challenge {
        nonce: nonce.to_vec(),
        server_unix: now_unix() + script.skew_secs,
        cluster_epoch: EPOCH.into(),
    };
    send_env(&mut ws, &envelope(Payload::Challenge(challenge))).await;
    let Some(auth_env) = recv_env(&mut ws).await else {
        return;
    };
    let Payload::AuthResponse(auth) = auth_env
        .payload
        .clone()
        .unwrap_or(Payload::Heartbeat(relvo_proto::v1::Heartbeat::default()))
    else {
        outcome.lock().unwrap().done = true;
        return;
    };
    let cache = NonceCache::new(1024);
    let signature: [u8; 64] = auth.signature.as_slice().try_into().unwrap_or([0_u8; 64]);
    let verified = verify_challenge(
        &script.expected_pubkey,
        NODE_ID.to_string().as_str(),
        &nonce,
        auth.client_unix,
        &auth.cluster_epoch,
        &signature,
        now_unix(),
        &cache,
    )
    .is_ok();
    outcome.lock().unwrap().auth_verified = Some(verified);
    let accepted = verified;
    send_env(
        &mut ws,
        &envelope(Payload::AuthResult(AuthResult {
            accepted,
            reason: String::new(),
            panel_public_key_hex: public_key_to_hex(&script.panel_key.verifying_key()),
            cluster_epoch: EPOCH.into(),
        })),
    )
    .await;
    if !accepted {
        // Drain until the client goes away, then finish.
        let _ = tokio::time::timeout(Duration::from_secs(3), ws.recv_message()).await;
        outcome.lock().unwrap().done = true;
        return;
    }
    let Some(resume_env) = recv_env(&mut ws).await else {
        return;
    };
    if let Some(Payload::ResumeCheck(resume)) = &resume_env.payload {
        outcome.lock().unwrap().resume = Some(resume.clone());
    }
    let version = outcome
        .lock()
        .unwrap()
        .resume
        .as_ref()
        .map_or(3, |r| r.config_version);
    send_env(
        &mut ws,
        &envelope(Payload::UpToDate(UpToDate {
            config_version: version,
            crl_version: 2,
        })),
    )
    .await;
    if script.resend_challenge_after_resume {
        send_env(
            &mut ws,
            &envelope(Payload::Challenge(Challenge {
                nonce: nonce.to_vec(),
                server_unix: now_unix(),
                cluster_epoch: EPOCH.into(),
            })),
        )
        .await;
    }
    if let Some(update) = &script.endpoints_update {
        send_env(&mut ws, &envelope(Payload::EndpointsUpdate(update.clone()))).await;
    }
    while let Ok(Ok(bytes)) = tokio::time::timeout(Duration::from_secs(4), ws.recv_message()).await
    {
        if let Ok(env) = ControlEnvelope::decode(bytes.as_slice()) {
            outcome.lock().unwrap().received.push(env);
        }
    }
    outcome.lock().unwrap().done = true;
}

async fn spawn_panel(
    script: PanelScript,
) -> (
    std::net::SocketAddr,
    Arc<Mutex<PanelOutcome>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let outcome = Arc::new(Mutex::new(PanelOutcome::default()));
    let handle = tokio::spawn(run_fake_panel(listener, script, outcome.clone()));
    (addr, outcome, handle)
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "linear happy-path script")]
async fn happy_auth_resume_and_diag_passthrough() {
    let identity = test_identity();
    let panel_key = generate_keypair().unwrap();
    let (addr, outcome, panel_handle) = spawn_panel(PanelScript {
        expected_pubkey: identity.signing_key.verifying_key(),
        panel_key,
        skew_secs: 0,
        resend_challenge_after_resume: false,
        endpoints_update: None,
    })
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("ws://{addr}")).unwrap()],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());

    wait_until("auth verified and resume sent", || {
        let o = outcome.lock().unwrap();
        o.auth_verified == Some(true) && o.resume.is_some()
    })
    .await;
    {
        let o = outcome.lock().unwrap();
        let resume = o.resume.as_ref().unwrap();
        assert_eq!(resume.cluster_epoch, EPOCH);
        assert_eq!(resume.config_version, 3);
        assert_eq!(resume.snapshot_hash, vec![9_u8; 32]);
        assert_eq!(resume.crl_version, 2);
    }
    wait_until("handler saw UpToDate", || {
        handler
            .envelopes
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e.payload, Some(Payload::UpToDate(_))))
    })
    .await;

    // Diag-style reply through the sender: correlation passthrough.
    let request = ControlEnvelope {
        msg_id: "req-1".into(),
        correlation_id: "corr-1".into(),
        ..Default::default()
    };
    let reply = reply_envelope(
        &request,
        Payload::DiagProgressEvent(DiagProgressEvent {
            task_id: "t-1".into(),
            ..Default::default()
        }),
        now_unix(),
    );
    assert!(link.sender().try_send(reply).unwrap());
    wait_until("panel received diag reply", || {
        outcome
            .lock()
            .unwrap()
            .received
            .iter()
            .any(|e| matches!(e.payload, Some(Payload::DiagProgressEvent(_))))
    })
    .await;
    {
        let o = outcome.lock().unwrap();
        let diag = o
            .received
            .iter()
            .find(|e| matches!(e.payload, Some(Payload::DiagProgressEvent(_))))
            .unwrap();
        assert_eq!(diag.correlation_id, "corr-1");
        assert_eq!(diag.reply_to, "req-1");
        assert!(!diag.msg_id.is_empty() && diag.msg_id != "req-1");
    }
    assert!(handler.states.lock().unwrap().contains(&true));

    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
}

#[tokio::test]
async fn failover_skips_dead_first_endpoint() {
    // Reserve then release a port so the first endpoint refuses.
    let dead_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    };
    let identity = test_identity();
    let (addr, outcome, panel_handle) = spawn_panel(PanelScript {
        expected_pubkey: identity.signing_key.verifying_key(),
        panel_key: generate_keypair().unwrap(),
        skew_secs: 0,
        resend_challenge_after_resume: false,
        endpoints_update: None,
    })
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![
            Endpoint::parse(&format!("ws://127.0.0.1:{dead_port}")).unwrap(),
            Endpoint::parse(&format!("ws://{addr}")).unwrap(),
        ],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());
    wait_until("failover authenticated", || {
        outcome.lock().unwrap().auth_verified == Some(true)
    })
    .await;
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
}

#[tokio::test]
async fn skewed_challenge_timestamp_is_rejected_by_panel_verification() {
    let identity = test_identity();
    let (addr, outcome, panel_handle) = spawn_panel(PanelScript {
        expected_pubkey: identity.signing_key.verifying_key(),
        panel_key: generate_keypair().unwrap(),
        skew_secs: -600,
        resend_challenge_after_resume: false,
        endpoints_update: None,
    })
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("ws://{addr}")).unwrap()],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());
    wait_until("panel rejected skewed auth", || {
        outcome.lock().unwrap().auth_verified == Some(false)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(outcome.lock().unwrap().resume.is_none());
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
}

#[tokio::test]
async fn wrong_signing_key_is_rejected() {
    let identity = test_identity();
    let other = generate_keypair().unwrap();
    let (addr, outcome, panel_handle) = spawn_panel(PanelScript {
        expected_pubkey: other.verifying_key(),
        panel_key: generate_keypair().unwrap(),
        skew_secs: 0,
        resend_challenge_after_resume: false,
        endpoints_update: None,
    })
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("ws://{addr}")).unwrap()],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());
    wait_until("panel rejected wrong key", || {
        outcome.lock().unwrap().auth_verified == Some(false)
    })
    .await;
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
}

#[tokio::test]
async fn resent_challenge_closes_session() {
    let identity = test_identity();
    let (addr, _outcome, panel_handle) = spawn_panel(PanelScript {
        expected_pubkey: identity.signing_key.verifying_key(),
        panel_key: generate_keypair().unwrap(),
        skew_secs: 0,
        resend_challenge_after_resume: true,
        endpoints_update: None,
    })
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("ws://{addr}")).unwrap()],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());
    // Connected (true) must be followed by a disconnect (false)
    // once the resent challenge arrives in Steady.
    wait_until("session dropped after resent challenge", || {
        let states = handler.states.lock().unwrap();
        states.contains(&true)
            && states
                .iter()
                .rposition(|s| *s)
                .is_some_and(|last_true| states[last_true + 1..].contains(&false))
    })
    .await;
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
}

async fn endpoints_update_scenario(
    corrupt: bool,
) -> (Vec<String>, Vec<(Vec<String>, Vec<String>)>) {
    let identity = test_identity();
    let panel_key = generate_keypair().unwrap();
    let new_endpoints = vec!["wss://rotated.example:443".to_string()];
    let update = signed_endpoints_update(
        &panel_key,
        new_endpoints.clone(),
        vec![FIXTURE_PIN_HEX.to_string()],
        now_unix(),
        corrupt,
    );
    let (addr, _outcome, panel_handle) = spawn_panel(PanelScript {
        expected_pubkey: identity.signing_key.verifying_key(),
        panel_key,
        skew_secs: 0,
        resend_challenge_after_resume: false,
        endpoints_update: Some(update),
    })
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("ws://{addr}")).unwrap()],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());
    wait_until("handler saw UpToDate", || {
        handler
            .envelopes
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e.payload, Some(Payload::UpToDate(_))))
    })
    .await;
    // Give the update a moment to (not) apply.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let endpoints = link.current_endpoints().await;
    let updates = handler.endpoint_updates.lock().unwrap().clone();
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
    (endpoints, updates)
}

#[tokio::test]
async fn valid_endpoints_update_rotates_atomically() {
    let (endpoints, updates) = endpoints_update_scenario(false).await;
    assert_eq!(endpoints, vec!["wss://rotated.example:443".to_string()]);
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].0, vec!["wss://rotated.example:443".to_string()]);
    assert_eq!(updates[0].1, vec![FIXTURE_PIN_HEX.to_string()]);
}

#[tokio::test]
async fn bad_signature_endpoints_update_is_ignored() {
    let (endpoints, updates) = endpoints_update_scenario(true).await;
    assert!(endpoints.iter().all(|e| e.starts_with("ws://127.0.0.1:")));
    assert_eq!(updates.len(), 0);
}

#[tokio::test]
async fn auth_result_with_unpinned_panel_key_is_rejected() {
    // Pinned panel key differs from the key the fake panel presents
    // in AuthResult: adoption must fail the connection step, so the
    // panel never receives a ResumeCheck.
    let identity = test_identity();
    let pinned = generate_keypair().unwrap();
    let (addr, outcome, panel_handle) = spawn_panel(PanelScript {
        expected_pubkey: identity.signing_key.verifying_key(),
        panel_key: generate_keypair().unwrap(),
        skew_secs: 0,
        resend_challenge_after_resume: false,
        endpoints_update: None,
    })
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("ws://{addr}")).unwrap()],
        Vec::new(),
        Vec::new(),
        Some(pinned.verifying_key()),
        EPOCH.into(),
    ));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());
    wait_until("fake panel finished (no ResumeCheck)", || {
        panel_handle.is_finished()
    })
    .await;
    {
        let outcome = outcome.lock().unwrap();
        assert_eq!(outcome.auth_verified, Some(true));
        assert!(outcome.resume.is_none());
    }
    assert!(
        !handler
            .envelopes
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e.payload, Some(Payload::UpToDate(_))))
    );
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "linear wire-CRL loopback scenario")]
async fn wire_crl_update_is_applied_not_forwarded_to_generic_handler() {
    // The connection loop must apply a signed CrlUpdate revoking
    // the leaf to the target's verifier. The generic collecting
    // handler must never receive that update.
    let identity = test_identity();
    let panel_key = generate_keypair().unwrap();
    let now = std::time::SystemTime::now().into();
    let root = RootCa::generate("relvo-crl-test-ca", now).unwrap();
    let leaf = root.issue_node(*NODE_ID.as_bytes(), &[], &[], now).unwrap();
    let leaf_serial = certificate_serial_hex(leaf.certificate_der().as_ref()).unwrap();
    let verifier = Arc::new(CrlVerifier::new(panel_key.verifying_key()));
    let target_verifier = verifier.clone();
    let issued = now_unix();
    let crl_update = CrlUpdate {
        crl_version: 1,
        revoked_serial_hex: vec![leaf_serial.clone()],
        panel_signature: sign(
            &panel_key,
            &wire_crl_payload(EPOCH, 1, issued, &[leaf_serial]),
        )
        .to_vec(),
        issued_at_unix: issued,
        cluster_epoch: EPOCH.to_string(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node_pubkey = identity.signing_key.verifying_key();
    let panel_pubkey = panel_key.verifying_key();
    let panel_task = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut ws) = WsConnection::server_handshake(Box::new(tcp), 1 << 20).await else {
            return;
        };
        let nonce = [77_u8; 32];
        send_env(
            &mut ws,
            &envelope(Payload::Challenge(Challenge {
                nonce: nonce.to_vec(),
                server_unix: now_unix(),
                cluster_epoch: EPOCH.into(),
            })),
        )
        .await;
        let Some(auth_env) = recv_env(&mut ws).await else {
            return;
        };
        let Payload::AuthResponse(auth) = auth_env
            .payload
            .clone()
            .unwrap_or(Payload::Heartbeat(relvo_proto::v1::Heartbeat::default()))
        else {
            return;
        };
        let cache = NonceCache::new(64);
        let signature: [u8; 64] = auth.signature.as_slice().try_into().unwrap_or([0_u8; 64]);
        if verify_challenge(
            &node_pubkey,
            NODE_ID.to_string().as_str(),
            &nonce,
            auth.client_unix,
            &auth.cluster_epoch,
            &signature,
            now_unix(),
            &cache,
        )
        .is_err()
        {
            return;
        }
        send_env(
            &mut ws,
            &envelope(Payload::AuthResult(AuthResult {
                accepted: true,
                reason: String::new(),
                panel_public_key_hex: public_key_to_hex(&panel_pubkey),
                cluster_epoch: EPOCH.into(),
            })),
        )
        .await;
        let Some(_resume) = recv_env(&mut ws).await else {
            return;
        };
        send_env(
            &mut ws,
            &envelope(Payload::UpToDate(UpToDate {
                config_version: 3,
                crl_version: 1,
            })),
        )
        .await;
        send_env(&mut ws, &envelope(Payload::CrlUpdate(crl_update))).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), ws.recv_message()).await;
    });
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 1,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("ws://{addr}")).unwrap()],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ));
    control.set_crl_target(Arc::new(CrlApplyTarget::new(target_verifier)));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());
    wait_until("handler saw UpToDate", || {
        handler
            .envelopes
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e.payload, Some(Payload::UpToDate(_))))
    })
    .await;
    // The CrlUpdate trails UpToDate; give the loop a moment to apply it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(matches!(
        verifier.check_certificate_at(leaf.certificate_der().as_ref(), now_unix()),
        Err(relvo_crypto::CryptoError::CertificateRevoked(_))
    ));
    assert!(
        !handler
            .envelopes
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e.payload, Some(Payload::CrlUpdate(_))))
    );
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_task.abort();
}

// ---------------------------------------------------------------------
// Proxy dialing (loopback fakes)

#[tokio::test]
async fn direct_control_stream_does_not_coalesce_lifecycle_reports() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TcpControlDialer::direct()
        .dial_tcp("127.0.0.1", listener.local_addr().unwrap().port())
        .await
        .unwrap();
    assert!(stream.nodelay().unwrap());
}

#[tokio::test]
async fn http_connect_tunnel_passes_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let mut request = Vec::new();
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&request);
        assert!(text.starts_with("CONNECT 127.0.0.1:"), "{text}");
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        let mut echo = [0_u8; 4];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        stream.write_all(b"pong").await.unwrap();
    });
    let dialer = TcpControlDialer::via_proxy(
        Arc::new(ControlProxyConfig {
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: proxy_addr.port(),
            username: None,
            password: None,
        }),
        Duration::from_secs(5),
    );
    let mut stream = dialer.dial_tcp("127.0.0.1", 443).await.unwrap();
    assert!(stream.nodelay().unwrap());
    stream.write_all(b"ping").await.unwrap();
    let mut pong = [0_u8; 4];
    stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
    let _ = tokio::time::timeout(Duration::from_secs(2), proxy).await;
}

#[tokio::test]
async fn socks5_tunnel_passes_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0_u8; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).await.unwrap();
        let mut head = [0_u8; 4];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 5);
        assert_eq!(head[1], 1); // CONNECT
        assert_eq!(head[3], 1); // IPv4 atyp for 127.0.0.1
        let mut rest = [0_u8; 6];
        stream.read_exact(&mut rest).await.unwrap();
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let mut b = [0_u8; 2];
        stream.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hi");
        stream.write_all(b"yo").await.unwrap();
    });
    let dialer = TcpControlDialer::via_proxy(
        Arc::new(ControlProxyConfig {
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: proxy_addr.port(),
            username: None,
            password: None,
        }),
        Duration::from_secs(5),
    );
    let mut stream = dialer.dial_tcp("127.0.0.1", 443).await.unwrap();
    assert!(stream.nodelay().unwrap());
    stream.write_all(b"hi").await.unwrap();
    let mut reply = [0_u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"yo");
    let _ = tokio::time::timeout(Duration::from_secs(2), proxy).await;
}

// ---------------------------------------------------------------------
// Enroll over a loopback HTTP fake

fn enroll_config() -> AgentConfig {
    AgentConfig {
        agent_endpoints: Vec::new(),
        panel_spki_pins: Vec::new(),
        panel_public_key_hex: None,
        enroll: Some(EnrollConfig {
            base_url: "https://panel.invalid".into(),
        }),
        identity: IdentityConfig {
            state_dir: PathBuf::from("state"),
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
        agent_version: None,
    }
}

fn enroll_data() -> serde_json::Value {
    serde_json::json!({
        "node_id": NODE_ID.to_string(),
        "cert_pem": LEAF_PEM,
        "ca_bundle_pem": CA_PEM,
        "agent_endpoints": ["wss://panel.example:8443/agent-ws"],
        "expires_at": null
    })
}

async fn run_enroll_server(
    listener: TcpListener,
    body_value: serde_json::Value,
    captured: Arc<Mutex<Option<String>>>,
) {
    let Ok((mut stream, _)) = listener.accept().await else {
        return;
    };
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0_u8; 4096];
    let content_length = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&raw[..pos]).to_string();
            let len: usize = headers
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse().ok())
                .unwrap_or(0);
            if raw.len() >= pos + 4 + len {
                break len;
            }
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
        }
    };
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let body =
        String::from_utf8_lossy(&raw[header_end + 4..header_end + 4 + content_length]).into_owned();
    *captured.lock().unwrap() = Some(body);
    let payload = serde_json::to_string(&body_value).unwrap();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

#[tokio::test]
async fn enroll_persists_identity_with_0600_perms() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        #[expect(
            deprecated,
            reason = "Relvo selects the ring provider (same as agent main.rs)"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    for response in [
        serde_json::json!({ "data": enroll_data() }),
        serde_json::json!({ "data": enroll_data(), "request_id": "req-9" }),
    ] {
        let dir = temp_dir();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let server = tokio::spawn(run_enroll_server(listener, response, captured.clone()));
        let mut config = enroll_config();
        config.agent_endpoints = vec!["wss://panel.example:443/agent-ws".into()];
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let token = Zeroizing::new("one-time-token-xyz".to_string());
        let identity = enroll_with_client_keypair(
            &client,
            &format!("http://{addr}"),
            token,
            &config,
            &dir,
            private_key_from_pem(KEY_PEM).unwrap(),
        )
        .await
        .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        assert_eq!(identity.node_id, NODE_ID);
        assert_eq!(
            identity.agent_endpoints,
            vec!["wss://panel.example:8443/agent-ws".to_string()]
        );
        let body = captured.lock().unwrap().clone().unwrap();
        assert!(body.contains("one-time-token-xyz"));
        assert!(body.contains("ed25519_pubkey"));
        assert!(body.contains("BEGIN CERTIFICATE REQUEST"));
        // Redaction: request Debug never carries the token.
        let rendered = format!("{identity:?}");
        assert!(!rendered.contains("one-time-token-xyz"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["node.key.pem", "node.cert.pem", "ca.pem", "node_id.txt"] {
                let path = dir.join("state").join(name);
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{name} mode {mode:o}");
            }
        }
        // Reload from disk.
        // The fallback was local to the CLI. A service restart uses the
        // panel's separate control port stored with the identity.
        let loaded = load_identity(&enroll_config(), &dir).unwrap();
        assert_eq!(loaded.agent_endpoints, identity.agent_endpoints);
        assert_eq!(loaded.node_id, NODE_ID);
        assert_eq!(
            loaded.signing_key.verifying_key(),
            identity.signing_key.verifying_key()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn enroll_rejects_bare_and_ambiguous_responses_before_persisting() {
    #[expect(deprecated, reason = "ring provider (same as agent main.rs)")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut mixed = enroll_data();
    mixed["data"] = enroll_data();
    let mut extra = enroll_data();
    extra["unrecognized"] = serde_json::json!(true);
    for response in [enroll_data(), mixed, serde_json::json!({ "data": extra })] {
        let dir = temp_dir();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(run_enroll_server(listener, response, Arc::default()));
        let result = enroll_with_client_keypair(
            &client,
            &format!("http://{addr}"),
            Zeroizing::new("tok-invalid-envelope".into()),
            &enroll_config(),
            &dir,
            private_key_from_pem(KEY_PEM).unwrap(),
        )
        .await;
        assert!(matches!(result, Err(EnrollError::InvalidResponse)));
        server.await.unwrap();
        assert!(!dir.join("state").exists());
        std::fs::remove_dir(dir).unwrap();
    }
}

#[test]
fn enroll_secret_debug_redacts() {
    let secret = relvo_agent::enroll::SecretString::new("super-secret-token");
    let rendered = format!("{secret:?}");
    assert!(!rendered.contains("super-secret-token"));
    assert!(rendered.contains("[REDACTED]"));
}

#[tokio::test]
async fn enroll_client_with_spki_pins_speaks_tls_and_fails_closed() {
    // Provider install mirrors `enroll_persists_identity_with_0600_perms`.
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        #[expect(
            deprecated,
            reason = "Relvo selects the ring provider (same as agent main.rs)"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    let dir = temp_dir();
    let mut config = enroll_config();
    config.panel_spki_pins = vec!["00".repeat(32)];
    // Construction must succeed: pinned config over system roots.
    let client = enroll_client(&config).expect("pinned enroll client builds");
    // A plain-HTTP peer would answer 200 here; the pinned client
    // must instead open TLS (record byte 0x16) and fail closed
    // when the peer drops the handshake.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let first_bytes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&first_bytes);
    let server = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 64];
        if let Ok(n) = stream.read(&mut buf).await {
            *captured.lock().unwrap() = buf[..n].to_vec();
        }
        // Drop the stream: handshake can never complete.
    });
    let token = Zeroizing::new("one-time-token-xyz".to_string());
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        enroll_with_client_keypair(
            &client,
            &format!("https://{addr}"),
            token,
            &config,
            &dir,
            private_key_from_pem(KEY_PEM).unwrap(),
        ),
    )
    .await
    .expect("enroll attempt must settle, not hang");
    assert!(result.is_err(), "dropped TLS handshake must fail enroll");
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    let bytes = first_bytes.lock().unwrap().clone();
    assert_eq!(
        bytes.first(),
        Some(&0x16),
        "pinned enroll client must speak TLS, got {bytes:02x?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enroll_client_without_pins_builds_plain() {
    #[expect(deprecated, reason = "use the same ring provider as agent main.rs")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = enroll_config();
    assert!(enroll_client(&config).is_ok());
}

// --- Transport selection, pre-authentication queue, and enrollment ---

#[tokio::test]
async fn wss_endpoint_via_tcp_dialer_is_rejected_not_downgraded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = Endpoint::parse(&format!("wss://{addr}")).unwrap();
    let dialer = TcpControlDialer::direct();
    let result = dialer.dial(&endpoint, &[]).await;
    assert!(
        result.is_err(),
        "plaintext dialer must refuse wss endpoints"
    );
}

#[tokio::test]
async fn pre_auth_queued_envelope_delivered_once_after_steady() {
    let identity = test_identity();
    let (addr, outcome, panel_handle) = spawn_panel(PanelScript {
        expected_pubkey: identity.signing_key.verifying_key(),
        panel_key: generate_keypair().unwrap(),
        skew_secs: 0,
        resend_challenge_after_resume: false,
        endpoints_update: None,
    })
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        identity,
        config,
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("ws://{addr}")).unwrap()],
        Vec::new(),
        Vec::new(),
        None,
        EPOCH.into(),
    ));
    let link = control.link();
    // Queue BEFORE the loop starts (pre-auth): must not be sent
    // until Steady, and must arrive exactly once thereafter.
    let request = ControlEnvelope {
        msg_id: "req-pre".into(),
        correlation_id: "corr-pre".into(),
        ..Default::default()
    };
    let reply = reply_envelope(
        &request,
        Payload::DiagProgressEvent(DiagProgressEvent {
            task_id: "pre-auth".into(),
            ..Default::default()
        }),
        now_unix(),
    );
    assert!(link.sender().try_send(reply).unwrap());
    let handle = tokio::spawn(control.clone().run());
    wait_until("auth verified", || {
        outcome.lock().unwrap().auth_verified == Some(true)
    })
    .await;
    wait_until("queued envelope delivered", || {
        outcome
            .lock()
            .unwrap()
            .received
            .iter()
            .filter(|e| matches!(e.payload, Some(Payload::DiagProgressEvent(_))))
            .count()
            == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    {
        let o = outcome.lock().unwrap();
        let delivered: Vec<_> = o
            .received
            .iter()
            .filter(|e| matches!(e.payload, Some(Payload::DiagProgressEvent(_))))
            .collect();
        assert_eq!(delivered.len(), 1, "exactly once");
        assert_eq!(delivered[0].correlation_id, "corr-pre");
        assert_eq!(delivered[0].reply_to, "req-pre");
        assert!(o.resume.is_some(), "resume preceded queued delivery");
    }
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
}

#[tokio::test]
async fn enroll_mismatched_cert_leaves_existing_identity_untouched() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        #[expect(deprecated, reason = "ring provider (same as agent main.rs)")]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    let dir = temp_dir();
    let config = enroll_config();
    // Pre-existing valid identity on disk (fixture key/cert pair).
    relvo_agent::enroll::persist_identity(
        &config,
        &dir,
        &relvo_agent::enroll::PersistedIdentity {
            node_id: NODE_ID,
            cert_pem: LEAF_PEM.into(),
            ca_bundle_pem: CA_PEM.into(),
            agent_endpoints: vec!["wss://panel.example:443".into()],
            expires_at: None,
        },
        KEY_PEM.as_bytes(),
    )
    .unwrap();
    let state = dir.join("state");
    let before: Vec<u8> = std::fs::read(state.join("node.key.pem")).unwrap();
    let cert_before: Vec<u8> = std::fs::read(state.join("node.cert.pem")).unwrap();
    // Fake panel returns the fixture leaf, but the client generates
    // a fresh keypair whose pubkey does NOT match the leaf SPKI.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let server = tokio::spawn(run_enroll_server(
        listener,
        serde_json::json!({ "data": enroll_data() }),
        captured,
    ));
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let result = enroll_with_client(
        &client,
        &format!("http://{addr}"),
        Zeroizing::new("tok-mismatch".into()),
        &config,
        &dir,
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    assert!(matches!(result, Err(EnrollError::InvalidKey)));
    assert_eq!(std::fs::read(state.join("node.key.pem")).unwrap(), before);
    assert_eq!(
        std::fs::read(state.join("node.cert.pem")).unwrap(),
        cert_before
    );
    let _ = std::fs::remove_dir_all(&dir);
}
// ---------------------------------------------------------------------
// Production dialer interoperability

struct TlsInteropFixture {
    identity: Arc<EnrolledIdentity>,
    policy: Arc<MtlsPeerPolicy>,
    server_config: Arc<rustls::ServerConfig>,
    server_pin: [u8; 32],
}

fn tls_interop_fixture(loopback: IpAddr) -> TlsInteropFixture {
    let now = std::time::SystemTime::now().into();
    let root = RootCa::generate("relvo-dialer-test-ca", now).unwrap();
    let crl_key = generate_keypair().unwrap();
    let crl = Arc::new(CrlVerifier::new(crl_key.verifying_key()));
    crl.update(&CrlSnapshot::sign(&crl_key, 1, now_unix(), &[]).unwrap())
        .unwrap();
    let policy = Arc::new(MtlsPeerPolicy::new(crl));
    let server = root.issue_node([2; 16], &[], &[loopback], now).unwrap();
    let server_pin = spki_sha256(server.certificate_der().as_ref()).unwrap();
    let server_config = Arc::new(
        policy
            .server_config(&root.certificate_pem(), &server)
            .unwrap(),
    );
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
    let identity = Arc::new(EnrolledIdentity::new(
        NODE_ID,
        signing_key,
        certificate,
        root.certificate_pem(),
        Vec::new(),
    ));
    TlsInteropFixture {
        identity,
        policy,
        server_config,
        server_pin,
    }
}

async fn spawn_panel_tls(
    fixture: &TlsInteropFixture,
    script: PanelScript,
) -> (
    std::net::SocketAddr,
    Arc<Mutex<PanelOutcome>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let outcome = Arc::new(Mutex::new(PanelOutcome::default()));
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let panel_outcome = Arc::clone(&outcome);
    let handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(tls) = acceptor.accept(tcp).await else {
            return;
        };
        run_fake_panel_on_stream(Box::new(tls), script, panel_outcome).await;
    });
    (addr, outcome, handle)
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "linear wss interop script")]
async fn wss_production_dialer_full_session_against_handrolled_panel() {
    let fixture = tls_interop_fixture(IpAddr::from([127, 0, 0, 1]));
    let (addr, outcome, panel_handle) = spawn_panel_tls(
        &fixture,
        PanelScript {
            expected_pubkey: fixture.identity.signing_key.verifying_key(),
            panel_key: generate_keypair().unwrap(),
            skew_secs: 0,
            resend_challenge_after_resume: false,
            endpoints_update: None,
        },
    )
    .await;
    let handler = Arc::new(CollectingHandler::default());
    let dialer: Arc<dyn ControlDialer> = Arc::new(WssControlDialer::new(
        Arc::clone(&fixture.policy),
        Arc::clone(&fixture.identity),
        TcpControlDialer::direct(),
    ));
    let config = ConnConfig {
        heartbeat_interval: None,
        outbound_capacity: 16,
        max_frame_bytes: 1 << 20,
        backoff: Backoff {
            base: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        },
        agent_version: "conn-test".into(),
    };
    let control = Arc::new(ControlLoop::with_jitter(
        Arc::clone(&fixture.identity),
        config,
        dialer,
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9_u8; 32],
            crl_version: 2,
        })),
        Arc::new(|| 0.5),
        vec![Endpoint::parse(&format!("wss://{addr}")).unwrap()],
        vec![fixture.server_pin],
        vec![hex_encode(&fixture.server_pin)],
        None,
        EPOCH.into(),
    ));
    let link = control.link();
    let handle = tokio::spawn(control.clone().run());
    wait_until("wss auth verified and resume sent", || {
        let o = outcome.lock().unwrap();
        o.auth_verified == Some(true) && o.resume.is_some()
    })
    .await;
    wait_until("handler saw UpToDate over wss", || {
        handler
            .envelopes
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e.payload, Some(Payload::UpToDate(_))))
    })
    .await;
    let request = ControlEnvelope {
        msg_id: "wss-req-1".into(),
        correlation_id: "wss-corr-1".into(),
        ..Default::default()
    };
    let reply = reply_envelope(
        &request,
        Payload::DiagProgressEvent(DiagProgressEvent {
            task_id: "t-wss".into(),
            ..Default::default()
        }),
        now_unix(),
    );
    assert!(link.sender().try_send(reply).unwrap());
    wait_until("panel received diag reply over wss", || {
        outcome
            .lock()
            .unwrap()
            .received
            .iter()
            .any(|e| matches!(e.payload, Some(Payload::DiagProgressEvent(_))))
    })
    .await;
    link.stop();
    let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
    panel_handle.abort();
}

#[tokio::test]
async fn handrolled_client_talks_to_tungstenite_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let server_received = Arc::clone(&received);
    let server = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut ws) = accept_async(tcp).await else {
            return;
        };
        let challenge = envelope(Payload::Challenge(Challenge {
            nonce: vec![7_u8; 32],
            server_unix: now_unix(),
            cluster_epoch: EPOCH.into(),
        }));
        if ws
            .send(WsMessage::Binary(challenge.encode_to_vec().into()))
            .await
            .is_err()
        {
            return;
        }
        if let Ok(Some(Ok(WsMessage::Binary(bytes)))) =
            tokio::time::timeout(Duration::from_secs(3), ws.next()).await
        {
            *server_received.lock().unwrap() = Some(bytes.to_vec());
        }
    });
    let endpoint = Endpoint::parse(&format!("ws://{addr}")).unwrap();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut client = WsConnection::client_handshake(Box::new(tcp), &endpoint, 1 << 20)
        .await
        .unwrap();
    let bytes = client.recv_message().await.unwrap();
    let decoded = ControlEnvelope::decode(bytes.as_slice()).unwrap();
    match decoded.payload {
        Some(Payload::Challenge(challenge)) => {
            assert_eq!(challenge.nonce, vec![7_u8; 32]);
            assert_eq!(challenge.cluster_epoch, EPOCH);
        }
        other => panic!("expected Challenge, got {other:?}"),
    }
    let reply = envelope(Payload::Heartbeat(relvo_proto::v1::Heartbeat {
        unix_ts: now_unix(),
        config_version: 3,
        crl_version: 2,
        refresh_crl: false,
    }));
    let reply_bytes = reply.encode_to_vec();
    client.send_message(&reply_bytes).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
    let got = received.lock().unwrap().clone();
    assert_eq!(got.as_deref(), Some(reply_bytes.as_slice()));
}

#[tokio::test]
async fn wss_wrong_spki_pin_rejected_at_tls_layer() {
    let fixture = tls_interop_fixture(IpAddr::from([127, 0, 0, 1]));
    let dialer = WssControlDialer::new(
        Arc::clone(&fixture.policy),
        Arc::clone(&fixture.identity),
        TcpControlDialer::direct(),
    );
    let wrong_pin = [0_u8; 32];
    assert_ne!(wrong_pin, fixture.server_pin);
    // Wrong pin: server completes its side of the accept, the
    // client must abort the handshake at certificate verification.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor.accept(tcp).await;
        }
    });
    let endpoint = Endpoint::parse(&format!("wss://{addr}")).unwrap();
    let pins = vec![wrong_pin];
    let result = dialer.dial(&endpoint, &pins).await;
    assert!(
        matches!(result, Err(ProxyDialError::TlsHandshake)),
        "wrong pin must fail the TLS handshake"
    );
    let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
    // Positive control: the correct pin (and chain/name) dials.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let accepted: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
    let server_accepted = Arc::clone(&accepted);
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let ok = acceptor.accept(tcp).await.is_ok();
            *server_accepted.lock().unwrap() = Some(ok);
        }
    });
    let endpoint = Endpoint::parse(&format!("wss://{addr}")).unwrap();
    let pins = vec![fixture.server_pin];
    let stream = dialer.dial(&endpoint, &pins).await.unwrap();
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
    assert_eq!(*accepted.lock().unwrap(), Some(true));
}

#[test]
fn endpoint_parse_strips_ipv6_brackets_and_keeps_ipv4_dns() {
    let ep = Endpoint::parse("wss://[2001:db8::1]/ctl?x=1").unwrap();
    assert_eq!(ep.host, "2001:db8::1");
    assert_eq!(ep.server_name, "2001:db8::1");
    assert_eq!(ep.port, 443);
    assert_eq!(ep.scheme, "wss");
    assert_eq!(ep.path, "/ctl?x=1");
    // Authority consumers re-bracket the stripped literal.
    assert_eq!(format!("[{}]:{}", ep.host, ep.port), "[2001:db8::1]:443");
    let ep6 = Endpoint::parse("ws://[::1]:8080/path").unwrap();
    assert_eq!(ep6.host, "::1");
    assert_eq!(ep6.server_name, "::1");
    assert_eq!(ep6.port, 8080);
    // IPv4 and DNS forms are unchanged.
    let ep4 = Endpoint::parse("wss://127.0.0.1:8443/").unwrap();
    assert_eq!(ep4.host, "127.0.0.1");
    assert_eq!(ep4.server_name, "127.0.0.1");
    assert_eq!(ep4.port, 8443);
    let epd = Endpoint::parse("wss://panel.example").unwrap();
    assert_eq!(epd.host, "panel.example");
    assert_eq!(epd.server_name, "panel.example");
    assert_eq!(epd.port, 443);
}

#[tokio::test]
async fn wss_ipv6_loopback_endpoint_dials_with_pinned_tls() {
    let fixture = tls_interop_fixture(IpAddr::from(std::net::Ipv6Addr::LOCALHOST));
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::clone(&fixture.server_config));
    let accepted: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
    let server_accepted = Arc::clone(&accepted);
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let ok = acceptor.accept(tcp).await.is_ok();
            *server_accepted.lock().unwrap() = Some(ok);
        }
    });
    let endpoint = Endpoint::parse(&format!("wss://{addr}")).unwrap();
    assert_eq!(endpoint.host, "::1");
    assert_eq!(endpoint.server_name, "::1");
    let dialer = WssControlDialer::new(
        Arc::clone(&fixture.policy),
        Arc::clone(&fixture.identity),
        TcpControlDialer::direct(),
    );
    let pins = vec![fixture.server_pin];
    let stream = dialer.dial(&endpoint, &pins).await.unwrap();
    drop(stream);
    let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
    assert_eq!(*accepted.lock().unwrap(), Some(true));
}
