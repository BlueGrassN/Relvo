//! Silent certificate rotation + canonical offline-grace tests
//! (audit-cert): a near-expiry enrolled identity is due, a fake
//! panel `CertRenewResponse` swaps the live certificate through
//! the interior identity cell and persists it (0600 files), bad
//! responses never displace the current cert, and the
//! `max_offline_secs` translation matches the canonical
//! semantics (None → until cert expiry, Some → verbatim).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use relvo_agent::config::{AgentConfig, IdentityConfig};
use relvo_agent::enroll::renew::{apply_response, is_due, renewal_envelope};
use relvo_agent::enroll::{PersistedIdentity, load_identity, persist_identity};
use relvo_crypto::ca::RootCa;
use relvo_crypto::crl::certificate_serial_hex;
use relvo_crypto::ed25519::{generate_keypair, private_key_to_pem};
use relvo_proto::v1::CertRenewResponse;
use relvo_proto::v1::control_envelope::Payload;
use uuid::Uuid;

const NODE_ID: Uuid = Uuid::from_u128(1);

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relvo-cert-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_config(state_dir: PathBuf, max_offline_secs: Option<u64>) -> AgentConfig {
    AgentConfig {
        agent_endpoints: Vec::new(),
        panel_spki_pins: Vec::new(),
        panel_public_key_hex: None,
        enroll: None,
        identity: IdentityConfig {
            state_dir,
            key_file: None,
            cert_file: None,
            ca_file: None,
            node_id_file: None,
            endpoints_file: None,
        },
        control_proxy: None,
        max_offline_secs,
        websockets: relvo_agent::config::WebSockets::default(),
        source_audit: None,
        tunnel_max_connections: relvo_core::tunnel_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        tunnel_listens: Vec::new(),
        agent_version: None,
    }
}

/// Persist a throwaway identity whose cert was issued at
/// `issued_at` (30d lifetime ⇒ expiry = `issued_at` + 30d) and
/// load it back through the production `load_identity` path.
fn near_expiry_identity(issued_at: SystemTime) -> (PathBuf, PathBuf, AgentConfig, RootCa, String) {
    let base = temp_dir("renew");
    let state_dir = base.join("state");
    let config = test_config(state_dir.clone(), None);
    let signing_key = generate_keypair().unwrap();
    let root = RootCa::generate("Relvo Test CA", SystemTime::now().into()).unwrap();
    let issued = root
        .issue_node_for_key(
            *NODE_ID.as_bytes(),
            &[],
            &["127.0.0.1".parse().unwrap()],
            issued_at.into(),
            &signing_key.verifying_key(),
        )
        .unwrap();
    let key_pem = private_key_to_pem(&signing_key).unwrap();
    let persisted = PersistedIdentity {
        node_id: NODE_ID,
        cert_pem: issued.pem(),
        ca_bundle_pem: root.certificate_pem(),
        agent_endpoints: Vec::new(),
        expires_at: None,
    };
    persist_identity(&config, &base, &persisted, key_pem.as_bytes()).unwrap();
    (base, state_dir, config, root, key_pem.as_str().to_owned())
}

fn load(config: &AgentConfig, base: &Path) -> relvo_agent::enroll::EnrolledIdentity {
    load_identity(config, base).unwrap()
}

#[test]
fn silent_renewal_swaps_cert_persists_and_clears_due() {
    let issued_at = SystemTime::now() - Duration::from_hours(48);
    let (base, _state, config, root, _key) = near_expiry_identity(issued_at);
    let identity = load(&config, &base);
    let old_serial = identity.serial_hex();
    assert!(!old_serial.is_empty(), "serial populated at load");
    assert_eq!(
        old_serial,
        certificate_serial_hex(identity.certificate_der().as_ref()).unwrap()
    );
    let expires = identity.expires_at_unix();
    let remaining = expires - now_unix();
    assert!(
        (27 * 86400..29 * 86400).contains(&remaining),
        "fixture expiry ~28d out, got {remaining}"
    );
    assert!(
        is_due(&identity, SystemTime::now()),
        "28d remaining < 29d threshold"
    );

    // Due ⇒ renewal envelope carries the current serial.
    let envelope = renewal_envelope(&identity, SystemTime::now(), now_unix())
        .expect("due identity builds a renewal envelope");
    let Some(Payload::CertRenewRequest(req)) = &envelope.payload else {
        panic!("expected CertRenewRequest payload");
    };
    assert_eq!(req.current_serial_hex, old_serial);
    assert_eq!(req.node_id, NODE_ID.to_string());

    // Fake panel renewal: same key, fresh cert issued now.
    let signing = identity.signing_key.clone();
    let renewed = root
        .issue_node_for_key(
            *NODE_ID.as_bytes(),
            &[],
            &["127.0.0.1".parse().unwrap()],
            SystemTime::now().into(),
            &signing.verifying_key(),
        )
        .unwrap();
    let resp = CertRenewResponse {
        cert_pem: renewed.pem(),
        ca_bundle_pem: root.certificate_pem(),
        expires_at_unix: now_unix() + 30 * 86400,
        ..Default::default()
    };
    apply_response(&identity, &resp, &config, &base).unwrap();

    let new_serial = identity.serial_hex();
    assert_ne!(new_serial, old_serial, "serial rotated");
    assert_eq!(
        new_serial,
        certificate_serial_hex(identity.certificate_der().as_ref()).unwrap(),
        "dialled DER matches new serial"
    );
    let new_remaining = identity.expires_at_unix() - now_unix();
    assert!(
        (29 * 86400..=30 * 86400).contains(&new_remaining),
        "fresh cert ~30d out, got {new_remaining}"
    );
    assert!(!is_due(&identity, SystemTime::now()), "fresh cert not due");
    assert!(
        renewal_envelope(&identity, SystemTime::now(), now_unix()).is_none(),
        "no envelope when not due"
    );
    assert_eq!(
        identity.ca_bundle_pem().as_str(),
        root.certificate_pem(),
        "CA bundle swapped/retained consistently"
    );

    // Persisted: a fresh load from disk sees the renewed cert.
    let reloaded = load(&config, &base);
    assert_eq!(reloaded.serial_hex(), new_serial);
    assert_eq!(reloaded.expires_at_unix(), identity.expires_at_unix());
}

#[test]
fn invalid_renewal_response_retains_current_cert() {
    let issued_at = SystemTime::now() - Duration::from_hours(48);
    let (base, _state, config, root, _key) = near_expiry_identity(issued_at);
    let identity = load(&config, &base);
    let old_serial = identity.serial_hex();
    let old_expires = identity.expires_at_unix();

    // Wrong-node cert: SAN validation must reject before persist/swap.
    let other = root
        .issue_node_for_key(
            [9_u8; 16],
            &[],
            &["127.0.0.1".parse().unwrap()],
            SystemTime::now().into(),
            &identity.signing_key.verifying_key(),
        )
        .unwrap();
    let wrong_node = CertRenewResponse {
        cert_pem: other.pem(),
        ca_bundle_pem: root.certificate_pem(),
        ..Default::default()
    };
    assert!(apply_response(&identity, &wrong_node, &config, &base).is_err());

    // Garbage PEM also rejects cleanly.
    let garbage = CertRenewResponse {
        cert_pem: "not a certificate".to_owned(),
        ca_bundle_pem: root.certificate_pem(),
        ..Default::default()
    };
    assert!(apply_response(&identity, &garbage, &config, &base).is_err());

    assert_eq!(
        identity.serial_hex(),
        old_serial,
        "cert retained on failure"
    );
    assert_eq!(identity.expires_at_unix(), old_expires);
    let reloaded = load(&config, &base);
    assert_eq!(reloaded.serial_hex(), old_serial, "disk cert untouched");
}

#[test]
fn effective_grace_translation_none_until_expiry_some_verbatim() {
    let now = 1_700_000_000_i64;
    let cert_expires = now + 1000;
    let none_config = test_config(PathBuf::from("state"), None);
    assert_eq!(none_config.effective_grace_secs(cert_expires, now), 1000);
    assert_eq!(
        none_config.effective_grace_secs(now - 5, now),
        0,
        "already-expired cert ⇒ no grace"
    );
    let capped = test_config(PathBuf::from("state"), Some(30));
    assert_eq!(capped.effective_grace_secs(cert_expires, now), 30);
    assert_eq!(capped.effective_grace_secs(now - 5, now), 30);
}

#[path = "cert_renew/live.rs"]
mod live;
