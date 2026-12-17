use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use relvo_cli::trust::{TrustConfig, TrustError, poll_crl_once};
use relvo_crypto::ca::{RootCa, node_dns_name, root_store};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex};
use relvo_crypto::ed25519::{SigningKey, generate_keypair, private_key_to_pem, public_key_to_pem};
use relvo_transport::cdn_wss::CdnWssTransportModule;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::{ListenerConfig, TransportFactory, TunnelEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use uuid::Uuid;

const PRIVATE: &str = r#"
[private]
ca = "ca.pem"
certificate = "leaf.pem"
key_der = "key.der"
panel_key = "panel.pem"
crl = "crl.toml"
wss_path = "/"
"#;
const CDN: &str = "[cdn]\nca = 'ca.pem'\nsigning_key = 'signer.pem'";
const CLIENT: Uuid = Uuid::from_u128(1);
const SERVER: Uuid = Uuid::from_u128(2);
const WAIT: Duration = Duration::from_secs(5);

struct Fixture {
    dir: PathBuf,
    ca: RootCa,
    panel: SigningKey,
}

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("relvo-cli-trust-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        Self {
            dir,
            ca: RootCa::generate("CLI trust test CA", SystemTime::now().into()).unwrap(),
            panel: generate_keypair().unwrap(),
        }
    }

    fn provision(&self, node: Uuid) -> (PathBuf, String) {
        let base = self.dir.join(node.to_string());
        fs::create_dir(&base).unwrap();
        let key = generate_keypair().unwrap();
        let leaf = self
            .ca
            .issue_node_for_key(
                *node.as_bytes(),
                &[],
                &[],
                SystemTime::now().into(),
                &key.verifying_key(),
            )
            .unwrap();
        fs::write(base.join("ca.pem"), self.ca.certificate_pem()).unwrap();
        fs::write(base.join("leaf.pem"), leaf.pem()).unwrap();
        fs::write(base.join("key.der"), pkcs8(&key)).unwrap();
        fs::write(
            base.join("panel.pem"),
            public_key_to_pem(&self.panel.verifying_key()).unwrap(),
        )
        .unwrap();
        self.install_crl(&base, &[]);
        (base, certificate_serial_hex(leaf.der()).unwrap())
    }

    fn install_crl(&self, base: &Path, serials: &[String]) {
        self.install_crl_version(base, 7, serials);
    }

    fn install_crl_version(&self, base: &Path, crl_version: u64, serials: &[String]) {
        let issued_at = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .try_into()
            .unwrap();
        let snap = CrlSnapshot::sign(&self.panel, crl_version, issued_at, serials).unwrap();
        fs::write(
            base.join("crl.toml"),
            format!(
                "crl_version = {}\nissued_at = {}\nnext_update = {}\nrevoked_serials = {:?}\nsignature = {:?}\n",
                snap.crl_version, snap.issued_at, snap.next_update, snap.revoked_serials, snap.signature,
            ),
        )
        .unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn pkcs8(key: &SigningKey) -> Vec<u8> {
    // RFC 8410 PrivateKeyInfo for the freshly generated Ed25519 test seed.
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend_from_slice(key.as_bytes());
    der
}

fn build(config: &str, base: &Path, node: Uuid) -> anyhow::Result<TransportRegistry> {
    Ok(relvo_cli::parse_operator_toml::<TrustConfig>(config)?.build(base, node)?)
}

fn listener(scheme: &str) -> ListenerConfig {
    ListenerConfig {
        scheme: scheme.into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    }
}

fn target(scheme: &str, via: SocketAddr) -> TunnelEndpoint {
    TunnelEndpoint {
        scheme: scheme.into(),
        endpoint: format!("{}:443", node_dns_name(*SERVER.as_bytes())),
        via_endpoint: Some(via.to_string()),
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    }
}

#[test]
fn transports_require_explicit_opt_in_and_complete_known_fields() {
    let base = Path::new(".");
    for registry in [
        TrustConfig::default().build(base, CLIENT).unwrap(),
        build("raw = false", base, CLIENT).unwrap(),
    ] {
        for scheme in ["raw", "tls", "wss", "cdn_wss"] {
            assert!(registry.get(scheme).is_none());
        }
    }
    assert!(build("raw = true", base, Uuid::nil()).is_err());
    let raw = build("raw = true", base, CLIENT).unwrap();
    assert!(raw.get("raw").is_some());
    for scheme in ["tls", "wss", "cdn_wss"] {
        assert!(raw.get(scheme).is_none());
    }
    for invalid in [
        "raw = 'true'",
        "extra = 1",
        "[private]",
        "[cdn]",
        &format!("{PRIVATE}\nca_key = 'root-secret'"),
        &format!("{CDN}\nunknown = true"),
    ] {
        assert!(toml::from_str::<TrustConfig>(invalid).is_err());
    }
    let fixture = Fixture::new();
    assert!(build(&format!("raw = true\n{PRIVATE}"), &fixture.dir, CLIENT).is_err());
}

#[test]
fn trust_requires_tables_not_positional_arrays() {
    #[derive(serde::Deserialize)]
    struct Config {
        #[serde(rename = "trust")]
        _trust: TrustConfig,
    }
    let private =
        "{ca='ca', certificate='cert', key_der='key', panel_key='panel', crl='crl', wss_path='/'}";
    let cdn = "{ca='ca', signing_key='signer'}";
    let valid = format!("trust = {{raw=true, private={private}, cdn={cdn}}}");
    assert!(relvo_cli::parse_operator_toml::<Config>(&valid).is_ok());
    let positional = format!("trust = [true, {private}, {cdn}]");
    for text in [
        positional.as_str(),
        "[trust]\ncdn = ['ca.pem', 'signer.pem']",
        "[trust]\nprivate = ['ca', 'cert', 'key', 'panel', 'crl', '/']",
    ] {
        assert!(toml::from_str::<Config>(text).is_err(), "{text}");
    }
    assert!(toml::from_str::<Config>("trust = { raw = true }").is_ok());
}

#[test]
fn malformed_inline_trust_does_not_echo_the_credential_path() {
    let marker = "SENSITIVE-EXAMPLE-PATH";
    let malformed = format!("cdn = {{ ca = 'ca.pem', signing_key = '{marker}', ! }}");
    let error = build(&malformed, Path::new("."), CLIENT).err().unwrap();
    assert!(error.to_string().contains("invalid configuration TOML"));
    assert!(!format!("{error:#}").contains(marker));
    assert!(!format!("{error:?}").contains(marker));
    for cause in error.chain() {
        assert!(!cause.to_string().contains(marker));
    }
}

#[test]
fn credential_read_errors_identify_the_field_without_echoing_its_value() {
    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    let marker = "SENSITIVE-TEST-LINE";
    for (text, field) in [
        (PRIVATE.replace("key.der", marker), "trust.private.key_der"),
        (PRIVATE.replace("crl.toml", marker), "trust.private.crl"),
        (CDN.replace("signer.pem", marker), "trust.cdn.signing_key"),
    ] {
        let error = build(&text, &base, CLIENT).err().unwrap();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains(field));
        assert!(!diagnostic.contains(marker));
    }
}

#[test]
fn oversized_credential_files_are_rejected_at_their_field_limits() {
    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    // CDN signing key: one byte past the private-key limit.
    fs::write(base.join("signer.pem"), vec![b'A'; 256 * 1024 + 1]).unwrap();
    let config: TrustConfig = relvo_cli::parse_operator_toml(CDN).unwrap();
    let error = config.build(&base, CLIENT).err().unwrap();
    assert_eq!(
        error,
        TrustError::TooLarge {
            field: "trust.cdn.signing_key"
        }
    );
    assert_eq!(error.field(), "trust.cdn.signing_key");
    assert!(error.to_string().contains("trust.cdn.signing_key"));
    assert!(!format!("{error:?}").contains("AAAA"));

    // Exactly at the limit the file is read and then rejected as invalid PEM.
    fs::write(base.join("signer.pem"), vec![b'A'; 256 * 1024]).unwrap();
    let error = build(CDN, &base, CLIENT).err().unwrap();
    let diagnostic = format!("{error:#}");
    assert!(
        diagnostic.contains("invalid trust.cdn.signing_key"),
        "{diagnostic}"
    );
    assert!(!diagnostic.contains("exceeds"), "{diagnostic}");

    // Private DER key past its limit.
    fs::write(base.join("key.der"), vec![b'B'; 256 * 1024 + 1]).unwrap();
    let error = build(PRIVATE, &base, CLIENT).err().unwrap();
    let diagnostic = format!("{error:#}");
    assert!(diagnostic.contains("trust.private.key_der"), "{diagnostic}");
    assert!(diagnostic.contains("exceeds"), "{diagnostic}");

    // CRL past its larger limit.
    fs::write(base.join("key.der"), vec![b'C'; 16]).unwrap();
    fs::write(base.join("crl.toml"), vec![b'D'; 4 * 1024 * 1024 + 1]).unwrap();
    let error = build(PRIVATE, &base, CLIENT).err().unwrap();
    let diagnostic = format!("{error:#}");
    assert!(diagnostic.contains("trust.private.crl"), "{diagnostic}");
    assert!(diagnostic.contains("exceeds"), "{diagnostic}");
}

#[cfg(unix)]
#[test]
fn broad_private_key_permissions_do_not_fail_startup() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    for mode in [0o600, 0o644, 0o640] {
        fs::set_permissions(base.join("key.der"), fs::Permissions::from_mode(mode)).unwrap();
        assert!(build(PRIVATE, &base, CLIENT).is_ok(), "{mode:o}");
    }
    let signer = private_key_to_pem(&generate_keypair().unwrap()).unwrap();
    fs::write(base.join("signer.pem"), signer.as_bytes()).unwrap();
    fs::set_permissions(base.join("signer.pem"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(build(CDN, &base, CLIENT).is_ok());
}

#[tokio::test]
async fn private_tls_and_wss_handshakes_authenticate_through_a_physical_via() {
    let fixture = Fixture::new();
    let client = build(PRIVATE, &fixture.provision(CLIENT).0, CLIENT).unwrap();
    let server = build(PRIVATE, &fixture.provision(SERVER).0, SERVER).unwrap();
    assert!(client.get("raw").is_none() && client.get("cdn_wss").is_none());
    for scheme in ["tls", "wss"] {
        let listener = server.listen(&listener(scheme)).await.unwrap();
        let endpoint = target(scheme, listener.local_addr().unwrap());
        timeout(WAIT, async {
            let (dialed, accepted) =
                tokio::try_join!(client.connect(&endpoint), listener.accept_session()).unwrap();
            let mut tx = dialed.open_stream().await.unwrap();
            let mut rx = accepted.open_stream().await.unwrap();
            tx.write_u8(42).await.unwrap();
            tx.flush().await.unwrap();
            assert_eq!(rx.read_u8().await.unwrap(), 42);
        })
        .await
        .unwrap();
    }
}

#[test]
fn startup_rejects_wrong_local_node_ca_and_leaf_private_key() {
    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    assert!(build(PRIVATE, &base, SERVER).is_err());
    fs::write(base.join("ca.pem"), Fixture::new().ca.certificate_pem()).unwrap();
    assert!(build(PRIVATE, &base, CLIENT).is_err());
    fs::write(base.join("ca.pem"), fixture.ca.certificate_pem()).unwrap();
    fs::write(base.join("key.der"), pkcs8(&generate_keypair().unwrap())).unwrap();
    assert!(build(PRIVATE, &base, CLIENT).is_err());
}

#[test]
fn a_routing_alias_does_not_change_the_locally_assigned_node() {
    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    let key = generate_keypair().unwrap();
    let alias = node_dns_name(*SERVER.as_bytes());
    let leaf = fixture
        .ca
        .issue_node_for_key(
            *CLIENT.as_bytes(),
            &[&alias],
            &[],
            SystemTime::now().into(),
            &key.verifying_key(),
        )
        .unwrap();
    fs::write(base.join("leaf.pem"), leaf.pem()).unwrap();
    fs::write(base.join("key.der"), pkcs8(&key)).unwrap();
    assert!(build(PRIVATE, &base, CLIENT).is_ok());
    assert!(build(PRIVATE, &base, SERVER).is_err());
}

#[test]
fn private_and_cdn_trust_require_ca_role_for_every_anchor() {
    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    let signer = private_key_to_pem(&generate_keypair().unwrap()).unwrap();
    fs::write(base.join("signer.pem"), signer.as_bytes()).unwrap();
    let ca = fixture.ca.certificate_pem();
    let leaf = fs::read_to_string(base.join("leaf.pem")).unwrap();
    for config in [PRIVATE, CDN] {
        let mixed = format!("{ca}\n{leaf}");
        for (bundle, valid) in [(&ca, true), (&leaf, false), (&mixed, false)] {
            fs::write(base.join("ca.pem"), bundle).unwrap();
            assert_eq!(build(config, &base, CLIENT).is_ok(), valid);
        }
    }
}

#[test]
fn startup_rejects_a_leaf_with_a_modified_certificate_signature() {
    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    let path = base.join("leaf.pem");
    let pem = fs::read_to_string(&path).unwrap();
    let (body, _) = pem.split_once("-----END CERTIFICATE-----").unwrap();
    // Change one full base64 digit in the signature without touching the PEM padding.
    let (index, digit) = body
        .bytes()
        .enumerate()
        .rev()
        .filter(|(_, b)| b.is_ascii_alphanumeric())
        .nth(5)
        .unwrap();
    let mut altered = pem.into_bytes();
    altered[index] = if digit == b'A' { b'B' } else { b'A' };
    fs::write(path, altered).unwrap();
    assert!(build(PRIVATE, &base, CLIENT).is_err());
}

#[test]
fn startup_rejects_tampered_crl_wrong_panel_key_and_revoked_local_leaf() {
    let fixture = Fixture::new();
    let (base, serial) = fixture.provision(CLIENT);
    let path = base.join("crl.toml");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        original.replace("crl_version = 7", "crl_version = 8"),
    )
    .unwrap();
    assert!(build(PRIVATE, &base, CLIENT).is_err());
    fixture.install_crl(&base, &[serial]);
    assert!(build(PRIVATE, &base, CLIENT).is_err());
    fs::write(&path, original).unwrap();
    fs::write(
        base.join("panel.pem"),
        public_key_to_pem(&generate_keypair().unwrap().verifying_key()).unwrap(),
    )
    .unwrap();
    assert!(build(PRIVATE, &base, CLIENT).is_err());
}

#[test]
fn crl_parse_errors_reject_invalid_schema_without_echoing_file_contents() {
    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    let path = base.join("crl.toml");
    let original = fs::read_to_string(&path).unwrap();
    let marker = "test-secret-file-contents";
    for invalid in [
        format!("{original}\nextra = '{marker}'"),
        original.replace("signature = [", "signature = [256, "),
        original.replace("signature = [", "signature = [0, "),
        original.replace("revoked_serials = []", "revoked_serials = [1]"),
        marker.into(),
    ] {
        fs::write(&path, invalid).unwrap();
        let err = build(PRIVATE, &base, CLIENT).err().unwrap();
        assert!(!format!("{err:#}").contains(marker));
    }
}

#[tokio::test]
async fn installed_crl_rejects_revoked_peer_at_wss_handshake() {
    let fixture = Fixture::new();
    let (base, _) = fixture.provision(CLIENT);
    let (server_base, server_serial) = fixture.provision(SERVER);
    fixture.install_crl(&base, &[server_serial]);
    let client = build(PRIVATE, &base, CLIENT).unwrap();
    let server = build(PRIVATE, &server_base, SERVER).unwrap();
    let listener = server.listen(&listener("wss")).await.unwrap();
    let endpoint = target("wss", listener.local_addr().unwrap());
    let (dialed, accepted) = timeout(WAIT, async {
        tokio::join!(client.connect(&endpoint), listener.accept_session())
    })
    .await
    .unwrap();
    assert!(dialed.is_err());
    if let Ok(session) = accepted {
        assert!(session.open_stream().await.is_err());
    }
}

#[tokio::test]
async fn crl_reload_poll_applies_signed_update_and_keeps_it_after_failed_polls() {
    let fixture = Fixture::new();
    // Startup CRL is the signed empty v7 snapshot installed by provision.
    let (base, _) = fixture.provision(CLIENT);
    let crl_path = base.join("crl.toml");
    // Production build path: succeeds inside a runtime and spawns the poller.
    assert!(build(PRIVATE, &base, CLIENT).is_ok());

    let revoked_key = generate_keypair().unwrap();
    let revoked = fixture
        .ca
        .issue_node_for_key(
            *SERVER.as_bytes(),
            &[],
            &[],
            SystemTime::now().into(),
            &revoked_key.verifying_key(),
        )
        .unwrap();
    let revoked_serial = certificate_serial_hex(revoked.der()).unwrap();
    let allowed_key = generate_keypair().unwrap();
    let allowed = fixture
        .ca
        .issue_node_for_key(
            *Uuid::from_u128(3).as_bytes(),
            &[],
            &[],
            SystemTime::now().into(),
            &allowed_key.verifying_key(),
        )
        .unwrap();
    let allowed_serial = certificate_serial_hex(allowed.der()).unwrap();

    // The verifier Arc-shared with MtlsPeerPolicy in production; here the
    // test drives individual poll steps on it deterministically.
    let verifier = Arc::new(CrlVerifier::new(fixture.panel.verifying_key()));
    poll_crl_once(&verifier, &crl_path).await.unwrap();
    assert!(verifier.check_certificate(revoked.der()).is_ok());
    assert!(verifier.check_certificate(allowed.der()).is_ok());

    // Signed v8 revoking the peer: one poll applies it without a restart
    // or a rebuild of the transports sharing this verifier.
    fixture.install_crl_version(&base, 8, &[revoked_serial]);
    poll_crl_once(&verifier, &crl_path).await.unwrap();
    assert!(verifier.check_certificate(revoked.der()).is_err());
    assert!(verifier.check_certificate(allowed.der()).is_ok());

    // Corrupt file: the poll fails, v8 stays in force, and the redacted
    // error does not echo the file contents.
    let marker = "corrupt-crl-marker";
    fs::write(&crl_path, marker).unwrap();
    let error = poll_crl_once(&verifier, &crl_path).await.err().unwrap();
    assert!(!error.to_string().contains(marker));
    assert!(verifier.check_certificate(revoked.der()).is_err());
    assert!(verifier.check_certificate(allowed.der()).is_ok());

    // Signed equal-version and regressed-version snapshots are rejected
    // the same way: v8 (revoking only the peer) remains in force.
    for (version, serials) in [(8, Vec::new()), (7, vec![allowed_serial])] {
        fixture.install_crl_version(&base, version, &serials);
        assert!(poll_crl_once(&verifier, &crl_path).await.is_err());
        assert!(verifier.check_certificate(revoked.der()).is_err());
        assert!(verifier.check_certificate(allowed.der()).is_ok());
    }
}

#[tokio::test]
async fn cdn_wss_checks_the_configured_signer_and_local_node_at_the_origin() {
    let fixture = Fixture::new();
    let key = generate_keypair().unwrap();
    let cert = fixture
        .ca
        .issue_node_for_key(
            *SERVER.as_bytes(),
            &[],
            &[],
            SystemTime::now().into(),
            &key.verifying_key(),
        )
        .unwrap();
    let signer = generate_keypair().unwrap();
    let enrolled = signer.verifying_key();
    fs::write(fixture.dir.join("ca.pem"), fixture.ca.certificate_pem()).unwrap();
    fs::write(
        fixture.dir.join("signer.pem"),
        private_key_to_pem(&signer).unwrap().as_bytes(),
    )
    .unwrap();
    let origin = CdnWssTransportModule::new(root_store(&fixture.ca.certificate_pem()).unwrap())
        .unwrap()
        .with_listener(
            vec![cert.der().clone()],
            pkcs8(&key).try_into().unwrap(),
            "/",
            move |id| (id == *CLIENT.as_bytes()).then_some(enrolled),
        )
        .unwrap();
    let listener = origin.listen(&listener("cdn_wss")).await.unwrap();
    let endpoint = target("cdn_wss", listener.local_addr().unwrap());
    for (node, matches) in [(CLIENT, true), (SERVER, false)] {
        let client = build(CDN, &fixture.dir, node).unwrap();
        for scheme in ["raw", "tls", "wss"] {
            assert!(client.get(scheme).is_none());
        }
        let (dialed, accepted) = timeout(WAIT, async {
            tokio::join!(client.connect(&endpoint), listener.accept_session())
        })
        .await
        .unwrap();
        assert_eq!(dialed.is_ok(), matches);
        let accepted_ok = match accepted {
            Ok(session) => session.open_stream().await.is_ok(),
            Err(_) => false,
        };
        assert_eq!(accepted_ok, matches);
    }
}
