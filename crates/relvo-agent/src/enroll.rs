//! Enrollment with a one-time token.
//!
//! Flow (`docs/protocol.md` §4 + panel-core DTOs in
//! `relvo-panel-core/src/dto/node.rs`, mirrored field-for-field
//! here because the agent crate has no panel-core edge):
//! generate an Ed25519 keypair → mint a PKCS#10 CSR →
//! `POST {enroll.base_url}/enroll` with `{token, ed25519_pubkey,
//! csr_pem}` → persist `{node_id, cert_pem, ca_bundle_pem,
//! agent_endpoints}` under `0600` → build [`EnrolledIdentity`].
//!
//! The token is a one-time, short-lived (15m TTL, panel-issued)
//! secret: it arrives as [`Zeroizing`] `<String>`, is sent exactly
//! once, never persisted, and never logged. Success bodies are
//! accepted bare or in the panel `ApiResponse { data }` envelope.
//! Redirects are disabled and the response body is size-bounded.
//! The enrollment JSON fields mirror the panel DTOs because `proto/`
//! has no enrollment JSON schema. The panel can read the key from
//! the CSR or the public key field.

pub mod csr;
pub mod dto;
pub mod persist;
pub mod renew;
use dto::Enveloped;
pub use dto::{EnrollRequest, EnrollResponse, EnrolledIdentity, PersistedIdentity, SecretString};

use std::io;
use std::path::Path;
use std::time::Duration;

use relvo_crypto::Zeroizing;
use relvo_crypto::ca::NodeCertificate;
use relvo_crypto::ed25519::{
    SigningKey, generate_keypair, private_key_from_pem, private_key_to_pem, public_key_to_hex,
};
use relvo_crypto::provisioned::verify_assigned_node;
use uuid::Uuid;

use crate::config::{AgentConfig, validate_wss_endpoint};
use crate::proxy_dial::{PinnedServerCertVerifier, reqwest_proxy};

/// Cap on the streamed enroll response body.
pub const MAX_ENROLL_RESPONSE_BYTES: usize = 1024 * 1024;
/// Overall enroll HTTP timeout (connect + read).
pub const ENROLL_TIMEOUT: Duration = Duration::from_secs(30);
/// Token lifetime issued by the panel (15 minutes). Client-side
/// this only documents expectation: the panel owns enforcement,
/// and the token is consumed exactly once either way.
pub const ENROLL_TOKEN_TTL_SECS: u64 = 15 * 60;

/// Redacted enrollment failure. No variant carries the token, the
/// enroll URL, certificate/key contents, or raw transport text.
#[derive(Debug, thiserror::Error)]
pub enum EnrollError {
    /// Operator config is unusable for enrollment.
    #[error("invalid enrollment configuration")]
    InvalidConfig,
    /// The enroll token is empty or malformed.
    #[error("invalid enroll token")]
    InvalidToken,
    /// Key/CSR material could not be produced or parsed.
    #[error("invalid key material")]
    InvalidKey,
    /// Persisted identity text is malformed.
    #[error("invalid persisted identity")]
    InvalidText,
    /// The enroll response exceeded its size cap.
    #[error("enroll response too large")]
    TooLarge,
    /// The panel returned a non-success HTTP status (code only).
    #[error("enroll http status {0}")]
    HttpStatus(u16),
    /// Request construction/transmission failed (no URL/token detail).
    #[error("enroll transport failed")]
    Transport,
    /// The response JSON did not match the enroll DTO mirror.
    #[error("invalid enroll response")]
    InvalidResponse,
    /// Underlying I/O failed with this error kind.
    #[error("i/o error: {0:?}")]
    Io(io::ErrorKind),
}

impl EnrollError {
    #[allow(
        clippy::needless_pass_by_value,
        reason = "used as a map_err fn pointer"
    )]
    pub(crate) fn from_io(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Retention check mirroring `relvo_crypto::ca::needs_renewal`
/// semantics over unix seconds (the cert's `not_after` and the
/// panel-issued expiry are both known to callers as instants, so
/// no X.509 parsing is needed on this side of the wire).
#[must_use]
pub fn needs_renewal_at(expires_at_unix: i64, now_unix: i64, threshold_secs: i64) -> bool {
    expires_at_unix.saturating_sub(now_unix) < threshold_secs
}

/// Build the production enroll HTTP client: redirects disabled,
/// bounded timeout, operator proxy applied when configured.
///
/// TLS: with no `panel_spki_pins` configured, reqwest's default
/// public roots are used exactly as before. When pins ARE
/// configured, the client is built on a preconfigured rustls
/// config whose verifier is [`PinnedServerCertVerifier`] over a
/// public-roots base (system CA bundle, see
/// `system_root_store`): the base performs the ordinary
/// chain/hostname validation against public roots first, then
/// the leaf SPKI must match a configured pin. There is no
/// fallback to the unpinned client when pins are configured —
/// if the pinned config cannot be built (unreadable/empty system
/// roots, invalid pin), construction fails closed.
///
/// Bootstrap constraint remains: the private CA bundle arrives
/// *in* the enroll response, so pinning is layered on public
/// roots here (a bare-IP private-CA origin still needs pins over
/// a publicly trusted chain, or fails closed at TLS time).
pub fn enroll_client(config: &AgentConfig) -> Result<reqwest::Client, EnrollError> {
    config.validate().map_err(|_| EnrollError::InvalidConfig)?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(ENROLL_TIMEOUT);
    if let Some(proxy) = &config.control_proxy {
        let proxy = reqwest_proxy(proxy).map_err(|_| EnrollError::InvalidConfig)?;
        builder = builder.proxy(proxy);
    }
    if !config.panel_spki_pins.is_empty() {
        let pins = config.spki_pins().map_err(|_| EnrollError::InvalidConfig)?;
        let tls = pinned_enroll_tls_config(pins).map_err(|_| EnrollError::Transport)?;
        builder = builder.use_preconfigured_tls(tls);
    }
    builder.build().map_err(|_| EnrollError::Transport)
}

/// System CA bundle candidates (Linux-first, matching the
/// platform verifier's native-cert locations), honoring
/// `SSL_CERT_FILE` when set.
const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
/// Hard cap on the system bundle read (real bundles are << 2 MiB).
const MAX_SYSTEM_CA_BUNDLE_BYTES: u64 = 2 * 1024 * 1024;

/// Public-roots base for the enroll pin verifier. Fails closed
/// (no roots -> error) rather than degrading to an empty store
/// that would reject everything anyway or, worse, skip checks.
fn system_root_store() -> Result<rustls::RootCertStore, EnrollError> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(path) = std::env::var("SSL_CERT_FILE")
        && !path.trim().is_empty()
    {
        candidates.push(std::path::PathBuf::from(path));
    }
    candidates.extend(SYSTEM_CA_BUNDLE_PATHS.iter().map(std::path::PathBuf::from));
    for path in candidates {
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        if !metadata.is_file() || metadata.len() > MAX_SYSTEM_CA_BUNDLE_BYTES {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        // Tolerant per-certificate loading (like the platform
        // verifier's native-cert loader): comment labels and any
        // single unparsable entry are skipped, never fatal to the
        // whole bundle; `add_parsable_certificates` validates
        // each trust anchor itself. Fail-closed only when NO
        // candidate yields any root at all.
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> = pem_certificates(&raw)
            .into_iter()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
        if certs.is_empty() {
            continue;
        }
        let mut store = rustls::RootCertStore::empty();
        let (added, _rejected) = store.add_parsable_certificates(certs);
        if added > 0 {
            return Ok(store);
        }
    }
    Err(EnrollError::Transport)
}

/// Extract DER bodies from every PEM certificate block in a
/// bundle (comments/blank lines between blocks are ignored).
fn pem_certificates(bundle: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut body = String::new();
    let mut inside = false;
    for line in bundle.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            inside = true;
            body.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            if inside && let Ok(der) = crate::proxy_dial::base64_decode(body.trim()) {
                out.push(der);
            }
            inside = false;
        } else if inside {
            body.push_str(trimmed);
        }
    }
    out
}

/// Preconfigured rustls config for pinned enrollment: public
/// roots base verification, then SPKI pin enforcement.
#[expect(
    deprecated,
    reason = "Relvo selects the ring provider (same as agent main.rs)"
)]
fn pinned_enroll_tls_config(pins: Vec<[u8; 32]>) -> Result<rustls::ClientConfig, EnrollError> {
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let roots = std::sync::Arc::new(system_root_store()?);
    // `.build()` already returns `Arc<WebPkiServerVerifier>`.
    let base: std::sync::Arc<dyn ServerCertVerifier> =
        WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|_| EnrollError::Transport)?;
    let pinned = std::sync::Arc::new(PinnedServerCertVerifier::new(base, pins));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .map_err(|_| EnrollError::Transport)?
        .dangerous()
        .with_custom_certificate_verifier(pinned)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Enroll against `config.enroll.base_url` with the production client.
pub async fn enroll(
    config: &AgentConfig,
    base: &Path,
    token: Zeroizing<String>,
) -> Result<EnrolledIdentity, EnrollError> {
    config.validate().map_err(|_| EnrollError::InvalidConfig)?;
    let base_url = config
        .enroll
        .as_ref()
        .map(|enroll| enroll.base_url.clone())
        .ok_or(EnrollError::InvalidConfig)?;
    let client = enroll_client(config)?;
    enroll_with_client(&client, &base_url, token, config, base).await
}

fn validate_enroll_origin(base_url: &str) -> Result<(), EnrollError> {
    let url = reqwest::Url::parse(base_url).map_err(|_| EnrollError::InvalidConfig)?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "::1" | "localhost"));
    if url.scheme() == "https" || (url.scheme() == "http" && loopback) {
        Ok(())
    } else {
        Err(EnrollError::InvalidConfig)
    }
}

/// Enroll with a caller-built client (test seam for loopback HTTP;
/// production callers use [`enroll`]). Generates a fresh keypair.
pub async fn enroll_with_client(
    client: &reqwest::Client,
    base_url: &str,
    token: Zeroizing<String>,
    config: &AgentConfig,
    base: &Path,
) -> Result<EnrolledIdentity, EnrollError> {
    let signing_key = generate_keypair().map_err(|_| EnrollError::InvalidKey)?;
    enroll_with_client_keypair(client, base_url, token, config, base, signing_key).await
}

/// Enroll with a caller-supplied signing key. The response is
/// fully validated (cert SPKI matches this key, CA bundle parses,
/// assigned-node SAN) before anything is persisted.
/// Plain HTTP origins are accepted only for loopback hosts.
#[allow(clippy::too_many_arguments, reason = "one-time enrollment call")]
pub async fn enroll_with_client_keypair(
    client: &reqwest::Client,
    base_url: &str,
    token: Zeroizing<String>,
    config: &AgentConfig,
    base: &Path,
    signing_key: SigningKey,
) -> Result<EnrolledIdentity, EnrollError> {
    config.validate().map_err(|_| EnrollError::InvalidConfig)?;
    if token.trim().is_empty() || token.chars().any(char::is_whitespace) {
        return Err(EnrollError::InvalidToken);
    }
    let base_url = base_url.trim_end_matches('/');
    if base_url.is_empty() {
        return Err(EnrollError::InvalidConfig);
    }
    validate_enroll_origin(base_url)?;
    let ed25519_pubkey = public_key_to_hex(&signing_key.verifying_key());
    let csr_pem = csr::mint_csr_pem(&signing_key).map_err(|_| EnrollError::InvalidKey)?;
    let request = EnrollRequest {
        token: SecretString::from_zeroizing(token),
        ed25519_pubkey,
        csr_pem,
    };
    let url = format!("{base_url}/enroll");
    let response = client
        .post(&url)
        .json(&request)
        .send()
        .await
        .map_err(|_| EnrollError::Transport)?;
    let status = response.status();
    if !status.is_success() {
        return Err(EnrollError::HttpStatus(status.as_u16()));
    }
    let body = read_bounded_body(response).await?;
    let parsed = parse_enroll_response(&body)?;
    // Panel-supplied endpoints must be wss control endpoints; one
    // bad entry rejects the whole enrollment (fail closed).
    for endpoint in &parsed.agent_endpoints {
        validate_wss_endpoint(endpoint).map_err(|_| EnrollError::InvalidResponse)?;
    }
    // An HTTPS bootstrap origin can be a CDN. Never infer a control
    // address from it or silently install an identity with no destination.
    if parsed.agent_endpoints.is_empty() {
        return Err(EnrollError::InvalidResponse);
    }
    let key_pem = private_key_to_pem(&signing_key).map_err(|_| EnrollError::InvalidKey)?;
    let persisted = PersistedIdentity {
        node_id: parsed.node_id,
        cert_pem: parsed.cert_pem,
        ca_bundle_pem: parsed.ca_bundle_pem,
        agent_endpoints: parsed.agent_endpoints,
        expires_at: parsed.expires_at,
    };
    let identity = build_identity(&persisted, &signing_key, key_pem.as_str())?;
    if let Some(grant) = parsed.session_grant {
        if grant.len() > 16384 {
            return Err(EnrollError::TooLarge);
        }
        let bytes = crate::proxy_dial::hex_decode_lower(&grant)
            .map_err(|_| EnrollError::InvalidResponse)?;
        let path = config.identity.state_dir_path(base).join("session.grant");
        persist::write_secret_file(&path, &bytes)?;
    }
    persist_identity(config, base, &persisted, key_pem.as_bytes())?;
    Ok(identity)
}

async fn read_bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>, EnrollError> {
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| EnrollError::Transport)? {
        if body.len() + chunk.len() > MAX_ENROLL_RESPONSE_BYTES {
            return Err(EnrollError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse_enroll_response(body: &[u8]) -> Result<EnrollResponse, EnrollError> {
    if let Ok(parsed) = serde_json::from_slice::<EnrollResponse>(body) {
        return Ok(parsed);
    }
    let enveloped: Enveloped<EnrollResponse> =
        serde_json::from_slice(body).map_err(|_| EnrollError::InvalidResponse)?;
    Ok(enveloped.data)
}

/// Persist key/cert/CA/node-id/endpoints (all `0600`).
pub fn persist_identity(
    config: &AgentConfig,
    base: &Path,
    persisted: &PersistedIdentity,
    key_pem: &[u8],
) -> Result<(), EnrollError> {
    let identity = &config.identity;
    let state_dir = identity.state_dir_path(base);
    persist::ensure_state_dir(&state_dir)?;
    persist::write_secret_file(&identity.key_path(base), key_pem)?;
    persist::write_secret_file(&identity.cert_path(base), persisted.cert_pem.as_bytes())?;
    persist::write_secret_file(&identity.ca_path(base), persisted.ca_bundle_pem.as_bytes())?;
    persist::write_secret_file(
        &identity.node_id_path(base),
        format!("{}\n", persisted.node_id).as_bytes(),
    )?;
    let endpoints_text = if persisted.agent_endpoints.is_empty() {
        String::new()
    } else {
        format!("{}\n", persisted.agent_endpoints.join("\n"))
    };
    persist::write_secret_file(&identity.endpoints_path(base), endpoints_text.as_bytes())?;
    Ok(())
}

fn cert_matches_signing_key(certificate: &NodeCertificate, signing_key: &SigningKey) -> bool {
    use sha2::Digest as _;
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let mut spki = ED25519_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(signing_key.verifying_key().as_bytes());
    let Ok(expected) = <[u8; 32]>::try_from(sha2::Sha256::digest(&spki).as_slice()) else {
        return false;
    };
    relvo_crypto::pinning::verify_spki_pin(certificate.certificate_der().as_ref(), &expected)
        .is_ok()
}

fn build_identity(
    persisted: &PersistedIdentity,
    signing_key: &SigningKey,
    key_pem: &str,
) -> Result<EnrolledIdentity, EnrollError> {
    let key_der = persist::pem_block_der(key_pem, "PRIVATE KEY")?;
    let certificate = NodeCertificate::from_pem(&persisted.cert_pem, &key_der)
        .map_err(|_| EnrollError::InvalidKey)?;
    verify_assigned_node(&certificate, *persisted.node_id.as_bytes())
        .map_err(|_| EnrollError::InvalidKey)?;
    relvo_crypto::provisioned::ca_roots(&persisted.ca_bundle_pem)
        .map_err(|_| EnrollError::InvalidKey)?;
    if !cert_matches_signing_key(&certificate, signing_key) {
        return Err(EnrollError::InvalidKey);
    }
    // Serial + expiry are extracted under `?` (fail closed): the
    // supervisor's silent-renewal schedule and offline-grace
    // translation both trust this cache, so an unparseable cert
    // must never enroll/load as "unknown expiry".
    let serial_hex =
        relvo_crypto::crl::certificate_serial_hex(certificate.certificate_der().as_ref())
            .map_err(|_| EnrollError::InvalidKey)?;
    let expires_at_unix = relvo_crypto::ca::certificate_expiry_unix(certificate.certificate_der())
        .map_err(|_| EnrollError::InvalidKey)?;
    Ok(EnrolledIdentity::with_cert_meta(
        persisted.node_id,
        signing_key.clone(),
        certificate,
        persisted.ca_bundle_pem.clone(),
        persisted.agent_endpoints.clone(),
        serial_hex,
        expires_at_unix,
    ))
}

/// Load a previously persisted identity from the state directory.
/// Serial/expiry are populated from the persisted certificate's
/// DER (`not_after`) via `build_identity` — no separate expiry
/// file is trusted (the enroll-time RFC3339 string is not
/// persisted), so a loaded identity is immediately schedulable
/// for silent renewal and grace translation.
pub fn load_identity(config: &AgentConfig, base: &Path) -> Result<EnrolledIdentity, EnrollError> {
    let identity = &config.identity;
    let key_pem = persist::read_identity_text(&identity.key_path(base), persist::MAX_KEY_BYTES)?;
    let cert_pem = persist::read_identity_text(&identity.cert_path(base), persist::MAX_CERT_BYTES)?;
    let ca_bundle_pem =
        persist::read_identity_text(&identity.ca_path(base), persist::MAX_CERT_BYTES)?;
    let node_id_text =
        persist::read_identity_text(&identity.node_id_path(base), persist::MAX_SMALL_TEXT_BYTES)?;
    let node_id: Uuid = node_id_text
        .trim()
        .parse()
        .map_err(|_| EnrollError::InvalidText)?;
    let agent_endpoints = match persist::read_identity_text(
        &identity.endpoints_path(base),
        persist::MAX_SMALL_TEXT_BYTES,
    ) {
        Ok(text) => text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToString::to_string)
            .collect(),
        Err(_) => config.agent_endpoints.clone(),
    };
    let signing_key = private_key_from_pem(&key_pem).map_err(|_| EnrollError::InvalidKey)?;
    let persisted = PersistedIdentity {
        node_id,
        cert_pem,
        ca_bundle_pem,
        agent_endpoints,
        expires_at: None,
    };
    build_identity(&persisted, &signing_key, &key_pem)
}
