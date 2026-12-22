//! Operator-provisioned credentials for standalone outbound transports.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use relvo_crypto::ca::{MtlsPeerPolicy, NodeCertificate, node_dns_name};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::{private_key_from_pem, public_key_from_pem};
use relvo_crypto::provisioned::{ca_roots, verify_assigned_node};
use relvo_transport::cdn_wss::CdnWssTransportModule;
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Certificate and public-key bundles are small operator files; anything
/// larger is a misconfiguration, not a credential to stream into memory.
const MAX_CERT_BYTES: u64 = 1024 * 1024;
/// Private keys (DER or PEM) are far smaller than certificates.
const MAX_PRIVATE_KEY_BYTES: u64 = 256 * 1024;
/// A CRL enumerates revoked serials, so it gets a larger but still bounded cap.
const MAX_CRL_BYTES: u64 = 4 * 1024 * 1024;

/// How often the background poller re-reads the CRL file.
const CRL_RELOAD_INTERVAL: Duration = Duration::from_secs(60);

/// Redacted trust-configuration failure.
///
/// Carries only the configuration field (`trust.private.crl`, …), the I/O
/// error kind for read failures, and a coarse classification. It never holds
/// the underlying error, which may echo credential paths or file contents,
/// so neither its `Display` nor its `Debug` output can leak operator input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustError {
    /// Reading the file for `field` failed with this OS error kind.
    Read {
        field: &'static str,
        kind: io::ErrorKind,
    },
    /// The file for `field` exceeded its size limit.
    TooLarge { field: &'static str },
    /// The material for `field` failed validation.
    Invalid { field: &'static str },
}

impl TrustError {
    fn invalid(field: &'static str) -> Self {
        Self::Invalid { field }
    }

    /// The configuration field that failed, e.g. `trust.private.key_der`.
    #[must_use]
    pub const fn field(&self) -> &'static str {
        match self {
            Self::Read { field, .. } | Self::TooLarge { field } | Self::Invalid { field } => field,
        }
    }
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { field, kind } => write!(f, "reading {field}: {kind:?}"),
            Self::TooLarge { field } => write!(f, "{field} exceeds the size limit"),
            Self::Invalid { field } => write!(f, "invalid {field}"),
        }
    }
}

impl std::error::Error for TrustError {}

/// The optional `[trust]` table. Each transport requires explicit opt-in.
#[derive(Clone, Default, Deserialize)]
#[serde(try_from = "toml::Table")]
pub struct TrustConfig {
    raw: bool,
    private: Option<PrivateTrust>,
    cdn: Option<CdnTrust>,
}

impl TryFrom<toml::Table> for TrustConfig {
    type Error = &'static str;

    fn try_from(table: toml::Table) -> Result<Self, Self::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            #[serde(default)]
            raw: bool,
            private: Option<toml::Table>,
            cdn: Option<toml::Table>,
        }
        let fields: Fields = table.try_into().map_err(|_| "invalid trust table")?;
        Ok(Self {
            raw: fields.raw,
            private: fields
                .private
                .map(toml::Table::try_into)
                .transpose()
                .map_err(|_| "invalid trust.private table")?,
            cdn: fields
                .cdn
                .map(toml::Table::try_into)
                .transpose()
                .map_err(|_| "invalid trust.cdn table")?,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateTrust {
    ca: PathBuf,
    certificate: PathBuf,
    key_der: PathBuf,
    panel_key: PathBuf,
    crl: PathBuf,
    /// Required listener path, matching the path provisioned for this node.
    /// The dial side derives its request path from the endpoint.
    wss_path: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CdnTrust {
    ca: PathBuf,
    signing_key: PathBuf,
    /// CDN-WSS origin (listener) material. All three fields must be
    /// present together or all absent; a partial set fails `build`
    /// closed instead of silently shipping a client-only factory.
    #[serde(default)]
    origin_cert: Option<PathBuf>,
    #[serde(default)]
    origin_key: Option<PathBuf>,
    #[serde(default)]
    origin_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CrlFile {
    crl_version: u64,
    issued_at: i64,
    /// The validity end is part of the signed snapshot.
    next_update: i64,
    revoked_serials: Vec<String>,
    signature: Vec<u8>,
}

impl TrustConfig {
    /// Resolve credential paths against the configuration directory and authenticate them
    /// before making any factory available to the forwarding engine.
    ///
    /// Failures are reported as [`TrustError`], which identifies the failing
    /// configuration field without retaining underlying error text.
    ///
    /// CRL reload: a background task re-reads the CRL file every 60
    /// seconds and installs a newer signed snapshot in the verifier
    /// shared with peer handshakes, so a refreshed CRL takes effect
    /// without restarting. A failed poll (unreadable, malformed,
    /// mis-signed, stale, or regressed file) keeps the previous
    /// snapshot and logs a warning; restarting with a new file remains
    /// acceptable, but is no longer required to pick one up. When
    /// `build` runs outside a Tokio runtime no poller is spawned and
    /// the startup snapshot stays in force until restart.
    ///
    /// Secret material read from disk (private keys, certificates, CRL) is
    /// held in `Zeroizing` buffers that are wiped on drop.
    pub fn build(&self, base: &Path, local_node: Uuid) -> Result<TransportRegistry, TrustError> {
        if local_node.is_nil() {
            return Err(TrustError::invalid("local_node"));
        }
        let mut registry = TransportRegistry::new();
        if self.raw {
            registry.register(Arc::new(RawTransportModule));
        }
        if let Some(private) = &self.private {
            let tls = private.build(base, local_node)?;
            let wss = WssTransportModule::new(tls.clone(), &private.wss_path)
                .map_err(|_| TrustError::invalid("trust.private.wss_path"))?;
            registry.register_private(tls, wss);
        }
        if let Some(cdn) = &self.cdn {
            let roots = ca_roots(&read_text(
                &base.join(&cdn.ca),
                "trust.cdn.ca",
                MAX_CERT_BYTES,
            )?)
            .map_err(|_| TrustError::invalid("trust.cdn.ca"))?;
            warn_if_private_key_permissions_too_open(
                &base.join(&cdn.signing_key),
                "trust.cdn.signing_key",
            );
            let key = read_text(
                &base.join(&cdn.signing_key),
                "trust.cdn.signing_key",
                MAX_PRIVATE_KEY_BYTES,
            )?;
            let signer = private_key_from_pem(&key)
                .map_err(|_| TrustError::invalid("trust.cdn.signing_key"))?;
            // Listener lookup knows only this node's enrolled key
            // (standalone CLI trust carries no peer-key list); peer
            // tokens from other enrolled nodes need a key lookup
            // supplied by the panel.
            let own_node = *local_node.as_bytes();
            let own_key = signer.verifying_key();
            let factory = CdnWssTransportModule::new(roots)
                .map_err(|_| TrustError::invalid("trust.cdn.ca"))?
                .with_client_identity(own_node, signer);
            // CDN origin listener: wired at build only when all
            // origin fields are present; a partial set fails closed
            // rather than registering a client-only factory that can
            // never listen ("missing CDN origin configuration").
            let factory = match (&cdn.origin_cert, &cdn.origin_key, &cdn.origin_path) {
                (None, None, None) => factory,
                (Some(cert), Some(origin_key), Some(path)) => {
                    let chain_pem =
                        read_text(&base.join(cert), "trust.cdn.origin_cert", MAX_CERT_BYTES)?;
                    warn_if_private_key_permissions_too_open(
                        &base.join(origin_key),
                        "trust.cdn.origin_key",
                    );
                    let origin_key_pem = read_text(
                        &base.join(origin_key),
                        "trust.cdn.origin_key",
                        MAX_PRIVATE_KEY_BYTES,
                    )?;
                    factory
                        .with_listener_pem(&chain_pem, &origin_key_pem, path, move |node| {
                            (node == own_node).then_some(own_key)
                        })
                        .map_err(|_| TrustError::invalid("trust.cdn.origin_cert"))?
                }
                _ => return Err(TrustError::invalid("trust.cdn.origin_cert")),
            };
            registry.register(Arc::new(factory));
        }
        Ok(registry)
    }
}

impl PrivateTrust {
    fn build(&self, base: &Path, local_node: Uuid) -> Result<TlsTransportModule, TrustError> {
        let panel_pem = read_text(
            &base.join(&self.panel_key),
            "trust.private.panel_key",
            MAX_CERT_BYTES,
        )?;
        let panel = public_key_from_pem(&panel_pem)
            .map_err(|_| TrustError::invalid("trust.private.panel_key"))?;
        let crl = Arc::new(CrlVerifier::new(panel));
        let crl_path = base.join(&self.crl);
        let snapshot = CrlFile::load(&crl_path)?;
        crl.update(&snapshot)
            .map_err(|_| TrustError::invalid("trust.private.crl"))?;

        let ca = read_text(&base.join(&self.ca), "trust.private.ca", MAX_CERT_BYTES)?;
        ca_roots(&ca).map_err(|_| TrustError::invalid("trust.private.ca"))?;
        let certificate = read_text(
            &base.join(&self.certificate),
            "trust.private.certificate",
            MAX_CERT_BYTES,
        )?;
        warn_if_private_key_permissions_too_open(
            &base.join(&self.key_der),
            "trust.private.key_der",
        );
        let key = read_limited(
            &base.join(&self.key_der),
            "trust.private.key_der",
            MAX_PRIVATE_KEY_BYTES,
        )?;
        let identity = NodeCertificate::from_pem(&certificate, &key)
            .map_err(|_| TrustError::invalid("trust.private.certificate"))?;

        verify_assigned_node(&identity, *local_node.as_bytes())
            .map_err(|_| TrustError::invalid("trust.private.certificate"))?;
        let policy = MtlsPeerPolicy::new(Arc::clone(&crl));
        let (client, server_verifier) = policy
            .client_config_with_verifier(&ca, &identity)
            .map_err(|_| TrustError::invalid("trust.private.certificate"))?;
        let now = client
            .time_provider
            .current_time()
            .ok_or_else(|| TrustError::invalid("trust.private.certificate"))?;
        let name = node_dns_name(*local_node.as_bytes())
            .try_into()
            .map_err(|_| TrustError::invalid("local_node"))?;
        // Validate both uses of this leaf with the same policy used for peer handshakes.
        let leaf = identity.certificate_der();
        server_verifier
            .verify_server_cert(leaf, &[], &name, &[], now)
            .map_err(|_| TrustError::invalid("trust.private.certificate"))?;
        let (_, client_verifier) = policy
            .server_config_with_verifier(&ca, &identity)
            .map_err(|_| TrustError::invalid("trust.private.certificate"))?;
        client_verifier
            .verify_client_cert(leaf, &[], now)
            .map_err(|_| TrustError::invalid("trust.private.certificate"))?;
        let module = TlsTransportModule::new(&policy, &ca, &identity)
            .map_err(|_| TrustError::invalid("trust.private"))?;
        // Start polling only after startup validation succeeded, so a
        // failed build never leaves a reload task behind.
        spawn_crl_reload(Arc::clone(&crl), crl_path);
        Ok(module)
    }
}

impl CrlFile {
    fn load(path: &Path) -> Result<CrlSnapshot, TrustError> {
        // TOML diagnostics can include source lines. A misconfigured path may point at a key.
        let crl: Self = toml::from_str(&read_text(path, "trust.private.crl", MAX_CRL_BYTES)?)
            .map_err(|_| TrustError::invalid("trust.private.crl"))?;
        Ok(CrlSnapshot {
            crl_version: crl.crl_version,
            issued_at: crl.issued_at,
            next_update: crl.next_update,
            revoked_serials: crl.revoked_serials,
            signature: crl
                .signature
                .try_into()
                .map_err(|_| TrustError::invalid("trust.private.crl"))?,
        })
    }
}

/// One CRL reload step: load the snapshot at `crl_path` and install it in
/// `crl` when the panel signature, version, `issued_at`, and freshness
/// checks pass. An equal snapshot is a successful no-op. On any failure
/// the previously installed snapshot is kept, a warning carrying only the
/// redacted [`TrustError`] is logged, and the error is returned so callers
/// (and tests) can observe it without sleeping through a poll interval.
///
/// The file is read on a blocking task because loading is bounded
/// synchronous I/O. Errors never include file contents or paths.
pub async fn poll_crl_once(crl: &CrlVerifier, crl_path: &Path) -> Result<(), TrustError> {
    let path = crl_path.to_path_buf();
    let loaded = tokio::task::spawn_blocking(move || CrlFile::load(&path)).await;
    let result = match loaded {
        Ok(loaded) => loaded.and_then(|snapshot| {
            crl.update(&snapshot)
                .map_err(|_| TrustError::invalid("trust.private.crl"))
        }),
        Err(_) => Err(TrustError::invalid("trust.private.crl")),
    };
    if let Err(error) = &result {
        tracing::warn!(
            error = %error,
            "CRL reload failed; keeping previous snapshot"
        );
    }
    result
}

/// Poll `crl_path` into `crl` every [`CRL_RELOAD_INTERVAL`] for the
/// lifetime of the current Tokio runtime. Called outside a runtime
/// (sync unit tests, embedding) it deliberately spawns nothing: the
/// startup snapshot installed by `build` then remains in force until
/// restart or an explicit [`poll_crl_once`] call.
fn spawn_crl_reload(crl: Arc<CrlVerifier>, crl_path: PathBuf) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(CRL_RELOAD_INTERVAL).await;
            // poll_crl_once logs failures and keeps the previous snapshot.
            let _ = poll_crl_once(&crl, &crl_path).await;
        }
    });
}

/// Reads at most `max + 1` bytes so an oversized (or special) file is rejected
/// without being loaded whole. Chunked reads also avoid trusting a size hint
/// from metadata when preallocating. The returned buffer is wiped on drop;
/// the staging chunk is cleared after each read so no second copy of the
/// file contents lingers on the stack.
fn read_limited(
    path: &Path,
    field: &'static str,
    max: u64,
) -> Result<Zeroizing<Vec<u8>>, TrustError> {
    let mut reader = File::open(path)
        .map_err(|error| TrustError::Read {
            field,
            kind: error.kind(),
        })?
        .take(max + 1);
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let count = reader.read(&mut chunk).map_err(|error| TrustError::Read {
            field,
            kind: error.kind(),
        })?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
        chunk[..count].fill(0);
    }
    if reader.limit() == 0 {
        return Err(TrustError::TooLarge { field });
    }
    Ok(Zeroizing::new(bytes))
}

fn read_text(path: &Path, field: &'static str, max: u64) -> Result<Zeroizing<String>, TrustError> {
    let mut bytes = read_limited(path, field, max)?;
    // Move the bytes out (leaving an empty, harmless buffer to be wiped on
    // drop) so the `String` can take ownership without an unzeroed copy; on
    // the error path the rejected bytes are explicitly cleared first.
    let raw = std::mem::take(&mut *bytes);
    match String::from_utf8(raw) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            let mut rejected = error.into_bytes();
            rejected.fill(0);
            Err(TrustError::Read {
                field,
                kind: io::ErrorKind::InvalidData,
            })
        }
    }
}

/// Warns when a private-key file is readable by group or other users. The
/// check never fails startup: permission policy belongs to the operator's
/// deployment, and the key may legitimately be provisioned read-only for a
/// service account by the root user.
#[cfg(unix)]
fn warn_if_private_key_permissions_too_open(path: &Path, field: &'static str) {
    use std::os::unix::fs::PermissionsExt;

    match std::fs::metadata(path) {
        Ok(metadata) => {
            let mode = metadata.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    field,
                    mode = format!("{:04o}", mode),
                    "private key file permissions allow group or other access"
                );
            }
        }
        Err(error) => {
            tracing::warn!(
                field,
                kind = ?error.kind(),
                "cannot inspect private key file permissions"
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_private_key_permissions_too_open(_path: &Path, _field: &'static str) {}

#[cfg(test)]
mod tests {
    use super::{CrlFile, TrustConfig};
    use std::collections::HashMap;
    use std::time::SystemTime;

    #[test]
    fn private_trust_requires_an_explicit_wss_path() {
        let fields = "[private]\nca = 'ca.pem'\ncertificate = 'leaf.pem'\n\
                      key_der = 'key.der'\npanel_key = 'panel.pem'\ncrl = 'crl.toml'\n";
        assert!(toml::from_str::<TrustConfig>(fields).is_err());
        for path in ["/", "/relay"] {
            let text = format!("{fields}wss_path = '{path}'\n");
            let config: TrustConfig = toml::from_str(&text).unwrap();
            assert_eq!(config.private.unwrap().wss_path, path);
        }
    }

    #[test]
    fn crl_requires_next_update_at_parse_time() {
        let fields = "crl_version = 1\nissued_at = 100\nrevoked_serials = []\nsignature = []\n";
        assert!(toml::from_str::<CrlFile>(fields).is_err());
        let crl: CrlFile = toml::from_str(&format!("{fields}next_update = 200\n")).unwrap();
        assert_eq!(crl.next_update, 200);
    }

    #[tokio::test]
    async fn cdn_origin_fields_wire_listener_and_partial_fails_closed() {
        use relvo_crypto::ca::RootCa;
        use relvo_crypto::ed25519::{generate_keypair, private_key_to_pem};
        use relvo_transport::ListenerConfig;

        let dir = std::env::temp_dir().join(format!("relvo-trust-cdn-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let root = RootCa::generate("CDN trust test CA", SystemTime::now().into()).unwrap();
        std::fs::write(dir.join("ca.pem"), root.certificate_pem()).unwrap();
        let signer = generate_keypair().unwrap();
        std::fs::write(
            dir.join("signing.pem"),
            private_key_to_pem(&signer).unwrap(),
        )
        .unwrap();
        let server_key = generate_keypair().unwrap();
        let leaf = root
            .issue_node_for_key(
                [3; 16],
                &["cdn.example.test"],
                &[],
                SystemTime::now().into(),
                &server_key.verifying_key(),
            )
            .unwrap();
        std::fs::write(dir.join("origin.pem"), leaf.pem()).unwrap();
        std::fs::write(
            dir.join("origin-key.pem"),
            private_key_to_pem(&server_key).unwrap(),
        )
        .unwrap();
        let node = uuid::Uuid::from_u128(7);
        let full = "[cdn]\nca = 'ca.pem'\nsigning_key = 'signing.pem'\norigin_cert = 'origin.pem'\norigin_key = 'origin-key.pem'\norigin_path = '/relay'\n";
        let config: TrustConfig = toml::from_str(full).unwrap();
        let registry = config.build(&dir, node).unwrap();
        let listener = registry
            .listen(&ListenerConfig {
                scheme: "cdn_wss".to_owned(),
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                tls_server_name: Some("cdn.example.test".to_owned()),
                pro_extensions: HashMap::new(),
            })
            .await
            .unwrap();
        assert_eq!(listener.local_addr().unwrap().ip().to_string(), "127.0.0.1");
        drop(listener);
        let partial =
            "[cdn]\nca = 'ca.pem'\nsigning_key = 'signing.pem'\norigin_cert = 'origin.pem'\n";
        let config: TrustConfig = toml::from_str(partial).unwrap();
        let Err(error) = config.build(&dir, node) else {
            panic!("partial CDN origin must fail closed")
        };
        assert!(
            error.field().contains("cdn"),
            "partial origin must fail closed, got {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
