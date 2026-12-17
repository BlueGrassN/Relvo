//! Enroll wire DTO mirrors (panel-core `dto::node` field-for-field).
//! Extracted from `enroll.rs` for the per-file line cap.

use std::fmt;
use std::sync::{Arc, RwLock};

use relvo_crypto::Zeroizing;
use relvo_crypto::ca::{NodeCertificate, certificate_expiry_unix};
use relvo_crypto::ed25519::SigningKey;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use super::{EnrollError, csr};

/// Secret string for the wire: zeroizing storage, `[REDACTED]`
/// `Debug`, plaintext only in `Serialize` (sent exactly once).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub(super) fn from_zeroizing(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    /// Borrow the secret. Callers must never log the result.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(Self::new(value))
    }
}

/// Enroll request mirror of panel-core `dto::node::EnrollRequest`.
#[derive(Clone, Serialize)]
pub struct EnrollRequest {
    pub token: SecretString,
    pub ed25519_pubkey: String,
    pub csr_pem: String,
}

impl fmt::Debug for EnrollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollRequest")
            .field("token", &"[REDACTED]")
            .field("ed25519_pubkey", &self.ed25519_pubkey)
            .field("csr_pem", &self.csr_pem)
            .finish()
    }
}

/// Enroll response mirror of panel-core `dto::node::EnrollResponse`.
/// Unknown fields are tolerated for forward compatibility (the
/// panel DTO is the frozen side; this client mirrors its fields).
#[derive(Clone, Debug, Deserialize)]
pub struct EnrollResponse {
    /// Optional signed, node-scoped grant. Renewed on the mTLS control link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_grant: Option<String>,
    pub node_id: Uuid,
    pub cert_pem: String,
    pub ca_bundle_pem: String,
    pub agent_endpoints: Vec<String>,
    /// RFC3339 expiry string as issued; renewal decisions use
    /// unix-second helpers below when the caller supplies them.
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// Panel success envelope (`ApiResponse<T>`), for unwrapping.
#[derive(Debug, Deserialize)]
pub(super) struct Enveloped<T> {
    pub(super) data: T,
}
/// Material persisted by a successful enrollment.
pub struct PersistedIdentity {
    pub node_id: Uuid,
    pub cert_pem: String,
    pub ca_bundle_pem: String,
    pub agent_endpoints: Vec<String>,
    pub expires_at: Option<String>,
}

impl fmt::Debug for PersistedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedIdentity")
            .field("node_id", &self.node_id)
            .field("cert_pem", &format!("[{} bytes]", self.cert_pem.len()))
            .field(
                "ca_bundle_pem",
                &format!("[{} bytes]", self.ca_bundle_pem.len()),
            )
            .field("agent_endpoints", &self.agent_endpoints)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Rotatable certificate material behind one interior lock: the
/// (certificate, CA bundle, serial, expiry) tuple is swapped as a
/// single unit on silent renewal, so a dialer loading the bundle
/// once can never observe a new cert paired with the old CA (or
/// vice versa). `ArcSwap` would express the same read-mostly
/// pattern, but the agent crate has no `arc-swap` dependency edge
/// and this slice must not add one; `RwLock<Arc<…>>` gives the
/// same snapshot semantics (writers are rare: enroll + renewal).
struct CertState {
    certificate: Arc<NodeCertificate>,
    ca_bundle_pem: Arc<String>,
    serial_hex: String,
    expires_at_unix: i64,
}

/// Live enrolled identity: everything the control connection needs.
///
/// `node_id`/`signing_key` never change (renewal re-issues under
/// the same enrolled key). Certificate + CA bundle + serial/expiry
/// live in an interior cell ([`CertState`]) so `Arc<EnrolledIdentity>`
/// holders (dialer, tunnel factory, supervisor) observe silent
/// rotation without re-assembly: read via [`Self::certificate`] /
/// [`Self::ca_bundle_pem`] / [`Self::serial_hex`] /
/// [`Self::expires_at_unix`] (per dial/request, never cached by
/// callers across a renewal).
pub struct EnrolledIdentity {
    pub node_id: Uuid,
    pub signing_key: SigningKey,
    cert_state: RwLock<Arc<CertState>>,
    session_extension:
        std::sync::OnceLock<(&'static str, tokio::sync::watch::Sender<Option<Vec<u8>>>)>,
    pub agent_endpoints: Vec<String>,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "summary-only debug; cert material redacted, interior cell summarized"
)]
impl fmt::Debug for EnrolledIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.cert_state_snapshot();
        f.debug_struct("EnrolledIdentity")
            .field("node_id", &self.node_id)
            .field("signing_key", &"[REDACTED]")
            .field("certificate", &"[REDACTED]")
            .field(
                "ca_bundle_pem",
                &format!("[{} bytes]", state.ca_bundle_pem.len()),
            )
            .field("serial_hex", &state.serial_hex)
            .field("expires_at_unix", &state.expires_at_unix)
            .field("agent_endpoints", &self.agent_endpoints)
            .finish()
    }
}

impl EnrolledIdentity {
    /// Receive edition-specific updates only over an authenticated control link.
    pub fn subscribe_session_extension(
        &self,
        key: &'static str,
    ) -> tokio::sync::watch::Receiver<Option<Vec<u8>>> {
        let (_, tx) = self
            .session_extension
            .get_or_init(|| (key, tokio::sync::watch::channel(None).0));
        tx.subscribe()
    }

    pub(crate) fn receive_extension(&self, message: &relvo_proto::v1::ControlEnvelope) {
        if let Some((key, tx)) = self.session_extension.get()
            && let Some(value) = message.pro_extensions.get(*key)
            && value.len() <= 8192
        {
            tx.send_if_modified(|existing| {
                if existing.as_ref() == Some(value) {
                    return false;
                }
                *existing = Some(value.clone());
                true
            });
        }
    }

    /// Node id as hyphenated UUID text (proto `AuthResponse.node_id`
    /// and panel DTOs use this form).
    #[must_use]
    pub fn node_id_string(&self) -> String {
        self.node_id.to_string()
    }

    fn cert_state_snapshot(&self) -> Arc<CertState> {
        self.cert_state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn store_cert_state(&self, state: Arc<CertState>) {
        *self
            .cert_state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
    }

    /// Assemble an identity from already-validated parts, deriving
    /// serial/expiry from the certificate DER (best-effort: an
    /// unparseable cert yields `""`/`0`, which renewal scheduling
    /// treats as due-now; the enrollment path uses the checked
    /// [`Self::with_cert_meta`] instead and fails closed).
    #[must_use]
    pub fn new(
        node_id: Uuid,
        signing_key: SigningKey,
        certificate: NodeCertificate,
        ca_bundle_pem: String,
        agent_endpoints: Vec<String>,
    ) -> Self {
        let der = certificate.certificate_der().as_ref();
        let serial_hex = relvo_crypto::crl::certificate_serial_hex(der).unwrap_or_default();
        let expires_at_unix = certificate_expiry_unix(certificate.certificate_der()).unwrap_or(0);
        Self::with_cert_meta(
            node_id,
            signing_key,
            certificate,
            ca_bundle_pem,
            agent_endpoints,
            serial_hex,
            expires_at_unix,
        )
    }

    /// Assemble with caller-verified serial/expiry (enrollment and
    /// renewal-validation paths extract both under `?`).
    #[must_use]
    pub(crate) fn with_cert_meta(
        node_id: Uuid,
        signing_key: SigningKey,
        certificate: NodeCertificate,
        ca_bundle_pem: String,
        agent_endpoints: Vec<String>,
        serial_hex: String,
        expires_at_unix: i64,
    ) -> Self {
        Self {
            node_id,
            signing_key,
            session_extension: std::sync::OnceLock::new(),
            cert_state: RwLock::new(Arc::new(CertState {
                certificate: Arc::new(certificate),
                ca_bundle_pem: Arc::new(ca_bundle_pem),
                serial_hex,
                expires_at_unix,
            })),
            agent_endpoints,
        }
    }

    /// Current node certificate (snapshot clone; re-read per dial).
    #[must_use]
    pub fn certificate(&self) -> Arc<NodeCertificate> {
        self.cert_state_snapshot().certificate.clone()
    }

    /// Current leaf DER (owned clone of the live certificate).
    #[must_use]
    pub fn certificate_der(&self) -> CertificateDer<'static> {
        self.certificate().certificate_der().clone()
    }

    /// Current CA bundle PEM (snapshot clone; re-read per dial).
    #[must_use]
    pub fn ca_bundle_pem(&self) -> Arc<String> {
        self.cert_state_snapshot().ca_bundle_pem.clone()
    }

    /// Current certificate serial (lowercase hex, CRL canonical).
    #[must_use]
    pub fn serial_hex(&self) -> String {
        self.cert_state_snapshot().serial_hex.clone()
    }

    /// Current certificate `not_after` as unix seconds (0 = unknown).
    #[must_use]
    pub fn expires_at_unix(&self) -> i64 {
        self.cert_state_snapshot().expires_at_unix
    }

    /// Atomically swap in a validated renewal's cert material.
    /// Same-crate renewal path only; validation and persistence
    /// happen before this call (see `enroll::renew::apply_response`).
    pub(crate) fn swap_cert_from(&self, validated: &EnrolledIdentity) {
        let state = validated.cert_state_snapshot();
        self.store_cert_state(state);
    }

    /// Build a `CertRenewRequest` envelope payload for a fresh CSR
    /// under the enrolled key (sent via the conn sender by runtime).
    pub fn cert_renew_request(
        &self,
        current_serial_hex: &str,
    ) -> Result<relvo_proto::v1::CertRenewRequest, EnrollError> {
        let csr_pem = csr::mint_csr_pem(&self.signing_key).map_err(|_| EnrollError::InvalidKey)?;
        Ok(relvo_proto::v1::CertRenewRequest {
            node_id: self.node_id_string(),
            csr_pem,
            current_serial_hex: current_serial_hex.to_string(),
        })
    }
}
