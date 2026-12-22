//! Silent certificate rotation (`CertRenewRequest`/`CertRenewResponse`,
//! frozen proto `upgrade.proto`): the panel re-issues the node cert
//! under the *same* enrolled Ed25519 key once remaining validity
//! drops below 29 days (panel `RENEWAL_REMAINING_THRESHOLD`, mirrored
//! here), and the agent swaps the live identity's certificate
//! material in place — every `Arc<EnrolledIdentity>` holder (control
//! dialer, tunnel factory, supervisor) picks the new cert up on its
//! next dial without re-assembly. The signing key never rotates.
//!
//! [`apply_response`] checks the enrolled key and node, both leaf
//! usages, issuer continuity and validity before writing either
//! file. Only a successful persist publishes a new identity.

use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use relvo_crypto::ed25519::private_key_to_pem;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{CertRenewResponse, ControlEnvelope};

use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier};
use rustls::pki_types::{ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;

use super::{EnrollError, EnrolledIdentity, PersistedIdentity, build_identity, persist};
use crate::config::AgentConfig;

/// Renewal threshold mirrored from panel-core
/// `services::ca::RENEWAL_REMAINING_THRESHOLD` (29 days): node
/// certs live 30 days, so a 24h check silently renews a cert
/// older than ~24h.
pub const RENEWAL_REMAINING_THRESHOLD_SECS: i64 = 29 * 24 * 60 * 60;

/// Redacted renewal-apply failure. No variant carries certificate
/// material; the retained old certificate keeps the agent online.
#[derive(Debug, thiserror::Error)]
pub enum RenewError {
    /// Response empty/malformed, or its certificate failed the
    /// enrollment validation path (SAN/SPKI/CA).
    #[error("certificate renewal response failed validation; current certificate retained")]
    InvalidResponse,
    /// Persisting the renewed identity failed (coarse class only).
    #[error("persisting renewed certificate failed: {0}")]
    Persist(#[from] EnrollError),
}

fn now_unix(now: SystemTime) -> i64 {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// True when the identity's cached expiry is within the panel's
/// 29-day renewal threshold at `now` (unknown expiry `0` counts
/// as due: a fresh CSR is the only safe recovery).
#[must_use]
pub fn is_due(identity: &EnrolledIdentity, now: SystemTime) -> bool {
    super::needs_renewal_at(
        identity.expires_at_unix(),
        now_unix(now),
        RENEWAL_REMAINING_THRESHOLD_SECS,
    )
}

/// Build the unsolicited renewal-request envelope when due
/// (`None` = not due, or CSR minting failed — loud error logged,
/// retry next tick). Supervisor-owned cadence/in-flight bounding
/// stays in the supervisor; this helper only decides due-ness
/// and shapes the wire envelope.
#[must_use]
pub fn renewal_envelope(
    identity: &EnrolledIdentity,
    now: SystemTime,
    now_unix_secs: i64,
) -> Option<ControlEnvelope> {
    if !is_due(identity, now) {
        return None;
    }
    match identity.cert_renew_request(&identity.serial_hex()) {
        Ok(request) => Some(ControlEnvelope {
            msg_id: uuid::Uuid::new_v4().to_string(),
            sent_at_unix: now_unix_secs,
            payload: Some(Payload::CertRenewRequest(request)),
            ..Default::default()
        }),
        Err(error) => {
            tracing::error!(error = %error, "certificate renewal CSR minting failed; will retry");
            None
        }
    }
}

/// Renewal can add a new root only during the dual-root overlap. The
/// active root comes first in the panel's bundle. Verify the new leaf
/// against that issuer in both of its actual transport roles.
fn validate_rotation(
    current: &EnrolledIdentity,
    next: &EnrolledIdentity,
) -> Result<(), RenewError> {
    let invalid = |_| RenewError::InvalidResponse;
    if next.serial_hex() == current.serial_hex()
        || next.expires_at_unix() <= current.expires_at_unix()
    {
        return Err(RenewError::InvalidResponse);
    }
    let previous =
        relvo_crypto::provisioned::ca_roots(&current.ca_bundle_pem()).map_err(invalid)?;
    let roots = relvo_crypto::provisioned::ca_roots(&next.ca_bundle_pem()).map_err(invalid)?;
    if roots.len() > 2 || !roots.roots.contains(&previous.roots[0]) {
        return Err(RenewError::InvalidResponse);
    }
    validate_issuer(next, roots)
}

#[expect(
    deprecated,
    reason = "Use the same ring provider as enrollment and private TLS"
)]
fn validate_issuer(
    next: &EnrolledIdentity,
    mut roots: rustls::RootCertStore,
) -> Result<(), RenewError> {
    roots.roots.truncate(1);
    let roots = Arc::new(roots);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
        .build()
        .map_err(|_| RenewError::InvalidResponse)?;
    let client = WebPkiClientVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|_| RenewError::InvalidResponse)?;
    let name = ServerName::try_from(relvo_crypto::ca::node_dns_name(*next.node_id.as_bytes()))
        .map_err(|_| RenewError::InvalidResponse)?;
    let now = UnixTime::now();
    let der = next.certificate_der();
    server
        .verify_server_cert(&der, &[], &name, &[], now)
        .map_err(|_| RenewError::InvalidResponse)?;
    client
        .verify_client_cert(&der, &[], now)
        .map_err(|_| RenewError::InvalidResponse)?;
    Ok(())
}

/// Validate → persist → swap a panel `CertRenewResponse` into the
/// live identity. `config`/`base` locate the state directory for
/// the 0600 persist (same resolution as enrollment).
///
/// Use the verified certificate's own expiry. The current protocol
/// delivers the complete trust bundle on every renewal.
pub fn apply_response(
    identity: &EnrolledIdentity,
    resp: &CertRenewResponse,
    config: &AgentConfig,
    base: &Path,
) -> Result<(), RenewError> {
    let _guard = identity
        .renewal
        .lock()
        .map_err(|_| RenewError::InvalidResponse)?;
    if resp.cert_pem.trim().is_empty()
        || resp.ca_bundle_pem.trim().is_empty()
        || resp.cert_pem.len() as u64 > persist::MAX_CERT_BYTES
        || resp.ca_bundle_pem.len() as u64 > persist::MAX_CERT_BYTES
    {
        return Err(RenewError::InvalidResponse);
    }
    let key_pem =
        private_key_to_pem(&identity.signing_key).map_err(|_| RenewError::InvalidResponse)?;
    let candidate = PersistedIdentity {
        node_id: identity.node_id,
        cert_pem: resp.cert_pem.clone(),
        ca_bundle_pem: resp.ca_bundle_pem.clone(),
        agent_endpoints: identity.agent_endpoints.clone(),
        expires_at: None,
    };
    // Full enrollment validation (SAN node match, SPKI pin ==
    // enrolled pubkey, CA roots parse, checked serial/expiry)
    // BEFORE anything is persisted or swapped.
    let validated = build_identity(&candidate, &identity.signing_key, key_pem.as_str())
        .map_err(|_| RenewError::InvalidResponse)?;
    validate_rotation(identity, &validated)?;
    // Never rewrite the signing key, node ID or independently updated
    // control endpoints. The expanded trust bundle still accepts the
    // previous issuer if a restart lands between the two atomic writes.
    let old_bundle = identity.ca_bundle_pem();
    let ca = config.identity.ca_path(base);
    let cert = config.identity.cert_path(base);
    let changed = old_bundle.as_str() != candidate.ca_bundle_pem;
    if changed {
        persist::write_secret_file(&ca, candidate.ca_bundle_pem.as_bytes())?;
    }
    if let Err(error) = persist::write_secret_file(&cert, candidate.cert_pem.as_bytes()) {
        if changed {
            persist::write_secret_file(&ca, old_bundle.as_bytes())?;
        }
        return Err(error.into());
    }
    identity.swap_cert_from(&validated);
    Ok(())
}

/// A panel-signed trust update may add or remove a secondary root. It
/// cannot replace the issuer of a live leaf without a validated renewal.
pub(crate) fn apply_trust(
    identity: &EnrolledIdentity,
    bundle: &str,
    config: &AgentConfig,
    base: &Path,
) -> Result<(), RenewError> {
    let _lock = identity
        .renewal
        .lock()
        .map_err(|_| RenewError::InvalidResponse)?;
    if bundle.len() as u64 > persist::MAX_CERT_BYTES {
        return Err(RenewError::InvalidResponse);
    }
    let roots =
        relvo_crypto::provisioned::ca_roots(bundle).map_err(|_| RenewError::InvalidResponse)?;
    let known = relvo_crypto::provisioned::ca_roots(&identity.ca_bundle_pem())
        .map_err(|_| RenewError::InvalidResponse)?;
    if roots.len() > 2
        || roots.roots[0] != known.roots[0]
        || (roots.len() == 2 && roots.roots[0] == roots.roots[1])
    {
        return Err(RenewError::InvalidResponse);
    }
    validate_issuer(identity, roots)?;
    persist::write_secret_file(&config.identity.ca_path(base), bundle.as_bytes())?;
    identity.swap_trust(bundle.to_owned());
    Ok(())
}
