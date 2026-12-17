//! Silent certificate rotation (`CertRenewRequest`/`CertRenewResponse`,
//! frozen proto `upgrade.proto`): the panel re-issues the node cert
//! under the *same* enrolled Ed25519 key once remaining validity
//! drops below 29 days (panel `RENEWAL_REMAINING_THRESHOLD`, mirrored
//! here), and the agent swaps the live identity's certificate
//! material in place — every `Arc<EnrolledIdentity>` holder (control
//! dialer, tunnel factory, supervisor) picks the new cert up on its
//! next dial without re-assembly. The signing key never rotates.
//!
//! Safety order in [`apply_response`] is strict: validate the
//! response certificate (assigned-node SAN, SPKI == enrolled
//! pubkey, CA bundle parses — the exact `build_identity` checks
//! enrollment uses) BEFORE persisting, persist (0600) BEFORE the
//! in-memory swap, and retain the old certificate on any failure
//! (never swap-then-validate).

use std::path::Path;
use std::time::SystemTime;

use relvo_crypto::ed25519::private_key_to_pem;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{CertRenewResponse, ControlEnvelope};

use super::{EnrollError, EnrolledIdentity, PersistedIdentity, build_identity, persist_identity};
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

/// Validate → persist → swap a panel `CertRenewResponse` into the
/// live identity. `config`/`base` locate the state directory for
/// the 0600 persist (same resolution as enrollment).
///
/// The response's `expires_at_unix` is advisory: the cached
/// expiry always comes from the validated certificate's own
/// `not_after`. An empty `ca_bundle_pem` means "CA unchanged"
/// and reuses the current bundle; a non-empty bundle replaces
/// it (both forms are validated by `build_identity`).
pub fn apply_response(
    identity: &EnrolledIdentity,
    resp: &CertRenewResponse,
    config: &AgentConfig,
    base: &Path,
) -> Result<(), RenewError> {
    if resp.cert_pem.trim().is_empty() {
        return Err(RenewError::InvalidResponse);
    }
    let key_pem =
        private_key_to_pem(&identity.signing_key).map_err(|_| RenewError::InvalidResponse)?;
    let ca_bundle_pem = if resp.ca_bundle_pem.trim().is_empty() {
        identity.ca_bundle_pem().as_str().to_owned()
    } else {
        resp.ca_bundle_pem.clone()
    };
    let candidate = PersistedIdentity {
        node_id: identity.node_id,
        cert_pem: resp.cert_pem.clone(),
        ca_bundle_pem,
        agent_endpoints: identity.agent_endpoints.clone(),
        expires_at: None,
    };
    // Full enrollment validation (SAN node match, SPKI pin ==
    // enrolled pubkey, CA roots parse, checked serial/expiry)
    // BEFORE anything is persisted or swapped.
    let validated = build_identity(&candidate, &identity.signing_key, key_pem.as_str())
        .map_err(|_| RenewError::InvalidResponse)?;
    persist_identity(config, base, &candidate, key_pem.as_bytes())?;
    identity.swap_cert_from(&validated);
    Ok(())
}
