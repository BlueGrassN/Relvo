//! Wire-CRL application seam (audit P0-4, frozen contract for the
//! supervisor slice): verify a proto `CrlUpdate` against the trusted
//! cluster epoch and panel key via the epoch-bound wire signature,
//! then install it into the shared [`CrlVerifier`].
//!
//! Wiring: the supervisor builds one [`CrlApplyTarget`] from
//! `AgentRuntime::crl_verifier()` and installs it on the control
//! loop (`ControlLoop::set_crl_target`); `conn::handle` then consumes
//! `CrlUpdate` envelopes itself (never forwarding them unverified to
//! the generic handler) and calls [`CrlApplyTarget::apply`].

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use relvo_crypto::CryptoError;
use relvo_crypto::crl::{CrlVerifier, MAX_CRL_AGE_SECS};
use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::CrlUpdate;
use thiserror::Error;
use tracing::error;

/// Size cap for the persisted wire-CRL JSON (bounded read).
pub const WIRE_SNAPSHOT_MAX_BYTES: u64 = 256 * 1024;

/// Failure to apply a wire `CrlUpdate`. No variant carries key
/// material, serial contents, or raw OS/crypto text beyond the
/// wrapped [`CryptoError`] classification.
#[derive(Debug, Error)]
pub enum CrlApplyError {
    /// Epoch-bound signature did not verify under the panel key.
    #[error("crl signature verification failed")]
    BadSignature,
    /// Update epoch is empty or differs from the trusted epoch.
    #[error("crl epoch mismatch")]
    EpochMismatch,
    /// `Version`/`issued_at` did not advance past the installed snapshot.
    #[error("crl version stale")]
    StaleVersion,
    /// Another crypto-layer rejection (canonical serials, limits, ...).
    #[error("crl crypto error: {0}")]
    Crypto(#[from] CryptoError),
    /// `issued_at_unix` is older than the maximum CRL age.
    #[error("crl expired")]
    Expired,
}

/// Failure to seed a verifier from the persisted wire snapshot.
/// Display carries only coarse classifications — never file contents.
#[derive(Debug, Error)]
pub enum CrlSeedError {
    #[error("persisted wire crl read failed")]
    Io(#[from] std::io::Error),
    #[error("persisted wire crl exceeds size cap")]
    TooLarge,
    #[error("persisted wire crl corrupt")]
    Corrupt,
    #[error("persisted wire crl expired")]
    Expired,
    #[error("persisted wire crl rejected: {0}")]
    Crypto(#[from] CryptoError),
}

fn seed_corrupt<T>() -> Result<T, CrlSeedError> {
    Err(CrlSeedError::Corrupt)
}

/// Persist one verified wire snapshot as JSON
/// `{epoch, version, issued_at_unix, revoked_serial_hex,
/// panel_signature_hex}` at `path` (0600, write-tmp + rename +
/// fsync file and parent dir, mirroring `enroll::persist`).
/// The data is public (panel-signed) but still lands 0600: the
/// state dir is the agent's private area.
fn persist_wire_snapshot(path: &Path, epoch: &str, upd: &CrlUpdate) -> Result<(), String> {
    let value = serde_json::json!({
        "epoch": epoch,
        "version": upd.crl_version,
        "issued_at_unix": upd.issued_at_unix,
        "revoked_serial_hex": upd.revoked_serial_hex,
        "panel_signature_hex": crate::proxy_dial::hex_encode(&upd.panel_signature),
    });
    let bytes = serde_json::to_vec(&value).map_err(|_| "wire crl encode failed".to_owned())?;
    crate::enroll::persist::write_secret_file(path, &bytes)
        .map_err(|_| "wire crl persist write failed".to_owned())?;
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = std::fs::File::open(parent)
    {
        dir.sync_all()
            .map_err(|_| "wire crl persist dir sync failed".to_owned())?;
    }
    Ok(())
}

/// Boot seeding: load `<state_dir>/crl-wire.json` (bounded read,
/// `take(MAX + 1)`), reject corrupt/oversized/expired content,
/// and install it into `verifier` under the pinned panel key.
/// Returns `Ok(None)` when no file exists (fresh boot — the
/// control-plane unseeded exemption covers the first dial), else
/// the seeded version. The epoch-bound signature is re-verified
/// inside [`CrlVerifier::update_wire`], so a tampered file fails
/// closed here and the caller starts empty with a loud error.
pub fn seed_verifier_from_wire_file(
    verifier: &CrlVerifier,
    path: &Path,
    panel_key: &VerifyingKey,
) -> Result<Option<u64>, CrlSeedError> {
    Ok(load_verified(verifier, path, panel_key)?.map(|(version, _)| version))
}

#[derive(Debug)]
struct VerifiedList {
    epoch: String,
    issued_at: i64,
}

fn load_verified(
    verifier: &CrlVerifier,
    path: &Path,
    panel_key: &VerifyingKey,
) -> Result<Option<(u64, VerifiedList)>, CrlSeedError> {
    if !path.exists() {
        return Ok(None);
    }
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(WIRE_SNAPSHOT_MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > WIRE_SNAPSHOT_MAX_BYTES {
        return Err(CrlSeedError::TooLarge);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| CrlSeedError::Corrupt)?;
    let epoch = value
        .get("epoch")
        .and_then(serde_json::Value::as_str)
        .filter(|epoch| !epoch.is_empty())
        .ok_or(CrlSeedError::Corrupt)?;
    let version = value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .ok_or(CrlSeedError::Corrupt)?;
    let issued_at_unix = value
        .get("issued_at_unix")
        .and_then(serde_json::Value::as_i64)
        .ok_or(CrlSeedError::Corrupt)?;
    let serials_value = value
        .get("revoked_serial_hex")
        .and_then(serde_json::Value::as_array)
        .ok_or(CrlSeedError::Corrupt)?;
    let mut serials = Vec::with_capacity(serials_value.len());
    for serial in serials_value {
        match serial.as_str() {
            Some(serial) => serials.push(serial.to_owned()),
            None => return seed_corrupt(),
        }
    }
    let signature_hex = value
        .get("panel_signature_hex")
        .and_then(serde_json::Value::as_str)
        .ok_or(CrlSeedError::Corrupt)?;
    let signature =
        crate::proxy_dial::hex_decode_lower(signature_hex).map_err(|_| CrlSeedError::Corrupt)?;
    let now = wall_now_secs();
    if issued_at_unix <= 0 || now.saturating_sub(issued_at_unix) > MAX_CRL_AGE_SECS {
        return Err(CrlSeedError::Expired);
    }
    let version = verifier.update_wire(
        epoch,
        version,
        issued_at_unix,
        &serials,
        &signature,
        panel_key,
    )?;
    Ok(Some((
        version,
        VerifiedList {
            epoch: epoch.to_owned(),
            issued_at: issued_at_unix,
        },
    )))
}

fn wall_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Verify and install one wire `CrlUpdate` into `verifier`.
///
/// Order is fail-closed: epoch equality first (empty trusted or wire
/// epoch always mismatches), then expiry age, then the epoch-bound
/// wire signature + canonical serial checks inside
/// [`CrlVerifier::update_wire`], then the monotonic install. Returns
/// the applied CRL version (also on exact-duplicate idempotent
/// redelivery, which installs nothing new).
pub fn apply_wire_update(
    verifier: &Arc<CrlVerifier>,
    panel_key: &VerifyingKey,
    epoch: &str,
    upd: &CrlUpdate,
) -> Result<u64, CrlApplyError> {
    if epoch.is_empty() || upd.cluster_epoch.is_empty() || upd.cluster_epoch != epoch {
        return Err(CrlApplyError::EpochMismatch);
    }
    let now = wall_now_secs();
    if upd.issued_at_unix <= 0 || now.saturating_sub(upd.issued_at_unix) > MAX_CRL_AGE_SECS {
        return Err(CrlApplyError::Expired);
    }
    verifier
        .update_wire(
            epoch,
            upd.crl_version,
            upd.issued_at_unix,
            &upd.revoked_serial_hex,
            &upd.panel_signature,
            panel_key,
        )
        .map_err(|error| match error {
            CryptoError::InvalidSignature => CrlApplyError::BadSignature,
            CryptoError::Tls(reason)
                if reason.contains("version") || reason.contains("issued_at") =>
            {
                CrlApplyError::StaleVersion
            }
            other => CrlApplyError::Crypto(other),
        })
}

/// Installed CRL sink for the control loop: owns the one verifier
/// shared with mTLS peer policies (built from
/// `AgentRuntime::crl_verifier()` by the supervisor).
#[derive(Debug)]
pub struct CrlApplyTarget {
    verifier: Arc<CrlVerifier>,
    persist_path: Mutex<Option<PathBuf>>,
    // Only populated after the verifier accepts the epoch-bound signature.
    verified: Mutex<Option<VerifiedList>>,
}

impl CrlApplyTarget {
    #[must_use]
    pub fn new(verifier: Arc<CrlVerifier>) -> Self {
        Self {
            verifier,
            persist_path: Mutex::new(None),
            verified: Mutex::new(None),
        }
    }

    pub(crate) fn seed(
        &self,
        path: &Path,
        panel_key: &VerifyingKey,
    ) -> Result<Option<u64>, CrlSeedError> {
        let Some((version, list)) = load_verified(&self.verifier, path, panel_key)? else {
            return Ok(None);
        };
        self.record_verified(list);
        Ok(Some(version))
    }

    fn record_verified(&self, list: VerifiedList) {
        *self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(list);
    }

    /// Refresh well before the seven-day limit. A lost response leaves the
    /// verified time unchanged, so the next heartbeat will request it again.
    pub(super) fn refresh_due(&self, epoch: &str, now: i64) -> bool {
        self.verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_none_or(|list| list.epoch != epoch || now.saturating_sub(list.issued_at) >= 86_400)
    }

    /// The last full snapshot and its CRL may have landed in different
    /// sessions. Request the missing signature without changing either version.
    pub(super) fn bind_resume(&self, check: &mut relvo_proto::v1::ResumeCheck) {
        check.refresh_crl = self.refresh_due(&check.cluster_epoch, wall_now_secs());
    }

    /// Persist every successfully applied wire snapshot to `path`
    /// so the next boot can seed the verifier before the first
    /// handshake (supervisor startup, see
    /// [`seed_verifier_from_wire_file`]). A poisoned lock keeps any
    /// previously installed path rather than panicking.
    pub fn set_wire_persist_path(&self, path: PathBuf) {
        match self.persist_path.lock() {
            Ok(mut slot) => *slot = Some(path),
            Err(poisoned) => *poisoned.into_inner() = Some(path),
        }
    }

    fn wire_persist_path(&self) -> Option<PathBuf> {
        match self.persist_path.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The shared verifier this target installs into.
    #[must_use]
    pub fn verifier(&self) -> &Arc<CrlVerifier> {
        &self.verifier
    }

    /// Apply one wire update; see [`apply_wire_update`].
    pub fn apply(
        &self,
        panel_key: &VerifyingKey,
        epoch: &str,
        upd: &CrlUpdate,
    ) -> Result<u64, CrlApplyError> {
        let version = apply_wire_update(&self.verifier, panel_key, epoch, upd)?;
        self.record_verified(VerifiedList {
            epoch: epoch.to_owned(),
            issued_at: upd.issued_at_unix,
        });
        if let Some(path) = self.wire_persist_path()
            && let Err(message) = persist_wire_snapshot(&path, epoch, upd)
        {
            // The snapshot IS installed; a persist failure only
            // weakens the next boot (back to the bounded unseeded
            // exemption), so log loudly instead of reporting the
            // apply itself as rejected.
            error!(
                message,
                "persisting applied wire CRL failed; in-memory revocation state still installed"
            );
        }
        Ok(version)
    }
}

#[cfg(test)]
mod epoch_tests;
