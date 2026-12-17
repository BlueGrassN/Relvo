//! CRL publication: epoch-bound `CrlUpdate` signatures plus the
//! crypto `CrlSnapshot` form.
//!
//! **Epoch-bound payload (frozen here, protocol §4.1.2):**
//! `b"relvo-v1|crl|" ‖ cluster_epoch ‖ b"|" ‖ crl_version:u64be ‖
//! issued_at_unix:i64be ‖ (b"|" ‖ serial_hex_ascii)*` over the
//! sorted, de-duplicated, lowercase revoked-serial set. The
//! signature binds epoch + version + `issued_at` + serials, so a
//! `CrlUpdate` cannot be replayed across epochs or tampered with.
//!
//! **Disposition vs `relvo_crypto::crl`:** `CrlSnapshot::sign`
//! binds `next_update` and no epoch (`relvo-crl-v2` payload), and
//! `CrlUpdate` on the wire carries no `next_update` field — one
//! signature cannot satisfy both payloads today. This module
//! therefore mints *both* from the same revoked set: the
//! epoch-bound proto signature (protocol §4.1.2, the wire binding)
//! and a crypto snapshot (for `CrlVerifier`-based hub checks).
//! A shared signature would require both verifiers to use the same
//! epoch-bound payload and field set.

use std::collections::BTreeSet;

use relvo_crypto::crl::CrlSnapshot;
use relvo_crypto::ed25519::{SigningKey, VerifyingKey};

use crate::error::ApiError;

/// Canonical epoch-bound CRL payload (see module docs).
#[must_use]
pub fn epoch_bound_payload(
    cluster_epoch: &str,
    crl_version: u64,
    issued_at_unix: i64,
    revoked_serials: &BTreeSet<String>,
) -> Vec<u8> {
    let mut payload = b"relvo-v1|crl|".to_vec();
    payload.extend_from_slice(cluster_epoch.as_bytes());
    payload.push(b'|');
    payload.extend_from_slice(&crl_version.to_be_bytes());
    payload.extend_from_slice(&issued_at_unix.to_be_bytes());
    for serial in revoked_serials {
        payload.push(b'|');
        payload.extend_from_slice(serial.as_bytes());
    }
    payload
}

/// Sort/dedupe/lowercase a serial set for signing and storage.
#[must_use]
pub fn normalize_serials(serials: &[String]) -> BTreeSet<String> {
    serials
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Mint a wire `CrlUpdate` with an epoch-bound panel signature.
#[must_use]
pub fn sign_crl_update(
    panel_key: &SigningKey,
    cluster_epoch: &str,
    crl_version: u64,
    issued_at_unix: i64,
    revoked_serials: &BTreeSet<String>,
) -> relvo_proto::v1::CrlUpdate {
    let payload = epoch_bound_payload(cluster_epoch, crl_version, issued_at_unix, revoked_serials);
    relvo_proto::v1::CrlUpdate {
        crl_version,
        revoked_serial_hex: revoked_serials.iter().cloned().collect(),
        panel_signature: relvo_crypto::ed25519::sign(panel_key, &payload).to_vec(),
        issued_at_unix,
        cluster_epoch: cluster_epoch.to_owned(),
    }
}

/// Verify a wire `CrlUpdate` against the caller's trusted epoch:
/// the update epoch must equal `expected_epoch` exactly (empty
/// expected or wire epoch rejected — legacy unbound CRLs and
/// cross-epoch replays fail, protocol §4.1.2), every serial must
/// be canonical lowercase hex (protocol §4.1.7) with no duplicates
/// or empties, and the epoch-bound signature must verify under
/// the pinned panel key.
pub fn verify_crl_update(
    panel_key: &VerifyingKey,
    update: &relvo_proto::v1::CrlUpdate,
    expected_epoch: &str,
) -> Result<(), ApiError> {
    if expected_epoch.is_empty() || update.cluster_epoch != expected_epoch {
        return Err(ApiError::unauthorized("CRL epoch mismatch"));
    }
    if update.panel_signature.len() != 64 {
        return Err(ApiError::unauthorized("CRL signature missing or malformed"));
    }
    let mut serials = BTreeSet::new();
    for serial in &update.revoked_serial_hex {
        if serial.is_empty()
            || !serial.len().is_multiple_of(2)
            || !serial
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ApiError::unauthorized("non-canonical CRL serial"));
        }
        if !serials.insert(serial.clone()) {
            return Err(ApiError::unauthorized("duplicate CRL serial"));
        }
    }
    let payload = epoch_bound_payload(
        expected_epoch,
        update.crl_version,
        update.issued_at_unix,
        &serials,
    );
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&update.panel_signature);
    relvo_crypto::ed25519::verify(panel_key, &payload, &sig)
        .map_err(|_| ApiError::unauthorized("CRL signature verification failed"))
}

/// Mint the crypto-verifier snapshot for the same revoked set.
pub fn sign_snapshot(
    panel_key: &SigningKey,
    crl_version: u64,
    issued_at_unix: i64,
    revoked_serials: &BTreeSet<String>,
) -> Result<CrlSnapshot, ApiError> {
    let serials: Vec<String> = revoked_serials.iter().cloned().collect();
    relvo_crypto::crl::CrlSnapshot::sign(panel_key, crl_version, issued_at_unix, &serials)
        .map_err(|_| ApiError::internal("CRL snapshot signing failed"))
}
