//! At-rest sealing for backup-config secrets.
//!
//! Secret columns in `backup_config` hold base64 `RVBK1`
//! envelopes produced by `relvo_crypto::aead::encrypt_backup`
//! with the hex-encoded host CA master key (the same 0600 key
//! file backing the CA store) as passphrase material and a
//! per-field metadata label as AEAD AAD. A DB leak alone
//! therefore discloses nothing: decryption also requires the
//! secret-dir master key. Plaintexts are `Zeroizing` end to end
//! and are never logged or returned by any read view.

use base64::{Engine, engine::general_purpose::STANDARD};
use relvo_crypto::Zeroizing;

use crate::error::ApiError;
use crate::services::auth::sha256::hex_encode;
use crate::services::ca::storage;
use crate::state::AppState;

fn internal(message: &str) -> ApiError {
    ApiError::internal(message.to_owned())
}

pub(crate) fn metadata(field: &str) -> Vec<u8> {
    format!("relvo-backup-config-v1|{field}").into_bytes()
}

/// Hex master-key passphrase for the seal envelopes.
fn master_passphrase(state: &AppState) -> Result<Zeroizing<String>, ApiError> {
    let secret_dir = state
        .secret_dir
        .as_ref()
        .ok_or_else(|| internal("backup secret store not configured"))?;
    let master = storage::load_or_create_master_key(secret_dir)?;
    Ok(Zeroizing::new(hex_encode(&*master)))
}

/// Seal one secret under the master key; returns base64 text for
/// the `*_enc` column.
pub fn seal(state: &AppState, field: &str, plaintext: &str) -> Result<String, ApiError> {
    let passphrase = master_passphrase(state)?;
    let sealed = relvo_crypto::aead::encrypt_backup(
        passphrase.as_bytes(),
        &metadata(field),
        plaintext.as_bytes(),
    )
    .map_err(|_| internal("backup config secret sealing failed"))?;
    Ok(STANDARD.encode(sealed))
}

/// Open one sealed secret; corrupt/tampered blobs fail closed
/// with a generic internal error (never echoing content).
pub fn unseal(state: &AppState, field: &str, stored: &str) -> Result<Zeroizing<String>, ApiError> {
    let passphrase = master_passphrase(state)?;
    let bytes = STANDARD
        .decode(stored)
        .map_err(|_| internal("backup config secret corrupt"))?;
    let plain = relvo_crypto::aead::decrypt_backup(passphrase.as_bytes(), &metadata(field), &bytes)
        .map_err(|_| internal("backup config secret corrupt"))?;
    String::from_utf8(plain.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| internal("backup config secret corrupt"))
}
