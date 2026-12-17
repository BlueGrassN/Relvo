//! Local master-key file handling for CA encryption at rest.
//!
//! The master key lives at `<secret_dir>/ca_master.key` (0600),
//! provisioned by the panel binary or generated here on
//! first load. Reads are bounded (`.take(MAX+1)`), accepting either
//! 64-char lowercase hex (the written form) or a raw 32-byte file.
//! Writes publish exclusively (tmp + hard-link, never overwriting a
//! racing winner's key) with restrictive modes; existing files are
//! tightened to 0600 on every read.

use std::fs::OpenOptions;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use relvo_crypto::Zeroizing;

use super::super::auth::sha256::{hex_decode, hex_encode, random_bytes_32};
use crate::error::ApiError;

/// Master-key filename inside the state secret directory.
pub const MASTER_KEY_FILENAME: &str = "ca_master.key";
/// Bounded read ceiling for the master-key file.
pub const MAX_MASTER_KEY_READ: usize = 65;

/// Load the master key from `secret_dir`, creating it (0600) when
/// absent. Returns zeroizing 32-byte material.
pub fn load_or_create_master_key(secret_dir: &Path) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    std::fs::create_dir_all(secret_dir)
        .map_err(|_| ApiError::internal("CA secret directory unavailable"))?;
    #[cfg(unix)]
    let _ = set_mode(secret_dir, 0o700);
    let path = secret_dir.join(MASTER_KEY_FILENAME);
    if path.exists() {
        return read_master_key(&path);
    }
    create_master_key_exclusive(secret_dir, &path)
}

/// Generate a key and publish it with exclusive-create semantics
/// (hard-link from a fully-written 0600 tmp file): a racing loser
/// gets `AlreadyExists` and re-reads the winner's key instead of
/// overwriting it (which would orphan DB-wrapped CA keys).
fn create_master_key_exclusive(
    secret_dir: &Path,
    path: &Path,
) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    let key = random_bytes_32();
    let text = Zeroizing::new(format!("{}\n", hex_encode(&key)));
    let tmp = secret_dir.join(format!(
        ".ca_master.tmp-{}",
        hex_encode(&random_bytes_32()[..8])
    ));
    let write_tmp = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut f = options.open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    })();
    if write_tmp.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(ApiError::internal("CA master key creation failed"));
    }
    match std::fs::hard_link(&tmp, path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            Ok(Zeroizing::new(key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            read_master_key(path)
        }
        Err(_) => {
            let _ = std::fs::remove_file(&tmp);
            Err(ApiError::internal("CA master key creation failed"))
        }
    }
}

fn read_master_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    // Tighten an operator-provisioned file to 0600 before reading.
    #[cfg(unix)]
    set_mode(path, 0o600).map_err(|_| ApiError::internal("CA master key unavailable"))?;
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| ApiError::internal("CA master key unavailable"))?;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(u64::try_from(MAX_MASTER_KEY_READ + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .map_err(|_| ApiError::internal("CA master key read failed"))?;
    if buf.len() > MAX_MASTER_KEY_READ {
        return Err(ApiError::internal("CA master key file too large"));
    }
    let trimmed = Zeroizing::new(
        buf.iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect::<Vec<u8>>(),
    );
    if trimmed.len() == 64
        && let Ok(text) = std::str::from_utf8(&trimmed)
        && let Some(raw) = hex_decode(text)
        && raw.len() == 32
    {
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        return Ok(Zeroizing::new(key));
    }
    if buf.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&buf);
        return Ok(Zeroizing::new(key));
    }
    Err(ApiError::internal("CA master key has an invalid format"))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// RFC 8410 Ed25519 PKCS#8 DER wrapping of a 32-byte seed. Lets the
/// panel signing key round-trip through `aead::encrypt_ca_key`
/// (which validates PKCS#8 structure) without importing the pkcs8
/// trait crate here.
#[must_use]
pub fn pkcs8_der_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    const PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let mut der = PREFIX.to_vec();
    der.extend_from_slice(seed);
    der
}

/// Extract the 32-byte seed from a validated Ed25519 PKCS#8 DER.
pub fn seed_from_pkcs8_der(der: &[u8]) -> Result<[u8; 32], ApiError> {
    if der.len() != 48 {
        return Err(ApiError::internal("invalid panel key encoding"));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&der[16..]);
    Ok(seed)
}
