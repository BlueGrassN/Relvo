//! Bounded, one-shot AEAD envelopes.
//!
//! A backup accepts up to 256 MiB of plaintext, 64 KiB of metadata, and
//! 1,024 bytes of passphrase. The complete `RVBK1` bundle adds 49 bytes,
//! including its 16-byte authentication tag.
//! CA key wrapping accepts up to 16 KiB of PKCS#8 material with the same
//! metadata and passphrase limits. The local `RVCK1` envelope adds 33 bytes,
//! and the passphrase-wrapped `RVCA1` CA backup adds 49 bytes. The CA backup
//! magic is deliberately distinct from the generic `RVBK1` backup magic: the
//! CA entry points reject generic backups and vice versa.

use std::ops::RangeInclusive;

use argon2::Argon2;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, AeadInOut, Payload},
};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use zeroize::Zeroizing;

use crate::{CryptoError, ed25519::SigningKey, random_bytes};

const BACKUP_MAGIC: &[u8; 5] = b"RVBK1";
const CA_BACKUP_MAGIC: &[u8; 5] = b"RVCA1";
const CA_KEY_MAGIC: &[u8; 5] = b"RVCK1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const BACKUP_OVERHEAD: usize = BACKUP_MAGIC.len() + SALT_LEN + NONCE_LEN + TAG_LEN;
const CA_BACKUP_OVERHEAD: usize = CA_BACKUP_MAGIC.len() + SALT_LEN + NONCE_LEN + TAG_LEN;
const CA_KEY_OVERHEAD: usize = CA_KEY_MAGIC.len() + NONCE_LEN + TAG_LEN;
/// Maximum plaintext accepted by all RVBK1 backup entry points.
pub const MAX_BACKUP_PLAINTEXT: usize = 256 * 1024 * 1024;
const MAX_CA_KEY: usize = 16 * 1024;
const MAX_METADATA: usize = 64 * 1024;
const MAX_PASSPHRASE: usize = 1024;
/// Minimum passphrase length (bytes) for passphrase-sealed backup
/// envelopes (`RVBK1` / `RVCA1`). Mirrors the panel backup layer's
/// floor so a short passphrase can never seal a bundle even when
/// a caller bypasses the panel validation. The master-key-sealed
/// CA-key envelope (`RVCK1`) takes no passphrase and is exempt.
pub const MIN_PASSPHRASE_LEN: usize = 12;

/// `RVBK1` stores a 16-byte salt, a 12-byte nonce and ChaCha20-Poly1305 ciphertext
/// with its tag, in that order. Argon2id v19 uses m=19456 KiB, t=2, p=1.
pub fn encrypt_backup(
    passphrase: &[u8],
    metadata: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    encrypt_backup_with_magic(
        passphrase,
        metadata,
        plaintext,
        *BACKUP_MAGIC,
        MAX_BACKUP_PLAINTEXT,
    )
}

/// Seal a backup in place in the existing RVBK1 layout. Large SQLite
/// snapshots need not coexist with a second, equally large ciphertext
/// allocation. The caller can reserve `BACKUP_OVERHEAD` bytes beforehand.
pub fn encrypt_backup_owned(
    passphrase: &[u8],
    metadata: &[u8],
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    let mut buffer = Zeroizing::new(plaintext);
    validate_lengths(
        buffer.len(),
        0..=MAX_BACKUP_PLAINTEXT,
        metadata.len(),
        Some(passphrase.len()),
    )?;
    let salt = random_bytes::<SALT_LEN>().map_err(|_| CryptoError::AeadFailed)?;
    let key = backup_key(passphrase, &salt)?;
    let nonce = Nonce::from(random_bytes::<NONCE_LEN>().map_err(|_| CryptoError::AeadFailed)?);
    let header_len = BACKUP_OVERHEAD - TAG_LEN;
    let len = buffer.len();
    buffer
        .try_reserve_exact(BACKUP_OVERHEAD)
        .map_err(|_| CryptoError::AeadFailed)?;
    buffer.resize(len + header_len, 0);
    buffer.copy_within(..len, header_len);
    let (header, payload) = buffer.split_at_mut(header_len);
    header[..BACKUP_MAGIC.len()].copy_from_slice(BACKUP_MAGIC);
    header[BACKUP_MAGIC.len()..BACKUP_MAGIC.len() + SALT_LEN].copy_from_slice(&salt);
    header[BACKUP_MAGIC.len() + SALT_LEN..].copy_from_slice(nonce.as_ref());
    let tag = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|_| CryptoError::AeadFailed)?
        .encrypt_inout_detached(&nonce, &aad(header, metadata), payload.into())
        .map_err(|_| CryptoError::AeadFailed)?;
    buffer.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *buffer))
}

fn encrypt_backup_with_magic(
    passphrase: &[u8],
    metadata: &[u8],
    plaintext: &[u8],
    magic: [u8; 5],
    plaintext_limit: usize,
) -> Result<Vec<u8>, CryptoError> {
    validate_lengths(
        plaintext.len(),
        0..=plaintext_limit,
        metadata.len(),
        Some(passphrase.len()),
    )?;
    let salt = random_bytes::<SALT_LEN>().map_err(|_| CryptoError::AeadFailed)?;
    let key = backup_key(passphrase, &salt)?;
    let mut header = magic.to_vec();
    header.extend_from_slice(&salt);
    encrypt(&key, header, metadata, plaintext)
}

pub fn decrypt_backup(
    passphrase: &[u8],
    metadata: &[u8],
    bundle: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    open_backup(passphrase, metadata, bundle, MAX_BACKUP_PLAINTEXT)
}

fn open_backup(
    passphrase: &[u8],
    metadata: &[u8],
    bundle: &[u8],
    plaintext_limit: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    open_backup_with_magic(passphrase, metadata, bundle, *BACKUP_MAGIC, plaintext_limit)
}

fn open_backup_with_magic(
    passphrase: &[u8],
    metadata: &[u8],
    bundle: &[u8],
    magic: [u8; 5],
    plaintext_limit: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    validate_lengths(
        bundle.len(),
        BACKUP_OVERHEAD..=BACKUP_OVERHEAD + plaintext_limit,
        metadata.len(),
        Some(passphrase.len()),
    )?;
    let salt = bundle
        .strip_prefix(magic.as_slice())
        .and_then(|rest| rest.get(..SALT_LEN))
        .ok_or(CryptoError::AeadFailed)?;
    let key = backup_key(passphrase, salt)?;
    decrypt(&key, magic.len() + SALT_LEN, metadata, bundle)
}

/// Relvo CA keys are Ed25519 PKCS#8 (RFC 8410) documents. The CA entry points
/// reject any other structure so generic backup plaintext can never be
/// mistaken for a CA key through a magic or format confusion.
fn validate_ca_pkcs8(private_key_der: &[u8]) -> Result<(), CryptoError> {
    SigningKey::from_pkcs8_der(private_key_der).map_err(|_| CryptoError::AeadFailed)?;
    Ok(())
}

/// Seal PKCS#8 material under a provisioned random local master key.
pub fn encrypt_ca_key(
    master_key: &[u8; 32],
    metadata: &[u8],
    private_key_der: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    validate_lengths(private_key_der.len(), 0..=MAX_CA_KEY, metadata.len(), None)?;
    validate_ca_pkcs8(private_key_der)?;
    encrypt(master_key, CA_KEY_MAGIC.to_vec(), metadata, private_key_der)
}

pub fn decrypt_ca_key(
    master_key: &[u8; 32],
    metadata: &[u8],
    wrapped_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let private_key = open_ca_key(master_key, metadata, wrapped_key, None)?;
    validate_ca_pkcs8(&private_key)?;
    Ok(private_key)
}

fn open_ca_key(
    master_key: &[u8; 32],
    metadata: &[u8],
    wrapped_key: &[u8],
    passphrase_len: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    validate_lengths(
        wrapped_key.len(),
        CA_KEY_OVERHEAD..=CA_KEY_OVERHEAD + MAX_CA_KEY,
        metadata.len(),
        passphrase_len,
    )?;
    if !wrapped_key.starts_with(CA_KEY_MAGIC) {
        return Err(CryptoError::AeadFailed);
    }
    decrypt(master_key, CA_KEY_MAGIC.len(), metadata, wrapped_key)
}

/// Re-wrap a locally sealed CA key into a passphrase CA backup (`RVCA1`).
/// The input must carry the local `RVCK1` magic and decrypt to Ed25519
/// PKCS#8; the output never uses the generic `RVBK1` magic.
pub fn rewrap_ca_key(
    master_key: &[u8; 32],
    passphrase: &[u8],
    metadata: &[u8],
    wrapped_key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let private_key = open_ca_key(master_key, metadata, wrapped_key, Some(passphrase.len()))?;
    validate_ca_pkcs8(&private_key)?;
    encrypt_backup_with_magic(
        passphrase,
        metadata,
        &private_key,
        *CA_BACKUP_MAGIC,
        MAX_CA_KEY,
    )
}

/// Restore a passphrase CA backup (`RVCA1` only) under a new local master key.
/// Generic `RVBK1` backups are rejected here even if they contain the same
/// bytes; recover those through [`decrypt_backup`] and [`encrypt_ca_key`].
pub fn restore_ca_key(
    master_key: &[u8; 32],
    passphrase: &[u8],
    metadata: &[u8],
    backup: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    validate_lengths(
        backup.len(),
        CA_BACKUP_OVERHEAD..=CA_BACKUP_OVERHEAD + MAX_CA_KEY,
        metadata.len(),
        Some(passphrase.len()),
    )?;
    let private_key =
        open_backup_with_magic(passphrase, metadata, backup, *CA_BACKUP_MAGIC, MAX_CA_KEY)?;
    validate_ca_pkcs8(&private_key)?;
    encrypt_ca_key(master_key, metadata, &private_key)
}

fn validate_lengths(
    input_len: usize,
    allowed: RangeInclusive<usize>,
    metadata_len: usize,
    passphrase_len: Option<usize>,
) -> Result<(), CryptoError> {
    // `None` = master-key-sealed envelope, no passphrase involved.
    // `Some(n)` = passphrase-sealed: the 12..=1024 floor applies.
    let passphrase_ok =
        passphrase_len.is_none_or(|len| (MIN_PASSPHRASE_LEN..=MAX_PASSPHRASE).contains(&len));
    if !allowed.contains(&input_len) || metadata_len > MAX_METADATA || !passphrase_ok {
        return Err(CryptoError::AeadFailed);
    }
    Ok(())
}

fn backup_key(passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    use argon2::{Algorithm, Params, Version};
    // These parameters are part of RVBK1 and must remain stable across upgrades.
    let params = Params::new(19_456, 2, 1, Some(32)).map_err(|_| CryptoError::AeadFailed)?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|_| CryptoError::AeadFailed)?;
    Ok(key)
}

fn aad(header: &[u8], metadata: &[u8]) -> Vec<u8> {
    let mut authenticated = header.to_vec();
    authenticated.extend_from_slice(metadata);
    authenticated
}

fn encrypt(
    key: &[u8; 32],
    mut header: Vec<u8>,
    metadata: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let nonce = Nonce::from(random_bytes::<NONCE_LEN>().map_err(|_| CryptoError::AeadFailed)?);
    header.extend_from_slice(nonce.as_ref());
    let encrypted = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| CryptoError::AeadFailed)?
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad(&header, metadata),
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;
    header.extend_from_slice(&encrypted);
    Ok(header)
}

fn decrypt(
    key: &[u8; 32],
    nonce_start: usize,
    metadata: &[u8],
    bundle: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (header, ciphertext) = bundle
        .split_at_checked(nonce_start + NONCE_LEN)
        .ok_or(CryptoError::AeadFailed)?;
    let nonce_bytes: [u8; NONCE_LEN] = header[nonce_start..]
        .try_into()
        .map_err(|_| CryptoError::AeadFailed)?;
    ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| CryptoError::AeadFailed)?
        .decrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad(header, metadata),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::AeadFailed)
}

#[cfg(test)]
mod tests {
    use super::{
        BACKUP_OVERHEAD, CA_KEY_OVERHEAD, MAX_BACKUP_PLAINTEXT, MAX_CA_KEY, MAX_METADATA,
        MAX_PASSPHRASE, MIN_PASSPHRASE_LEN, validate_lengths,
    };

    #[test]
    fn envelope_size_limits_are_inclusive() {
        for (minimum, maximum) in [
            (0, MAX_BACKUP_PLAINTEXT),
            (BACKUP_OVERHEAD, BACKUP_OVERHEAD + MAX_BACKUP_PLAINTEXT),
            (0, MAX_CA_KEY),
            (CA_KEY_OVERHEAD, CA_KEY_OVERHEAD + MAX_CA_KEY),
            (BACKUP_OVERHEAD, BACKUP_OVERHEAD + MAX_CA_KEY),
        ] {
            let lengths = minimum..=maximum;
            for size in [minimum, maximum] {
                assert!(
                    validate_lengths(size, lengths.clone(), MAX_METADATA, Some(MAX_PASSPHRASE))
                        .is_ok()
                );
                assert!(validate_lengths(size, lengths.clone(), MAX_METADATA, None).is_ok());
            }
            assert!(validate_lengths(maximum + 1, lengths.clone(), 0, None).is_err());
            if minimum > 0 {
                assert!(validate_lengths(minimum - 1, lengths.clone(), 0, None).is_err());
            }
        }

        assert!(validate_lengths(0, 0..=MAX_CA_KEY, MAX_METADATA + 1, None).is_err());
        assert!(validate_lengths(0, 0..=MAX_CA_KEY, 0, Some(MAX_PASSPHRASE + 1)).is_err());
        assert!(validate_lengths(0, 0..=MAX_CA_KEY, 0, Some(0)).is_err());
        assert!(validate_lengths(0, 0..=MAX_CA_KEY, 0, Some(MIN_PASSPHRASE_LEN - 1)).is_err());
        assert!(validate_lengths(0, 0..=MAX_CA_KEY, 0, Some(MIN_PASSPHRASE_LEN)).is_ok());
    }

    #[test]
    fn owned_backup_envelope_retains_v1_wire_compatibility() {
        let passphrase = b"long backup passphrase";
        let plaintext = b"secret data".repeat(4096);
        let meta = b"existing metadata";
        let owned = super::encrypt_backup_owned(passphrase, meta, plaintext.clone()).unwrap();
        assert_eq!(owned.len(), plaintext.len() + BACKUP_OVERHEAD);
        assert!(owned.starts_with(b"RVBK1"));
        assert_eq!(
            &*super::decrypt_backup(passphrase, meta, &owned).unwrap(),
            &plaintext
        );
        assert!(super::decrypt_backup(passphrase, b"wrong metadata", &owned).is_err());
        let mut tampered = owned;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(super::decrypt_backup(passphrase, meta, &tampered).is_err());
    }

    #[test]
    fn short_backup_passphrase_is_rejected() {
        assert!(super::encrypt_backup(b"short", b"meta", b"plain").is_err());
        assert!(super::encrypt_backup(b"12345678901", b"meta", b"plain").is_err());
        let bundle = super::encrypt_backup(b"123456789012", b"meta", b"plain").expect("12 ok");
        assert!(super::decrypt_backup(b"short", b"meta", &bundle).is_err());
        assert_eq!(
            &*super::decrypt_backup(b"123456789012", b"meta", &bundle).expect("open"),
            b"plain"
        );
    }
}
