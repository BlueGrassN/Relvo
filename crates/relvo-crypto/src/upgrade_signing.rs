//! Offline tooling, the forwarding hub, and the agent share a canonical
//! `UpgradeTask` signing payload.
//! The panel's cluster identity never authorizes binary updates.
//!
//! The wire format starts with the domain prefix
//! `relvo-v1|upgrade|`, then fields in the order `task_id`,
//! `target_version`, `package_url`, `sha256_hex` as
//! `u32be(len)||utf8`; `requires_panel_token` as one byte
//! `0x00`/`0x01`; `issued_at_unix`, `expires_at_unix` as `i64be`;
//! `target_os`, `target_arch` as length-prefixed strings;
//! `package_size_bytes` as `u64be`. The signature is standard base64
//! (88 chars, `==` padding) of the 64-byte Ed25519 signature over
//! exactly those bytes. This crate does not depend on the proto
//! schema, so callers map their `UpgradeTask` onto
//! [`UpgradeSigningFields`].

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::{CryptoError, ed25519};

/// Both the panel and the agent use the same pinned publisher key.
/// There is intentionally no runtime environment or CA-key fallback.
#[must_use]
pub fn embedded_release_pubkey() -> Option<String> {
    option_env!("RELVO_RELEASE_PUBKEY")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

pub fn parse_release_pubkey(encoded: Option<&str>) -> Result<ed25519::VerifyingKey, CryptoError> {
    let encoded = encoded.map(str::trim).unwrap_or_default();
    let key = match encoded.len() {
        64 => ed25519::public_key_from_hex(encoded)?,
        44 => ed25519::public_key_from_base64(encoded)?,
        _ => {
            return Err(CryptoError::InvalidKey(
                "missing or invalid release key".into(),
            ));
        }
    };
    if key.is_weak() {
        return Err(CryptoError::InvalidKey("weak release key".into()));
    }
    Ok(key)
}

/// Standard base64 with canonical padding and zero unused bits.
pub fn decode_signature_b64(encoded: &str) -> Result<[u8; 64], CryptoError> {
    if encoded.len() != 88 || !encoded.ends_with("==") {
        return Err(CryptoError::InvalidSignature);
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| CryptoError::InvalidSignature)?;
    bytes.try_into().map_err(|_| CryptoError::InvalidSignature)
}

pub const CLOCK_SKEW_SECONDS: i64 = 300;
pub const MAX_TASK_TTL_SECS: i64 = 7 * 24 * 60 * 60;
/// Matches the size limit for a raw release binary in release-preflight.py.
pub const MAX_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowError {
    Invalid,
    ExcessiveTtl,
    NotYetValid,
    Expired,
}

pub fn validate_window(issued: i64, expires: i64, now: i64) -> Result<(), WindowError> {
    if expires <= issued {
        return Err(WindowError::Invalid);
    }
    if expires.saturating_sub(issued) > MAX_TASK_TTL_SECS {
        return Err(WindowError::ExcessiveTtl);
    }
    if now.saturating_add(CLOCK_SKEW_SECONDS) < issued {
        return Err(WindowError::NotYetValid);
    }
    if now.saturating_sub(CLOCK_SKEW_SECONDS) > expires {
        return Err(WindowError::Expired);
    }
    Ok(())
}

/// Task IDs become components of ledger, staging and watchdog paths.
#[must_use]
pub fn task_projection_safe_id(task_id: &str) -> bool {
    !task_id.is_empty()
        && task_id.len() <= 128
        && !task_id.starts_with('.')
        && task_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !task_id.contains("..")
}

/// Domain separator for the upgrade signing payload.
pub const UPGRADE_SIGNING_DOMAIN: &[u8] = b"relvo-v1|upgrade|";

/// Field projection of an upgrade task used for signing. Mirrors the
/// frozen proto `UpgradeTask` fields that the agent verifier binds;
/// `ed25519_sig_b64` itself is never part of the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpgradeSigningFields<'a> {
    pub task_id: &'a str,
    pub target_version: &'a str,
    pub package_url: &'a str,
    pub sha256_hex: &'a str,
    pub requires_panel_token: bool,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub target_os: &'a str,
    pub target_arch: &'a str,
    pub package_size_bytes: u64,
}

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) {
    #[allow(clippy::cast_possible_truncation)]
    let len = value.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}

/// Canonical bytes the release key signs (see module doc).
#[must_use]
pub fn canonical_upgrade_payload(fields: &UpgradeSigningFields<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(UPGRADE_SIGNING_DOMAIN.len() + 128);
    out.extend_from_slice(UPGRADE_SIGNING_DOMAIN);
    push_len_prefixed(&mut out, fields.task_id);
    push_len_prefixed(&mut out, fields.target_version);
    push_len_prefixed(&mut out, fields.package_url);
    push_len_prefixed(&mut out, fields.sha256_hex);
    out.push(u8::from(fields.requires_panel_token));
    out.extend_from_slice(&fields.issued_at_unix.to_be_bytes());
    out.extend_from_slice(&fields.expires_at_unix.to_be_bytes());
    push_len_prefixed(&mut out, fields.target_os);
    push_len_prefixed(&mut out, fields.target_arch);
    out.extend_from_slice(&fields.package_size_bytes.to_be_bytes());
    out
}

/// Standard base64 (88 chars with `==` padding) of a 64-byte Ed25519
/// signature — the exact encoding the agent verifier strict-decodes.
#[must_use]
pub fn encode_signature_b64(signature: &[u8; 64]) -> String {
    STANDARD.encode(signature)
}

#[cfg(test)]
mod tests {
    use super::{UpgradeSigningFields, canonical_upgrade_payload, encode_signature_b64};

    fn lp(out: &mut Vec<u8>, value: &str) {
        #[allow(clippy::cast_possible_truncation)]
        let len = value.len() as u32;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(value.as_bytes());
    }

    #[test]
    fn golden_canonical_payload() {
        let fields = UpgradeSigningFields {
            task_id: "task-1",
            target_version: "0.2.0",
            package_url: "https://panel.example/pkg",
            sha256_hex: "abababababababababababababababababababababababababababababababab",
            requires_panel_token: true,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
            target_os: "linux",
            target_arch: "x86_64",
            package_size_bytes: 12345,
        };
        // Independently constructed expectation (spec order written out).
        let mut expected = b"relvo-v1|upgrade|".to_vec();
        lp(&mut expected, "task-1");
        lp(&mut expected, "0.2.0");
        lp(&mut expected, "https://panel.example/pkg");
        lp(&mut expected, fields.sha256_hex);
        expected.push(0x01);
        expected.extend_from_slice(&1_700_000_000_i64.to_be_bytes());
        expected.extend_from_slice(&1_700_003_600_i64.to_be_bytes());
        lp(&mut expected, "linux");
        lp(&mut expected, "x86_64");
        expected.extend_from_slice(&12345_u64.to_be_bytes());
        assert_eq!(canonical_upgrade_payload(&fields), expected);
        // The token flag is bound: flipping it changes the payload.
        let mut flipped = fields;
        flipped.requires_panel_token = false;
        assert_ne!(canonical_upgrade_payload(&flipped), expected);
    }

    #[test]
    fn signature_b64_shape() {
        let encoded = encode_signature_b64(&[7_u8; 64]);
        assert_eq!(encoded.len(), 88);
        assert!(encoded.ends_with("=="));
    }
}
