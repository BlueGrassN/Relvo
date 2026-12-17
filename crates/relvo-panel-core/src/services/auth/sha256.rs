//! Shared digest, hex and token helpers for authentication and storage.

use sha2::{Digest, Sha256};

/// SHA-256 digest of `data` (32 bytes).
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Lowercase hex encoding.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Lowercase hex decoding; `None` for odd length or non-hex input.
#[must_use]
pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

/// SHA-256 of `data` as lowercase hex — the at-rest session/CSRF key.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Constant-time equality for byte strings. Length mismatch is
/// folded in as a flag; compared values here are ASCII hex digests
/// (never zero bytes), so zero-padding the shorter side cannot
/// produce a false match for different lengths.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = u8::from(left.len() != right.len());
    let count = left.len().max(right.len());
    for idx in 0..count {
        let lx = left.get(idx).copied().unwrap_or(0);
        let rx = right.get(idx).copied().unwrap_or(0);
        diff |= lx ^ rx;
    }
    diff == 0
}

/// Fresh CSPRNG bytes sourced from two `UUIDv4` values (122 bits of
/// entropy each from the OS RNG via the `uuid` v4 feature).
#[must_use]
pub fn random_bytes_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    out[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    out
}

/// Opaque token: 64 lowercase hex chars (32 random bytes).
#[must_use]
pub fn random_token_hex() -> String {
    hex_encode(&random_bytes_32())
}
