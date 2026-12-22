use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::{
    CryptoError,
    ed25519::{self, NonceCache, NonceScope, SigningKey, VerifyingKey},
};

pub const HEADER_NAME: &str = "X-Relvo-Token";
pub const CERTIFICATE_HEADER: &str = "X-Relvo-Node-Certificate";

/// A bounded public leaf accompanies an enrolled node's short-lived
/// Upgrade token. The recipient must independently verify its CA and CRL.
pub fn certificate_header(der: &[u8]) -> Result<String, CryptoError> {
    if !(1..=4096).contains(&der.len()) {
        return Err(malformed("invalid certificate length"));
    }
    Ok(URL_SAFE_NO_PAD.encode(der))
}

/// Parse the public leaf and its Ed25519 key. This does not authenticate
/// the sender. Verify the leaf, assigned node and token before Upgrade.
pub fn parse_certificate_header(header: &[u8]) -> Result<(Vec<u8>, VerifyingKey), CryptoError> {
    let invalid = || malformed("invalid node certificate");
    if !(1..=5462).contains(&header.len()) {
        return Err(invalid());
    }
    let der = URL_SAFE_NO_PAD.decode(header).map_err(|_| invalid())?;
    let parsed = crate::parse_certificate(&der)?;
    let data = parsed.public_key().subject_public_key.data.as_ref();
    let key =
        VerifyingKey::from_bytes(data.try_into().map_err(|_| invalid())?).map_err(|_| invalid())?;
    Ok((der, key))
}

/// Minimum Ed25519 signature field length (86 chars of unpadded base64url for
/// 64 bytes) is checked before any nonce decoding.
const SIGNATURE_FIELD_LEN: usize = 86;
pub const MIN_NONCE_BYTES: usize = 16;
pub const MAX_NONCE_BYTES: usize = 64;

/// Canonicalize an origin authority: lowercase it and strip trailing dots
/// from the host part only, preserving any `:port`. For `host:port` inputs
/// only the host is de-dotted (`Example.COM.:9443` -> `example.com:9443`);
/// bracketed IPv6 literals are lowercased as-is (`[FE80::1]:9443` ->
/// `[fe80::1]:9443`) and are never de-dotted. This is the single shared
/// authority normalization used by both the CDN token mint/verify sides
/// (via `normalize_audience`) and `relvo-transport`'s `cdn_wss` module.
#[must_use]
pub fn normalize_authority(authority: &str) -> String {
    let lowered = authority.trim().to_ascii_lowercase();
    let (host, port) = split_authority_port(&lowered);
    let host = host.trim_end_matches('.');
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn split_authority_port(authority: &str) -> (&str, Option<&str>) {
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let after = authority.get(end + 1..).unwrap_or_default();
            if let Some(port) = after.strip_prefix(':')
                && !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit())
            {
                return (authority.get(..=end).unwrap_or(authority), Some(port));
            }
        }
        return (authority, None);
    }
    match authority.rsplit_once(':') {
        Some((host, port))
            if !host.contains(':')
                && !port.is_empty()
                && port.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            (host, Some(port))
        }
        _ => (authority, None),
    }
}

/// Canonicalize a full token audience of the form `{authority}|{path}`
/// (see the `relvo-cdn-v2` payload below): the authority part goes through
/// [`normalize_authority`], the path is kept verbatim (paths are
/// case-sensitive) but must start with `/` and contain no second `|`.
/// A bare authority without `|{path}` is still accepted for direct library
/// callers; `cdn_wss` always supplies the `|{path}` form on both sides.
/// Fail-closed: empty parts, whitespace/control characters, a `|` inside
/// the path, or a `/` inside the authority part are malformed.
fn normalize_audience(audience: &str) -> Result<String, CryptoError> {
    let audience = audience.trim();
    if audience.is_empty()
        || audience
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(malformed("invalid audience"));
    }
    let (authority, path) = match audience.split_once('|') {
        Some((authority, path)) => (authority, Some(path)),
        None => (audience, None),
    };
    if authority.is_empty() || authority.contains(['/', '?', '#']) {
        return Err(malformed("invalid audience"));
    }
    let normalized_authority = normalize_authority(authority);
    let (host, _port) = split_authority_port(&normalized_authority);
    if host.trim_matches(['[', ']']).is_empty() {
        return Err(malformed("invalid audience"));
    }
    match path {
        Some(path) => {
            if !path.starts_with('/') || path.contains('|') || path.contains('#') {
                return Err(malformed("invalid audience"));
            }
            Ok(format!("{normalized_authority}|{path}"))
        }
        None => Ok(normalized_authority),
    }
}

pub fn mint(
    key: &SigningKey,
    node_id: [u8; 16],
    timestamp: i64,
    nonce: &[u8],
    audience: &str,
) -> Result<String, CryptoError> {
    if !(MIN_NONCE_BYTES..=MAX_NONCE_BYTES).contains(&nonce.len()) {
        return Err(malformed("nonce must be between 16 and 64 bytes"));
    }
    let audience = normalize_audience(audience)?;
    let node = hex::encode(node_id);
    let timestamp = timestamp.to_string();
    let nonce = hex::encode(nonce);
    let signature = URL_SAFE_NO_PAD.encode(ed25519::sign(
        key,
        &payload(&node, &timestamp, &nonce, &audience),
    ));
    Ok(format!("{node}.{timestamp}.{nonce}.{signature}"))
}

/// Look up the enrolled key for the claimed node ID and return the authenticated ID.
/// Tokens minted for any other audience (after normalization) fail verification:
/// the audience is `{normalized_authority}|{path}`, so a token minted for one
/// path never verifies for another path on the same host (and vice versa).
/// Pre-v2 tokens are rejected because the signed payload changed.
pub fn verify(
    token: &str,
    now: i64,
    audience: &str,
    cache: &NonceCache,
    lookup_key: impl FnOnce([u8; 16]) -> Option<VerifyingKey>,
) -> Result<[u8; 16], CryptoError> {
    let audience = normalize_audience(audience)?;
    let mut fields = token.splitn(4, '.');
    let (Some(node), Some(time), Some(nonce), Some(signature)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(malformed("expected four dot-separated fields"));
    };
    let mut node_id = [0; 16];
    hex::decode_to_slice(node, &mut node_id)
        .map_err(|_| malformed("expected a 32-character hex node ID"))?;
    let timestamp = time
        .parse::<i64>()
        .map_err(|_| malformed("invalid Unix timestamp"))?;
    if time != timestamp.to_string() {
        return Err(malformed("timestamp must use canonical decimal"));
    }
    ed25519::check_clock(timestamp, now)?;

    // Length-check the signature before decoding attacker-controlled nonce hex.
    if signature.len() != SIGNATURE_FIELD_LEN {
        return Err(malformed("invalid Ed25519 signature length"));
    }
    if !(MIN_NONCE_BYTES * 2..=MAX_NONCE_BYTES * 2).contains(&nonce.len()) {
        return Err(malformed("nonce must be between 32 and 128 hex characters"));
    }
    let nonce_bytes = hex::decode(nonce).map_err(|_| malformed("invalid hex nonce"))?;
    let mut signature_bytes = [0; 66];
    let len = URL_SAFE_NO_PAD
        .decode_slice(signature, &mut signature_bytes)
        .map_err(|_| malformed("invalid unpadded base64url signature"))?;
    let sig = signature_bytes[..len]
        .try_into()
        .map_err(|_| malformed("invalid Ed25519 signature length"))?;
    let key = lookup_key(node_id).ok_or(CryptoError::InvalidSignature)?;
    ed25519::verify(&key, &payload(node, time, nonce, &audience), sig)?;
    cache.record_verified(NonceScope::Cdn, &node_id, &nonce_bytes, timestamp, now)?;
    Ok(node_id)
}

/// Signed payload (v2): `relvo-cdn-v2|{node}|{time}|{nonce}|{audience}`,
/// where `audience` is `{normalized_authority}|{path}`. The `|` separator
/// therefore appears exactly twice at the tail: authority/path inside the
/// audience and the audience itself as the last payload field. Because
/// authority and path validation reject any additional `|`, this split is
/// unambiguous. Pre-v2 payloads (no audience) are rejected: their
/// signatures never match the v2 payload recomputed here.
fn payload(node: &str, time: &str, nonce: &str, audience: &str) -> Vec<u8> {
    format!("relvo-cdn-v2|{node}|{time}|{nonce}|{audience}").into_bytes()
}

fn malformed(reason: &str) -> CryptoError {
    CryptoError::MalformedToken(reason.into())
}
