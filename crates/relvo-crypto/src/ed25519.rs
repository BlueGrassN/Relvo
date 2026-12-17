use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::Mutex,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{
    Signer as _,
    pkcs8::{
        DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey,
        spki::der::pem::LineEnding,
    },
};
use ring::{
    digest::{Context, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::CryptoError;

pub use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

pub const CLOCK_SKEW_SECONDS: i64 = 60;

pub fn generate_keypair() -> Result<SigningKey, CryptoError> {
    let mut seed = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(&mut *seed)
        .map_err(|_| CryptoError::InvalidKey("system randomness unavailable".into()))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn private_key_to_pem(key: &SigningKey) -> Result<Zeroizing<String>, CryptoError> {
    key.to_pkcs8_pem(LineEnding::LF).map_err(invalid_key)
}

pub fn private_key_from_pem(pem: &str) -> Result<SigningKey, CryptoError> {
    SigningKey::from_pkcs8_pem(pem).map_err(invalid_key)
}

#[must_use]
pub fn private_key_to_hex(key: &SigningKey) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(key.as_bytes()))
}

pub fn private_key_from_hex(encoded: &str) -> Result<SigningKey, CryptoError> {
    let mut seed = Zeroizing::new([0; 32]);
    hex::decode_to_slice(encoded, &mut *seed).map_err(invalid_key)?;
    Ok(SigningKey::from_bytes(&seed))
}

#[must_use]
pub fn private_key_to_base64(key: &SigningKey) -> Zeroizing<String> {
    Zeroizing::new(STANDARD.encode(key.as_bytes()))
}

pub fn private_key_from_base64(encoded: &str) -> Result<SigningKey, CryptoError> {
    let mut bytes = Zeroizing::new([0; 33]);
    let len = STANDARD
        .decode_slice(encoded, &mut *bytes)
        .map_err(invalid_key)?;
    let seed = bytes[..len].try_into().map_err(invalid_key)?;
    Ok(SigningKey::from_bytes(seed))
}

pub fn public_key_to_pem(key: &VerifyingKey) -> Result<String, CryptoError> {
    key.to_public_key_pem(LineEnding::LF).map_err(invalid_key)
}

pub fn public_key_from_pem(pem: &str) -> Result<VerifyingKey, CryptoError> {
    VerifyingKey::from_public_key_pem(pem).map_err(invalid_key)
}

#[must_use]
pub fn public_key_to_hex(key: &VerifyingKey) -> String {
    hex::encode(key.as_bytes())
}

pub fn public_key_from_hex(encoded: &str) -> Result<VerifyingKey, CryptoError> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(encoded, &mut bytes).map_err(invalid_key)?;
    VerifyingKey::from_bytes(&bytes).map_err(invalid_key)
}

#[must_use]
pub fn public_key_to_base64(key: &VerifyingKey) -> String {
    STANDARD.encode(key.as_bytes())
}

pub fn public_key_from_base64(encoded: &str) -> Result<VerifyingKey, CryptoError> {
    let mut bytes = [0; 33];
    let len = STANDARD
        .decode_slice(encoded, &mut bytes)
        .map_err(invalid_key)?;
    VerifyingKey::from_bytes(bytes[..len].try_into().map_err(invalid_key)?).map_err(invalid_key)
}

fn invalid_key(error: impl std::fmt::Display) -> CryptoError {
    CryptoError::InvalidKey(error.to_string())
}

#[must_use]
pub fn sign(key: &SigningKey, payload: &[u8]) -> [u8; 64] {
    key.sign(payload).to_bytes()
}

pub fn verify(key: &VerifyingKey, payload: &[u8], signature: &[u8; 64]) -> Result<(), CryptoError> {
    key.verify_strict(payload, &Signature::from_bytes(signature))
        .map_err(|_| CryptoError::InvalidSignature)
}

/// UTF-8 node ID, the 32-byte server challenge, a big-endian signed Unix
/// timestamp, then a length-prefixed (`u32be`) UTF-8 cluster epoch.
/// The versioned domain separator `relvo-challenge-v2|` prevents reuse
/// of challenge signatures for other payloads. The signed epoch also
/// prevents replay across epochs. The verifier rejects v1 payloads,
/// which omit the epoch.
#[must_use]
#[allow(
    clippy::cast_possible_truncation,
    reason = "epoch strings are far below u32::MAX"
)]
pub fn challenge_payload(
    node_id: &str,
    nonce: &[u8; 32],
    timestamp: i64,
    cluster_epoch: &str,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(node_id.len() + 62 + cluster_epoch.len());
    bytes.extend_from_slice(b"relvo-challenge-v2|");
    bytes.extend_from_slice(node_id.as_bytes());
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&timestamp.to_be_bytes());
    bytes.extend_from_slice(&(cluster_epoch.len() as u32).to_be_bytes());
    bytes.extend_from_slice(cluster_epoch.as_bytes());
    bytes
}

#[must_use]
pub fn sign_challenge(
    key: &SigningKey,
    node_id: &str,
    nonce: &[u8; 32],
    timestamp: i64,
    cluster_epoch: &str,
) -> [u8; 64] {
    sign(
        key,
        &challenge_payload(node_id, nonce, timestamp, cluster_epoch),
    )
}

/// Use the enrolled node key and the server's outstanding nonce for this connection.
///
/// An empty `cluster_epoch` is a mismatch-class failure
/// (`InvalidSignature`): epoch binding is mandatory in v2, so an
/// absent epoch never verifies — even if the signature was made over
/// an empty-epoch payload.
#[allow(clippy::too_many_arguments)] // wire-mirrored fields: key, node, nonce, ts, epoch, sig, now, cache
pub fn verify_challenge(
    key: &VerifyingKey,
    node_id: &str,
    expected_nonce: &[u8; 32],
    timestamp: i64,
    cluster_epoch: &str,
    signature: &[u8; 64],
    now: i64,
    cache: &NonceCache,
) -> Result<(), CryptoError> {
    if cluster_epoch.is_empty() {
        return Err(CryptoError::InvalidSignature);
    }
    check_clock(timestamp, now)?;
    verify(
        key,
        &challenge_payload(node_id, expected_nonce, timestamp, cluster_epoch),
        signature,
    )?;
    cache.record_verified(
        NonceScope::Challenge,
        node_id.as_bytes(),
        expected_nonce,
        timestamp,
        now,
    )
}

pub(crate) fn check_clock(timestamp: i64, now: i64) -> Result<(), CryptoError> {
    if timestamp.abs_diff(now) > CLOCK_SKEW_SECONDS as u64 {
        return Err(CryptoError::ClockSkewExceeded);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum NonceScope {
    Challenge,
    Cdn,
}

type NonceKey = [u8; 32];
type NodeKey = [u8; 32];

#[derive(Debug, Default)]
struct NonceState {
    live: HashSet<NonceKey>,
    // Expiry entries carry the owning node's key so per-node counters can be
    // decremented as entries expire without rescanning the live set.
    by_expiry: BTreeSet<(i64, NonceKey, NodeKey)>,
    by_node: HashMap<NodeKey, usize>,
    latest_now: Option<i64>,
}

/// A process-local replay cache. When all slots are live, new admissions fail
/// with `ReplayedNonce` so an authenticated flood cannot evict a usable nonce.
/// Admissions are additionally capped per `(NonceScope, node)` so one
/// compromised node cannot fill the global table and lock out every other
/// node. Exceeding the per-node quota also fails with `ReplayedNonce`.
#[derive(Debug)]
pub struct NonceCache {
    capacity: usize,
    per_node_limit: usize,
    state: Mutex<NonceState>,
}

impl NonceCache {
    /// Default per-node limit: `capacity` itself below 4096 entries,
    /// otherwise `capacity / 64` clamped to `64..=512`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let per_node = if capacity >= 4096 {
            (capacity / 64).clamp(64, 512)
        } else {
            capacity
        };
        Self::new_with_per_node_limit(capacity, per_node)
    }

    /// Explicit per-node limit, clamped to the global capacity so a single
    /// node's quota can never exceed the whole table.
    #[must_use]
    pub fn new_with_per_node_limit(capacity: usize, per_node_limit: usize) -> Self {
        Self {
            capacity,
            per_node_limit: per_node_limit.min(capacity),
            state: Mutex::new(NonceState::default()),
        }
    }

    pub(crate) fn record_verified(
        &self,
        scope: NonceScope,
        node_id: &[u8],
        nonce: &[u8],
        timestamp: i64,
        now: i64,
    ) -> Result<(), CryptoError> {
        let mut digest = Context::new(&SHA256);
        digest.update(&[scope as u8]);
        digest.update(&(node_id.len() as u64).to_be_bytes());
        digest.update(node_id);
        digest.update(nonce);
        let key: NonceKey = digest
            .finish()
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let mut node_digest = Context::new(&SHA256);
        node_digest.update(&[scope as u8]);
        node_digest.update(&(node_id.len() as u64).to_be_bytes());
        node_digest.update(node_id);
        let node_key: NodeKey = node_digest
            .finish()
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let mut state = self.state.lock().map_err(|_| CryptoError::ReplayedNonce)?;
        // An older clock reading must never make a nonce eligible after eviction.
        let effective_now = state.latest_now.map_or(now, |previous| now.max(previous));
        let expires_at = timestamp.saturating_add(CLOCK_SKEW_SECONDS);
        if expires_at < effective_now {
            return Err(CryptoError::ClockSkewExceeded);
        }
        state.latest_now = Some(effective_now);
        while let Some(&(expiry, expired, expired_node)) = state.by_expiry.first() {
            if expiry >= effective_now {
                break;
            }
            state.by_expiry.pop_first();
            state.live.remove(&expired);
            if let Some(count) = state.by_node.get_mut(&expired_node) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.by_node.remove(&expired_node);
                }
            }
        }
        if state.live.contains(&key)
            || state.live.len() >= self.capacity
            || state.by_node.get(&node_key).copied().unwrap_or(0) >= self.per_node_limit
        {
            return Err(CryptoError::ReplayedNonce);
        }
        state.live.insert(key);
        state.by_expiry.insert((expires_at, key, node_key));
        *state.by_node.entry(node_key).or_insert(0) += 1;
        Ok(())
    }
}
