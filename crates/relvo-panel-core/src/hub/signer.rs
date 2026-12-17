//! Snapshot and endpoint signing (protocol §4.1.6 and §4.1.8).
//! The panel and agent share the canonical snapshot encoder.

use std::sync::Arc;

use relvo_crypto::ed25519::{SigningKey, VerifyingKey};
use relvo_proto::canonical::snapshot_domain;
pub use relvo_proto::canonical::{
    canonical_delta, canonical_egress, canonical_full, canonical_rule,
};
use relvo_proto::v1::{EndpointsUpdate, FullSnapshot, SignedDeltaBatch};
use sha2::{Digest, Sha256};

fn snapshot_hash(cluster_epoch: &str, kind: &str, canonical: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(snapshot_domain(cluster_epoch, kind));
    hasher.update(canonical);
    hasher.finalize().into()
}

/// Recomputed `snapshot_hash` for a delta batch (`kind = "delta"`).
#[must_use]
pub fn delta_snapshot_hash(batch: &SignedDeltaBatch) -> [u8; 32] {
    snapshot_hash(&batch.cluster_epoch, "delta", &canonical_delta(batch))
}

/// Recomputed `snapshot_hash` for a full snapshot (`kind = "full"`).
#[must_use]
pub fn full_snapshot_hash(full: &FullSnapshot) -> [u8; 32] {
    snapshot_hash(&full.cluster_epoch, "full", &canonical_full(full))
}

fn len_u32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

fn put_len(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&len_u32(bytes.len()).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Canonical `EndpointsUpdate` signature input (§4.1.8),
/// byte-exact with the agent verifier (`conn/endpoints.rs`).
#[must_use]
pub fn endpoints_sign_input(update: &EndpointsUpdate) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"relvo-v1|endpoints|");
    put_len(&mut out, update.cluster_epoch.as_bytes());
    out.extend_from_slice(&update.epoch.to_be_bytes());
    out.extend_from_slice(&update.issued_at_unix.to_be_bytes());
    out.extend_from_slice(&len_u32(update.agent_endpoints.len()).to_be_bytes());
    for endpoint in &update.agent_endpoints {
        put_len(&mut out, endpoint.as_bytes());
    }
    let mut pins: Vec<&String> = update.panel_spki_pins.iter().collect();
    pins.sort();
    pins.dedup();
    out.extend_from_slice(&len_u32(pins.len()).to_be_bytes());
    for pin in pins {
        put_len(&mut out, pin.as_bytes());
    }
    out
}

/// The binary injects the panel signer because `CaService` exposes
/// no general-purpose signing method.
pub trait PanelSigner: Send + Sync {
    fn verifying_key(&self) -> VerifyingKey;
    /// Sign an arbitrary canonical payload (snapshot hash bytes,
    /// endpoints sign-input, ...). Domain separation lives in the
    /// payload construction, per §4.1.6/§4.1.8.
    fn sign(&self, payload: &[u8]) -> [u8; 64];
}

/// [`PanelSigner`] over a locally held key; `Debug` redacts it.
pub struct Ed25519Signer {
    key: SigningKey,
    verifying: VerifyingKey,
}

impl Ed25519Signer {
    #[must_use]
    pub fn new(key: SigningKey) -> Self {
        let verifying = key.verifying_key();
        Self { key, verifying }
    }
}

impl std::fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("verifying_key", &"[REDACTED]")
            .finish()
    }
}

impl PanelSigner for Ed25519Signer {
    fn verifying_key(&self) -> VerifyingKey {
        self.verifying
    }
    fn sign(&self, payload: &[u8]) -> [u8; 64] {
        relvo_crypto::ed25519::sign(&self.key, payload)
    }
}

impl PanelSigner for Arc<Ed25519Signer> {
    fn verifying_key(&self) -> VerifyingKey {
        (**self).verifying_key()
    }
    fn sign(&self, payload: &[u8]) -> [u8; 64] {
        (**self).sign(payload)
    }
}

/// Sign a delta batch in place: set `issued_at_unix`, `snapshot_hash`
/// (canonical §4.1.6 `delta` hash) and `panel_signature` (Ed25519 over
/// the 32 hash bytes).
pub fn sign_delta(signer: &dyn PanelSigner, batch: &mut SignedDeltaBatch, issued_at_unix: i64) {
    batch.issued_at_unix = issued_at_unix;
    let hash = delta_snapshot_hash(batch);
    batch.snapshot_hash = hash.to_vec();
    batch.panel_signature = signer.sign(&hash).to_vec();
}

/// Sign a full snapshot in place (same contract as [`sign_delta`],
/// `kind = "full"`).
pub fn sign_full(signer: &dyn PanelSigner, full: &mut FullSnapshot, issued_at_unix: i64) {
    full.issued_at_unix = issued_at_unix;
    let hash = full_snapshot_hash(full);
    full.snapshot_hash = hash.to_vec();
    full.panel_signature = signer.sign(&hash).to_vec();
}

/// Sign an endpoints update in place (agent verifier §4.1.8).
pub fn sign_endpoints(signer: &dyn PanelSigner, update: &mut EndpointsUpdate, issued_at_unix: i64) {
    update.issued_at_unix = issued_at_unix;
    let input = endpoints_sign_input(update);
    update.panel_signature = signer.sign(&input).to_vec();
}

pub use super::upgrade::upgrade_task_sign_input;
