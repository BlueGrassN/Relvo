//! Snapshot verification hashes use the same canonical encoding as the panel.

use relvo_proto::canonical::snapshot_domain;
pub use relvo_proto::canonical::{canonical_delta, canonical_full};
use relvo_proto::v1::{FullSnapshot, SignedDeltaBatch};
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
