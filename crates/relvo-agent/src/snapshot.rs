//! Offline signed rule snapshot store and integrity verifier.
//!
//! Verification implements `docs/protocol.md` §4.1.6 exactly: empty
//! `cluster_epoch` rejects before verification, `snapshot_hash` is SHA-256
//! over a domain separator plus the canonical re-encoding of the decoded
//! message (fields 5/6/7 excluded, proto3 defaults omitted, `optional`
//! presence preserved, maps key-sorted, `required_extensions`
//! sorted+deduped), and `panel_signature` is Ed25519 over the 32-byte
//! hash. Unknown required extensions reject the whole message.

pub mod canonical;
pub mod state;
pub mod store;
pub mod verify;

pub use state::{AppliedSnapshot, Snapshot, SnapshotApplyError};
pub use store::{ApplyOutcome, PersistRequest, SnapshotStore, SnapshotStoreError};
pub use verify::{SnapshotVerifyError, VerifyOptions};
