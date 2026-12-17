//! Idempotent traffic WAL with in-place hourly compaction.
//!
//! Append-only length-framed file with a per-record SHA-256 tag; seq ids
//! are allocated monotonically and never reused (persisted watermark);
//! panel ACK deletes the batch (partial ACKs retain it for dedup-safe
//! resend); batches unconfirmed for >10 minutes are compacted in place
//! only for disjoint (rule, leg, hour) keys and never after handoff to the
//! sink, since merging a possibly-received batch under a new seq would
//! double-count at the panel. Crash replay restores pending batches and
//! sent marks; an incomplete torn tail is truncated, a complete corrupt
//! frame refuses the open. See [`format`] for the exact layout.

pub mod format;
pub mod store;

pub use format::{WalConfig, WalError};
pub use store::{CompactionOutcome, TrafficWal};
