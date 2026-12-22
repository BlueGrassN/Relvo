//! Idempotent traffic WAL with in-place hourly compaction.
//!
//! Append-only length-framed file with a per-record SHA-256 tag; seq ids
//! are allocated monotonically and never reused (persisted watermark);
//! complete panel ACKs retire delivery units. For a prolonged outage,
//! streams share an hourly dictionary. Packed columns retain the exact
//! time, byte counters, direction, item order and original sequence of
//! every report. Short disjoint, unsent runs may be joined if safe.
//! Nothing handed off may be regrouped. Crash replay restores pending
//! reports and sent marks; only an incomplete tail is truncated. A corrupt
//! frame refuses the open. See [`format`] for the exact layout.

pub mod format;
pub mod store;

pub use format::{WalConfig, WalError};
pub use store::{CompactionOutcome, TrafficWal};
