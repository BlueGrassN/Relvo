//! Append-only traffic WAL: seq allocation, crash replay, ACK deletion,
//! sent-aware hourly compaction. See [`super::format`] for the file
//! format, fsync policy, and corrupt-tail rule.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use relvo_proto::Message as _;
use relvo_proto::v1::{TrafficBatchAck, TrafficBatchReport, TrafficDeltaItem};

mod durability;
mod limits;
mod pack;
mod page;

use durability::Repair;
use page::Entry;
use relvo_proto::v1::control_envelope::Payload;

use super::format::{
    FRAME_OVERHEAD, KIND_ACK, KIND_BATCH, KIND_PAGE, KIND_SENT, KIND_WATERMARK, WalConfig,
    WalError, encode_frame, encode_u64_frame, sync_dir,
};

#[derive(Debug, Clone)]
struct StoredBatch {
    entry: Entry,
    sent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompactionOutcome {
    /// Number of delivery slots returned by lossless page packing.
    pub packed_slots: usize,
}

struct WalInner {
    file: File,
    file_bytes: u64,
    reclaimed: u64,
    batches: BTreeMap<u64, StoredBatch>,
    next_seq_id: u64,
    repair: Repair,
    // Volatile disclosure by the current authenticated receiver. A restart
    // must not reuse feedback negotiated on an earlier connection.
    feedback: Option<(u64, bool)>,
}

pub struct TrafficWal {
    path: PathBuf,
    config: WalConfig,
    inner: Mutex<WalInner>,
}

#[allow(
    clippy::missing_fields_in_debug,
    reason = "summary-only debug avoids lock/state dump"
)]
impl std::fmt::Debug for TrafficWal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrafficWal")
            .field("path", &self.path)
            .field("pending", &self.pending_count())
            .finish()
    }
}

fn lock(inner: &Mutex<WalInner>) -> Result<std::sync::MutexGuard<'_, WalInner>, WalError> {
    inner.lock().map_err(|_| WalError::LockPoisoned)
}

mod recovery;
impl TrafficWal {
    /// Open (creating if needed) the WAL at `path` and replay it.
    /// Incomplete trailing bytes are truncated; complete corrupt frames
    /// refuse the open (fail closed).
    pub fn open(path: impl AsRef<Path>, config: WalConfig) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let recovered = recovery::read(&path, config)?;
        let existed = path.exists();
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        if !existed {
            file.sync_all()?;
        }
        // A failed directory sync can leave an existing name that has
        // not reached stable storage yet. Retry even on an existing WAL.
        sync_dir(&path)?;
        Ok(Self {
            path,
            config,
            inner: Mutex::new(WalInner {
                reclaimed: recovered.reclaimed,
                file,
                file_bytes: recovered.file_bytes,
                batches: recovered.batches,
                next_seq_id: recovered.next_seq_id,
                repair: Repair::None,
                feedback: None,
            }),
        })
    }

    /// Allocate the next seq id, append + fsync the batch frame, and only
    /// then publish it in memory. On `Full` the caller keeps its tagged
    /// observations for retry — traffic is never silently dropped.
    pub fn append_batch(
        &self,
        node_id: &str,
        items: Vec<TrafficDeltaItem>,
        reported_at_unix: i64,
    ) -> Result<TrafficBatchReport, WalError> {
        let mut inner = lock(&self.inner)?;
        if inner.batches.len() >= self.config.max_pending_batches {
            return Err(WalError::Full("too many pending batches"));
        }
        limits::validate_samples(&items, reported_at_unix).map_err(WalError::InvalidSample)?;
        let seq_id = inner.next_seq_id;
        let next_seq_id = seq_id
            .checked_add(1)
            .ok_or(WalError::Full("seq_id space exhausted"))?;
        let report = TrafficBatchReport {
            node_id: node_id.to_owned(),
            seq_id,
            reported_at_unix,
            items,
        };
        if !self.fits(&report) {
            return Err(WalError::Full("batch exceeds traffic item or frame limit"));
        }
        let frame = encode_frame(KIND_BATCH, &report.encode_to_vec());
        if inner.file_bytes.saturating_add(frame.len() as u64) > self.config.max_file_bytes {
            return Err(WalError::Full("wal file size limit reached"));
        }
        self.append_frame(&mut inner, &frame)?;
        inner.next_seq_id = next_seq_id;
        inner.batches.insert(
            seq_id,
            StoredBatch {
                entry: Entry::Single(report.clone()),
                sent: false,
            },
        );
        Ok(report)
    }

    #[must_use]
    pub fn pending(&self) -> Vec<TrafficBatchReport> {
        self.try_pending().unwrap_or_default()
    }

    /// Diagnostic full snapshot. Runtime delivery uses compressed frames directly.
    pub fn try_pending(&self) -> Result<Vec<TrafficBatchReport>, WalError> {
        let inner = lock(&self.inner)?;
        let mut out = Vec::new();
        for stored in inner.batches.values() {
            match &stored.entry {
                Entry::Single(report) => out.push(report.clone()),
                Entry::Page(page) => out.extend(page.unpack()?.reports),
            }
        }
        Ok(out)
    }

    pub(crate) fn pending_ids(&self, limit: usize) -> Result<Vec<u64>, WalError> {
        let inner = lock(&self.inner)?;
        // Keep the original sequence frontier while draining an outage.
        // The receiver may expire a later committed receipt before a failed
        // earlier page is retried. Never let that later page overtake it.
        let recovering = inner
            .batches
            .values()
            .any(|s| matches!(s.entry, Entry::Page(_)));
        let bound = if recovering { limit.min(1) } else { limit };
        Ok(inner.batches.keys().take(bound).copied().collect())
    }

    /// Freeze exactly the entry returned to the sender under the same lock.
    pub(crate) fn prepare_handoff(&self, seq_id: u64) -> Result<Option<Payload>, WalError> {
        let mut inner = lock(&self.inner)?;
        self.repair(&mut inner)?;
        let Some(stored) = inner.batches.get(&seq_id) else {
            return Ok(None);
        };
        let payload = stored.entry.payload();
        self.record_sent(&mut inner, seq_id)?;
        Ok(Some(payload))
    }

    /// Number of pending wire deliveries. The first sequence of a replay
    /// page is the key for that page's handoff and complete acknowledgement.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        lock(&self.inner).map_or(0, |inner| inner.batches.len())
    }

    #[must_use]
    pub fn next_seq_id(&self) -> u64 {
        lock(&self.inner).map_or(1, |inner| inner.next_seq_id)
    }

    /// Smallest seq id that may still be (re)sent — the panel-side
    /// `NODE.min_retained_seq_id` contract: seq ids below this are
    /// already confirmed or never existed.
    #[must_use]
    pub fn min_retained_seq_id(&self) -> u64 {
        lock(&self.inner).map_or(1, |inner| {
            inner
                .batches
                .keys()
                .next()
                .copied()
                .unwrap_or(inner.next_seq_id)
        })
    }

    #[must_use]
    pub fn is_sent(&self, seq_id: u64) -> bool {
        lock(&self.inner).is_ok_and(|inner| inner.batches.get(&seq_id).is_some_and(|s| s.sent))
    }

    /// Record that a batch was handed to the control sink (fsynced Sent
    /// frame). Returns `false` when the seq is unknown or already sent.
    pub fn mark_sent(&self, seq_id: u64) -> Result<bool, WalError> {
        let mut inner = lock(&self.inner)?;
        self.record_sent(&mut inner, seq_id)
    }

    fn record_sent(&self, inner: &mut WalInner, seq_id: u64) -> Result<bool, WalError> {
        let Some(stored) = inner.batches.get(&seq_id) else {
            return Ok(false);
        };
        if stored.sent {
            return Ok(false);
        }
        let frame = encode_u64_frame(KIND_SENT, seq_id);
        self.append_frame(inner, &frame)?;
        if let Some(stored) = inner.batches.get_mut(&seq_id) {
            stored.sent = true;
        }
        Ok(true)
    }

    /// Apply a panel `TrafficBatchAck`. The batch is deleted (Ack frame
    /// fsynced) only when `accepted_items` covers every item; a partial
    /// ACK retains the batch for whole-batch resend (panel dedups by
    /// `(node_id, seq_id)`, so resend is safe). Unknown seq ids are
    /// idempotent no-ops (duplicate ACK after restart/rewrite).
    pub fn ack(&self, ack: &TrafficBatchAck) -> Result<bool, WalError> {
        self.ack_inner(ack, false)
    }

    pub(crate) fn reset_feedback(&self) -> Result<(), WalError> {
        lock(&self.inner)?.feedback = None;
        Ok(())
    }

    /// Only a full reply correlated with an in-flight request in the current
    /// authenticated window may change compaction policy.
    pub(crate) fn ack_current(&self, ack: &TrafficBatchAck) -> Result<bool, WalError> {
        self.ack_inner(ack, true)
    }

    fn ack_inner(&self, ack: &TrafficBatchAck, matched: bool) -> Result<bool, WalError> {
        let mut inner = lock(&self.inner)?;
        let Some(stored) = inner.batches.get(&ack.seq_id) else {
            return Ok(false);
        };
        let item_count = u32::try_from(stored.entry.len()).unwrap_or(u32::MAX);
        let page = matches!(stored.entry, Entry::Page(_));
        if ack.accepted_items != item_count || ((matched || page) && !stored.sent) {
            return Ok(false);
        }
        let retired = stored.entry.disk_len() as u64;
        let frame = encode_u64_frame(KIND_ACK, ack.seq_id);
        self.append_frame(&mut inner, &frame)?;
        inner.batches.remove(&ack.seq_id);
        if matched && inner.feedback.is_none_or(|(seq, _)| ack.seq_id > seq) {
            inner.feedback = Some((ack.seq_id, ack.cumulative_accounting));
        }
        inner.reclaimed = inner.reclaimed.saturating_add(retired + frame.len() as u64);
        if inner.reclaimed >= self.config.rewrite_after_bytes
            || inner.file_bytes >= self.config.max_file_bytes
            || (inner.batches.is_empty()
                && (page || inner.file_bytes > self.config.rewrite_after_bytes))
        {
            let batches_snapshot = inner.batches.clone();
            let next_seq = inner.next_seq_id;
            if let Err(error) = self.rewrite(&mut inner, &batches_snapshot, next_seq) {
                // The ACK is already synced. A maintenance failure cannot
                // turn the durable commit back into an in-flight request.
                tracing::warn!(%error,"traffic journal reclaim deferred");
            }
        }
        Ok(true)
    }

    /// Pack a backlog into lossless delivery pages once old enough.
    /// Every report retains its original sequence and timestamp. Replacing
    /// several unsent reports with a new sequence would change the order of
    /// same-second samples and leave holes in the receiver's receipt history.
    /// Entries already sent are immutable, even if no ACK came back.
    pub fn compact(&self, now_unix: i64) -> Result<CompactionOutcome, WalError> {
        let mut inner = lock(&self.inner)?;
        let cutoff = now_unix.saturating_sub(self.config.compaction_min_age_secs);
        let (eligible, reports): (Vec<_>, Vec<_>) = inner
            .batches
            .iter()
            .filter_map(|(&seq, stored)| {
                let report = stored.entry.single()?;
                (!stored.sent && report.reported_at_unix <= cutoff).then_some((seq, report))
            })
            .unzip();
        let Some(first) = reports.first() else {
            return Ok(CompactionOutcome::default());
        };
        let archived = inner
            .batches
            .values()
            .any(|s| matches!(s.entry, Entry::Page(_)));
        let full = inner.batches.len() >= self.config.max_pending_batches
            || inner.file_bytes >= self.config.max_file_bytes.saturating_mul(9) / 10;
        // Amortize the atomic rewrite while a partial page is growing.
        // After traffic stops, always fold the remaining mature tail.
        if full || eligible.len() >= 8 || archived {
            let idle = reports.last().is_some_and(|report| {
                report.reported_at_unix
                    <= cutoff.saturating_sub(self.config.compaction_min_age_secs)
            });
            if !full && archived && eligible.len() < 256 && !idle {
                return Ok(CompactionOutcome::default());
            }
            return self.archive(&mut inner, &eligible);
        }
        if eligible.len() < 2 || reports.iter().any(|report| report.node_id != first.node_id) {
            return Ok(CompactionOutcome::default());
        }
        // Keep the tighter item and frame budgets for a small, non-urgent
        // backlog. Archive whole reports instead of flattening the run.
        if !limits::small_run_fits(
            reports.into_iter(),
            inner.feedback.is_some_and(|(_, enabled)| enabled),
            self.config.max_frame_len,
        ) {
            return Ok(CompactionOutcome::default());
        }
        self.archive(&mut inner, &eligible)
    }
}
