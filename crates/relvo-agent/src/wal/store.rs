//! Append-only traffic WAL: seq allocation, crash replay, ACK deletion,
//! sent-aware hourly compaction. See [`super::format`] for the file
//! format, fsync policy, and corrupt-tail rule.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use relvo_proto::Message as _;
use relvo_proto::v1::{TrafficBatchAck, TrafficBatchReport, TrafficDeltaItem};

mod limits;

use super::format::{
    FRAME_OVERHEAD, KIND_ACK, KIND_BATCH, KIND_SENT, KIND_WATERMARK, WalConfig, WalError,
    append_frame_rollback, encode_frame, encode_u64_frame, parse_frames, sync_dir,
};

#[derive(Debug, Clone)]
struct StoredBatch {
    report: TrafficBatchReport,
    sent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompactionOutcome {
    pub merged_batches: usize,
    pub merged_items: usize,
    pub new_seq_id: Option<u64>,
}

struct WalInner {
    file: File,
    file_bytes: u64,
    batches: BTreeMap<u64, StoredBatch>,
    next_seq_id: u64,
    reopen_pending: bool,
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

fn decode_u64(payload: &[u8], offset: usize) -> Result<u64, WalError> {
    let bytes: &[u8; 8] = payload.try_into().map_err(|_| WalError::Corrupt {
        offset: offset as u64,
        reason: "bad u64 frame payload",
    })?;
    Ok(u64::from_be_bytes(*bytes))
}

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
        let mut batches: BTreeMap<u64, StoredBatch> = BTreeMap::new();
        let mut next_seq_id: u64 = 1;
        let mut file_bytes: u64 = 0;
        if path.exists() {
            let mut bytes = Vec::new();
            File::open(&path)?.read_to_end(&mut bytes)?;
            let (frames, valid_len) = parse_frames(&bytes, config.max_frame_len)?;
            for frame in &frames {
                match frame.kind {
                    KIND_BATCH => {
                        let report =
                            TrafficBatchReport::decode(frame.payload.as_slice()).map_err(|_| {
                                WalError::Corrupt {
                                    offset: frame.end_offset as u64,
                                    reason: "batch frame decode",
                                }
                            })?;
                        if report.seq_id == 0 {
                            return Err(WalError::Corrupt {
                                offset: frame.end_offset as u64,
                                reason: "batch frame with seq_id 0",
                            });
                        }
                        // Validate complete records before trimming any torn tail.
                        // Replay must never split or renumber an existing batch.
                        if !limits::fits_wire(&report) {
                            return Err(WalError::Corrupt {
                                offset: frame.end_offset as u64,
                                reason: "batch exceeds traffic item or control frame limit",
                            });
                        }
                        limits::validate_samples(&report.items, report.reported_at_unix).map_err(
                            |reason| WalError::Corrupt {
                                offset: frame.end_offset as u64,
                                reason,
                            },
                        )?;
                        next_seq_id = next_seq_id.max(report.seq_id.saturating_add(1));
                        batches.insert(
                            report.seq_id,
                            StoredBatch {
                                report,
                                sent: false,
                            },
                        );
                    }
                    KIND_WATERMARK => {
                        let watermark = decode_u64(&frame.payload, frame.end_offset)?;
                        next_seq_id = next_seq_id.max(watermark);
                    }
                    KIND_SENT => {
                        let seq_id = decode_u64(&frame.payload, frame.end_offset)?;
                        if let Some(stored) = batches.get_mut(&seq_id) {
                            stored.sent = true;
                        }
                    }
                    KIND_ACK => {
                        let seq_id = decode_u64(&frame.payload, frame.end_offset)?;
                        batches.remove(&seq_id);
                    }
                    _ => {
                        return Err(WalError::Corrupt {
                            offset: frame.end_offset as u64,
                            reason: "unknown frame kind",
                        });
                    }
                }
            }
            file_bytes = valid_len as u64;
            if valid_len < bytes.len() {
                let file = OpenOptions::new().write(true).open(&path)?;
                file.set_len(file_bytes)?;
                file.sync_all()?;
            }
        }
        let existed = path.exists();
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        if !existed {
            file.sync_all()?;
            sync_dir(&path);
        }
        Ok(Self {
            path,
            config,
            inner: Mutex::new(WalInner {
                file,
                file_bytes: if existed { file_bytes } else { 0 },
                batches,
                next_seq_id,
                reopen_pending: false,
            }),
        })
    }

    fn append_frame(&self, inner: &mut WalInner, frame: &[u8]) -> Result<(), WalError> {
        if inner.reopen_pending {
            match OpenOptions::new()
                .append(true)
                .open(&self.path)
                .and_then(|file| file.metadata().map(|meta| (file, meta.len())))
            {
                Ok((file, len)) => {
                    inner.file = file;
                    inner.file_bytes = len;
                    inner.reopen_pending = false;
                }
                Err(error) => return Err(error.into()),
            }
        }
        let pre_len = inner.file_bytes;
        append_frame_rollback(&mut inner.file, pre_len, frame)?;
        inner.file_bytes = pre_len.saturating_add(frame.len() as u64);
        Ok(())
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
                report: report.clone(),
                sent: false,
            },
        );
        Ok(report)
    }

    #[must_use]
    pub fn pending(&self) -> Vec<TrafficBatchReport> {
        lock(&self.inner).map_or_else(
            |_| Vec::new(),
            |inner| {
                inner
                    .batches
                    .values()
                    .map(|stored| stored.report.clone())
                    .collect()
            },
        )
    }

    pub(crate) fn pending_ids(&self, limit: usize) -> Result<Vec<u64>, WalError> {
        let inner = lock(&self.inner)?;
        Ok(inner.batches.keys().take(limit).copied().collect())
    }

    pub(crate) fn report(&self, seq_id: u64) -> Result<Option<TrafficBatchReport>, WalError> {
        Ok(lock(&self.inner)?
            .batches
            .get(&seq_id)
            .map(|batch| batch.report.clone()))
    }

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
        let Some(stored) = inner.batches.get_mut(&seq_id) else {
            return Ok(false);
        };
        if stored.sent {
            return Ok(false);
        }
        let frame = encode_u64_frame(KIND_SENT, seq_id);
        self.append_frame(&mut inner, &frame)?;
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
        let mut inner = lock(&self.inner)?;
        let Some(stored) = inner.batches.get(&ack.seq_id) else {
            return Ok(false);
        };
        let item_count = u32::try_from(stored.report.items.len()).unwrap_or(u32::MAX);
        if ack.accepted_items < item_count {
            return Ok(false);
        }
        let frame = encode_u64_frame(KIND_ACK, ack.seq_id);
        self.append_frame(&mut inner, &frame)?;
        inner.batches.remove(&ack.seq_id);
        if inner.file_bytes > self.config.rewrite_after_bytes {
            let batches_snapshot = inner.batches.clone();
            let next_seq = inner.next_seq_id;
            self.rewrite(&mut inner, &batches_snapshot, next_seq)?;
        }
        Ok(true)
    }

    /// Merge un-sent batches older than `compaction_min_age_secs` into one
    /// fresh-seq batch only if their billing keys are disjoint.
    /// Sent batches are never merged: the panel may already hold
    /// them under their original seq id, and re-reporting their bytes
    /// under a new seq would double-count.
    pub fn compact(&self, now_unix: i64) -> Result<CompactionOutcome, WalError> {
        let mut inner = lock(&self.inner)?;
        let cutoff = now_unix.saturating_sub(self.config.compaction_min_age_secs);
        let eligible: Vec<u64> = inner
            .batches
            .iter()
            .filter(|(_, s)| !s.sent && s.report.reported_at_unix <= cutoff)
            .map(|(seq, _)| *seq)
            .collect();
        if eligible.len() < 2 {
            return Ok(CompactionOutcome::default());
        }
        let node_id = inner
            .batches
            .values()
            .next()
            .map_or_else(String::new, |s| s.report.node_id.clone());
        let Some(items) =
            limits::compact_items(eligible.iter().map(|seq| &inner.batches[seq].report))
        else {
            return Ok(CompactionOutcome::default());
        };
        limits::validate_samples(&items, now_unix).map_err(WalError::InvalidSample)?;
        let merged_items = items.len();
        let new_seq_id = inner.next_seq_id;
        let prospective_next = new_seq_id
            .checked_add(1)
            .ok_or(WalError::Full("seq_id space exhausted"))?;
        let report = TrafficBatchReport {
            node_id,
            seq_id: new_seq_id,
            reported_at_unix: now_unix,
            items,
        };
        // Individual source frames already obey the cap. Never replace them
        // with a single frame that this WAL could not append/replay. Keeping
        // their identities and timestamps unchanged also allows normal resend.
        let frame_len = report.encoded_len().saturating_add(FRAME_OVERHEAD);
        if !self.fits(&report) {
            tracing::debug!(
                frame_len,
                limit = self.config.max_frame_len,
                "skipping oversized WAL compaction; source batches retained"
            );
            return Ok(CompactionOutcome::default());
        }
        // Durably rewrite the prospective state FIRST; swap memory only
        // on success so a failed rewrite leaves memory == disk.
        let mut prospective = inner.batches.clone();
        for seq_id in &eligible {
            prospective.remove(seq_id);
        }
        prospective.insert(
            new_seq_id,
            StoredBatch {
                report,
                sent: false,
            },
        );
        self.rewrite(&mut inner, &prospective, prospective_next)?;
        inner.batches = prospective;
        inner.next_seq_id = prospective_next;
        Ok(CompactionOutcome {
            merged_batches: eligible.len(),
            merged_items,
            new_seq_id: Some(new_seq_id),
        })
    }

    /// Atomic rewrite: watermark + live batches (+ their sent marks),
    /// temp fsync, rename, dir fsync, reopen append handle.
    fn rewrite(
        &self,
        inner: &mut WalInner,
        batches: &BTreeMap<u64, StoredBatch>,
        next_seq: u64,
    ) -> Result<(), WalError> {
        let tmp_path = {
            let mut os = self.path.clone().into_os_string();
            os.push(".tmp");
            PathBuf::from(os)
        };
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            tmp.write_all(&encode_u64_frame(KIND_WATERMARK, next_seq))?;
            for (seq_id, stored) in batches {
                tmp.write_all(&encode_frame(KIND_BATCH, &stored.report.encode_to_vec()))?;
                if stored.sent {
                    tmp.write_all(&encode_u64_frame(KIND_SENT, *seq_id))?;
                }
            }
            tmp.sync_all()?;
        }
        std::fs::rename(&tmp_path, &self.path)?;
        sync_dir(&self.path);
        // Rename succeeded: the new state is durable/committed even if
        // reopening the handle transiently fails. Retry briefly, then
        // defer reopen to the next append (reopen_pending) instead of
        // returning an error with stale memory + unlinked handle.
        for _attempt in 0..3 {
            if let Ok((file, len)) = OpenOptions::new()
                .append(true)
                .open(&self.path)
                .and_then(|file| file.metadata().map(|meta| (file, meta.len())))
            {
                inner.file = file;
                inner.file_bytes = len;
                inner.reopen_pending = false;
                return Ok(());
            }
        }
        inner.reopen_pending = true;
        if let Ok(meta) = self.path.metadata() {
            inner.file_bytes = meta.len();
        }
        Ok(())
    }
}
