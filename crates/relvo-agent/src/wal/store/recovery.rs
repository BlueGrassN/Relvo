//! Validate the complete prefix before any truncation of the original WAL.
use relvo_proto::{Message, v1::TrafficBatchReport};
use std::collections::BTreeMap;
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, Read},
    path::Path,
};

use super::super::format::{RecoveredFrame, parse_frames};
use super::page::{Entry, Page};
use super::{
    KIND_ACK, KIND_BATCH, KIND_PAGE, KIND_SENT, KIND_WATERMARK, StoredBatch, WalConfig, WalError,
    limits,
};

#[derive(Default)]
pub(super) struct Recovered {
    pub file_bytes: u64,
    pub next_seq_id: u64,
    pub batches: BTreeMap<u64, StoredBatch>,
    pub reclaimed: u64,
    last: u64,
}
fn corrupt(frame: &RecoveredFrame, reason: &'static str) -> WalError {
    WalError::Corrupt {
        offset: frame.end_offset as u64,
        reason,
    }
}

fn number(frame: &RecoveredFrame) -> Result<u64, WalError> {
    Ok(u64::from_be_bytes(
        frame
            .payload
            .as_slice()
            .try_into()
            .map_err(|_| corrupt(frame, "bad u64 frame payload"))?,
    ))
}

impl Recovered {
    fn add(&mut self, frame: &RecoveredFrame) -> Result<(), WalError> {
        let (seq, entry) = match frame.kind {
            KIND_BATCH => {
                let report = TrafficBatchReport::decode(frame.payload.as_slice())
                    .map_err(|_| corrupt(frame, "batch frame decode"))?;
                if !limits::fits_wire(&report) {
                    return Err(corrupt(
                        frame,
                        "batch exceeds traffic item or control frame limit",
                    ));
                }
                limits::validate_samples(&report.items, report.reported_at_unix)
                    .map_err(|reason| corrupt(frame, reason))?;
                (report.seq_id, Entry::Single(report))
            }
            KIND_PAGE => {
                let page = Page::recover(&frame.payload, frame.end_offset)?;
                (page.first, Entry::Page(page))
            }
            KIND_WATERMARK => {
                self.next_seq_id = self.next_seq_id.max(number(frame)?);
                return Ok(());
            }
            KIND_SENT => {
                if let Some(stored) = self.batches.get_mut(&number(frame)?) {
                    stored.sent = true;
                }
                return Ok(());
            }
            KIND_ACK => {
                if let Some(stored) = self.batches.remove(&number(frame)?) {
                    self.reclaimed = self
                        .reclaimed
                        .saturating_add(stored.entry.disk_len() as u64);
                }
                return Ok(());
            }
            _ => return Err(corrupt(frame, "unknown frame kind")),
        };
        if seq <= self.last {
            return Err(corrupt(frame, "invalid or overlapping sequence"));
        }
        self.last = entry.last();
        self.next_seq_id = self.next_seq_id.max(self.last.saturating_add(1));
        self.batches.insert(seq, StoredBatch { entry, sent: false });
        Ok(())
    }
}
pub(super) fn read(path: &Path, config: WalConfig) -> Result<Recovered, WalError> {
    let mut state = Recovered {
        next_seq_id: 1,
        ..Recovered::default()
    };
    if !path.exists() {
        return Ok(state);
    }
    // Keep at most one bounded encoded frame and one decoded page in
    // scratch, irrespective of the size or duration of an outage.
    let mut input = BufReader::new(File::open(path)?);
    let length = input.get_ref().metadata()?.len();
    while length - state.file_bytes >= 4 {
        let mut header = [0; 4];
        input.read_exact(&mut header)?;
        let len = u32::from_be_bytes(header) as usize;
        if len == 0 || len > config.max_frame_len {
            return Err(WalError::Corrupt {
                offset: state.file_bytes,
                reason: "frame length out of bounds",
            });
        }
        let total = len
            .checked_add(4 + super::super::format::FRAME_HASH_LEN)
            .ok_or(WalError::Corrupt {
                offset: state.file_bytes,
                reason: "frame length overflow",
            })?;
        if total as u64 > length - state.file_bytes {
            break;
        }
        let mut bytes = vec![0; total];
        bytes[..4].copy_from_slice(&header);
        input.read_exact(&mut bytes[4..])?;
        let (mut frames, _) =
            parse_frames(&bytes, config.max_frame_len).map_err(|error| match error {
                WalError::Corrupt { reason, .. } => WalError::Corrupt {
                    offset: state.file_bytes,
                    reason,
                },
                other => other,
            })?;
        let mut frame = frames.pop().ok_or(WalError::Corrupt {
            offset: state.file_bytes,
            reason: "missing WAL record",
        })?;
        state.file_bytes += total as u64;
        frame.end_offset = usize::try_from(state.file_bytes).unwrap_or(usize::MAX);
        state.add(&frame)?;
    }
    drop(input);
    if state.file_bytes < length {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(state.file_bytes)?;
        file.sync_all()?;
    }
    Ok(state)
}
