//! On-disk WAL framing (documented design; the spec defines the
//! `TrafficBatchReport`/`TrafficBatchAck` wire contract and the
//! `min_retained_seq_id` watermark semantics, but no agent file format).
//!
//! Single append-only file, one writer, frames in append order:
//!
//! ```text
//! frame := u32be(body_len) || body || sha256(body)[0..16]
//! body  := kind_byte || payload
//!   kind 1 (Batch):     prost TrafficBatchReport, within control-frame
//!                       limits and with explicit per-item sample times
//!   kind 2 (Watermark): u64be next_seq_id   (seq ids are never reused,
//!                                            even after ACK + rewrite)
//!   kind 3 (Sent):      u64be seq_id        (handed to the control sink
//!                                            at least once; compaction
//!                                            must never merge these)
//!   kind 4 (Ack):       u64be seq_id        (panel-confirmed; batch is
//!                                            deleted from the live set)
//!   kind 5 (Page):      bounded zlib columns for whole, unsplit reports.
//!                       The first seq is the sent/ack frame key. Every
//!                       member retains its original identifier.
//! ```
//!
//! Recovery walks complete frames before the first defect:
//! - an **incomplete tail** (EOF inside length/body/hash — the only
//!   damage a torn append can produce in this single-writer file) is
//!   truncated away and fsynced; `append_batch` only returns a seq id
//!   after its complete frame is synced, so no acknowledged-to-caller
//!   batch is ever lost this way;
//! - a **complete frame with a bad hash or undecodable payload** is
//!   fail-closed corruption: opening refuses rather than silently
//!   dropping unconfirmed batches.
//!
//! Fsync policy: every append (batch/sent/ack) ends with `sync_all`
//! before returning; rewrites fsync the temp file, rename, then fsync
//! the directory. Batches arrive on the ~10 s telemetry tick, never on
//! the packet hot path, so per-batch fsync is cheap. Bounds (file size,
//! pending batch count, frame size) fail closed with `WalError::Full`
//! instead of dropping traffic silently.

use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};
use thiserror::Error;

pub const KIND_BATCH: u8 = 1;
pub const KIND_WATERMARK: u8 = 2;
pub const KIND_SENT: u8 = 3;
pub const KIND_ACK: u8 = 4;
pub const KIND_PAGE: u8 = 5;
pub const FRAME_HASH_LEN: usize = 16;
/// Length prefix, frame kind, and checksum surrounding the protobuf payload.
pub(super) const FRAME_OVERHEAD: usize =
    std::mem::size_of::<u32>() + std::mem::size_of::<u8>() + FRAME_HASH_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalConfig {
    /// Refuse appends once the file would exceed this size.
    pub max_file_bytes: u64,
    /// Bound the number of delivery units (reports or sealed pages).
    pub max_pending_batches: usize,
    /// Reject a single frame larger than this.
    pub max_frame_len: usize,
    /// Ack frames trigger a compaction rewrite past this file size.
    pub rewrite_after_bytes: u64,
    /// Batches younger than this are never compaction-merged.
    pub compaction_min_age_secs: i64,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 64 * 1024 * 1024,
            max_pending_batches: 10_000,
            max_frame_len: 16 * 1024 * 1024,
            rewrite_after_bytes: 4 * 1024 * 1024,
            compaction_min_age_secs: 600,
        }
    }
}

#[derive(Debug, Error)]
pub enum WalError {
    #[error("wal io error: {0}")]
    Io(#[from] io::Error),
    #[error("wal corrupt at offset {offset}: {reason}")]
    Corrupt { offset: u64, reason: &'static str },
    #[error("invalid traffic sample: {0}")]
    InvalidSample(&'static str),
    #[error("wal full: {0}")]
    Full(&'static str),
    #[error("wal state lock poisoned")]
    LockPoisoned,
}

#[must_use]
pub fn encode_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + payload.len());
    body.push(kind);
    body.extend_from_slice(payload);
    let digest = Sha256::digest(&body);
    let mut frame = Vec::with_capacity(4 + body.len() + FRAME_HASH_LEN);
    frame.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&digest[..FRAME_HASH_LEN]);
    frame
}

#[must_use]
pub fn encode_u64_frame(kind: u8, value: u64) -> Vec<u8> {
    encode_frame(kind, &value.to_be_bytes())
}

/// Writer abstraction for append rollback (real `File` in production,
/// mock fault injection in tests).
pub trait FrameWriter {
    fn frame_write_all(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn frame_sync(&self) -> io::Result<()>;
    fn frame_set_len(&mut self, len: u64) -> io::Result<()>;
}

impl FrameWriter for std::fs::File {
    fn frame_write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write as _;
        self.write_all(bytes)
    }

    fn frame_sync(&self) -> io::Result<()> {
        self.sync_all()
    }

    fn frame_set_len(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)
    }
}

/// Append one frame and sync; on any error truncate back to `pre_len`
/// (best-effort resync) so the stream stays at a clean frame boundary.
pub fn append_frame_rollback<W: FrameWriter>(
    writer: &mut W,
    pre_len: u64,
    frame: &[u8],
) -> Result<(), io::Error> {
    match writer
        .frame_write_all(frame)
        .and_then(|()| writer.frame_sync())
    {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = writer.frame_set_len(pre_len);
            let _ = writer.frame_sync();
            Err(error)
        }
    }
}

/// One recovered frame: `(kind, payload without the kind byte, end_offset)`.
pub struct RecoveredFrame {
    pub kind: u8,
    pub payload: Vec<u8>,
    pub end_offset: usize,
}

/// Parse all complete frames. Returns `(frames, valid_len)` where
/// `valid_len < bytes.len()` iff an incomplete tail was found (caller
/// truncates). A complete corrupt frame is [`WalError::Corrupt`].
pub fn parse_frames(
    bytes: &[u8],
    max_frame_len: usize,
) -> Result<(Vec<RecoveredFrame>, usize), WalError> {
    let mut frames = Vec::new();
    let mut offset = 0_usize;
    while offset < bytes.len() {
        let remaining = &bytes[offset..];
        if remaining.len() < 4 {
            break;
        }
        let len = u32::from_be_bytes([remaining[0], remaining[1], remaining[2], remaining[3]]);
        let len = usize::try_from(len).map_err(|_| WalError::Corrupt {
            offset: offset as u64,
            reason: "frame length overflow",
        })?;
        if len == 0 || len > max_frame_len {
            return Err(WalError::Corrupt {
                offset: offset as u64,
                reason: "frame length out of bounds",
            });
        }
        let Some(end) = offset
            .checked_add(4)
            .and_then(|at| at.checked_add(len))
            .and_then(|at| at.checked_add(FRAME_HASH_LEN))
        else {
            return Err(WalError::Corrupt {
                offset: offset as u64,
                reason: "frame length overflow",
            });
        };
        if end > bytes.len() {
            break;
        }
        let body = &bytes[offset + 4..offset + 4 + len];
        let claimed = &bytes[offset + 4 + len..end];
        let digest = Sha256::digest(body);
        if claimed != &digest[..FRAME_HASH_LEN] {
            return Err(WalError::Corrupt {
                offset: offset as u64,
                reason: "frame hash mismatch",
            });
        }
        let Some((kind, payload)) = body.split_first() else {
            return Err(WalError::Corrupt {
                offset: offset as u64,
                reason: "empty frame body",
            });
        };
        frames.push(RecoveredFrame {
            kind: *kind,
            payload: payload.to_vec(),
            end_offset: end,
        });
        offset = end;
    }
    Ok((frames, offset))
}

/// Flush the metadata of the directory containing a new or renamed WAL.
pub fn sync_dir(path: &Path) -> io::Result<()> {
    if cfg!(unix) {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockWriter {
        buf: Vec<u8>,
        fail_after: Option<usize>,
        fail_sync: bool,
    }

    impl FrameWriter for MockWriter {
        fn frame_write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
            if let Some(limit) = self.fail_after {
                let room = limit.saturating_sub(self.buf.len());
                let take = room.min(bytes.len());
                self.buf.extend_from_slice(&bytes[..take]);
                return Err(io::Error::new(io::ErrorKind::StorageFull, "injected"));
            }
            self.buf.extend_from_slice(bytes);
            Ok(())
        }

        fn frame_sync(&self) -> io::Result<()> {
            if self.fail_sync {
                return Err(io::Error::new(io::ErrorKind::StorageFull, "injected sync"));
            }
            Ok(())
        }

        fn frame_set_len(&mut self, len: u64) -> io::Result<()> {
            self.buf
                .truncate(usize::try_from(len).unwrap_or(usize::MAX));
            Ok(())
        }
    }

    #[test]
    fn append_rollback_mid_write_and_sync_faults() {
        let frame1 = encode_frame(1, b"hello");
        let frame2 = encode_frame(1, b"world!");
        let mut mock = MockWriter {
            buf: frame1.clone(),
            fail_after: Some(frame1.len() + 3),
            fail_sync: false,
        };
        let pre = frame1.len() as u64;
        assert!(append_frame_rollback(&mut mock, pre, &frame2).is_err());
        assert_eq!(mock.buf, frame1, "partial frame rolled back to pre_len");
        mock.fail_after = None;
        mock.fail_sync = true;
        assert!(append_frame_rollback(&mut mock, pre, &frame2).is_err());
        assert_eq!(mock.buf, frame1, "sync failure also rolled back");
        mock.fail_sync = false;
        append_frame_rollback(&mut mock, pre, &frame2).unwrap();
        let (recovered, consumed) = parse_frames(&mock.buf, 1024).unwrap();
        assert_eq!(consumed, mock.buf.len());
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[1].payload, b"world!");
    }
}
