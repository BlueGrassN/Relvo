//! The rename commits a new in-memory identity even if its directory sync
//! subsequently fails. Writes and send attempts wait for confirmed durability.
use super::super::format::append_frame_rollback;
use super::{
    KIND_SENT, KIND_WATERMARK, StoredBatch, TrafficWal, WalError, WalInner, encode_u64_frame,
    sync_dir,
};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::Write,
    path::PathBuf,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Repair {
    None,
    Directory,
    Tail,
}

impl TrafficWal {
    pub(super) fn repair(&self, inner: &mut WalInner) -> Result<(), WalError> {
        match inner.repair {
            Repair::None => return Ok(()),
            Repair::Directory => sync_dir(&self.path)?,
            Repair::Tail => {
                // A failed append attempts immediate rollback. Never let
                // the next frame hide a partial write if rollback failed.
                let length = inner.file.metadata()?.len();
                if length < inner.file_bytes {
                    return Err(WalError::Corrupt {
                        offset: length,
                        reason: "committed prefix truncated during rollback",
                    });
                }
                if length > inner.file_bytes {
                    inner.file.set_len(inner.file_bytes)?;
                }
                inner.file.sync_all()?;
            }
        }
        inner.repair = Repair::None;
        Ok(())
    }

    pub(super) fn append_frame(&self, inner: &mut WalInner, frame: &[u8]) -> Result<(), WalError> {
        self.repair(inner)?;
        let pre_len = inner.file_bytes;
        inner.repair = Repair::Tail;
        append_frame_rollback(&mut inner.file, pre_len, frame)?;
        inner.file_bytes = pre_len.saturating_add(frame.len() as u64);
        inner.repair = Repair::None;
        Ok(())
    }

    /// Acquire the replacement handle before renaming. If this fails the
    /// old path and every in-memory entry still describe the same prefix.
    pub(super) fn rewrite(
        &self,
        inner: &mut WalInner,
        batches: &BTreeMap<u64, StoredBatch>,
        next_seq: u64,
    ) -> Result<(), WalError> {
        self.repair(inner)?;
        let mut name = self.path.clone().into_os_string();
        name.push(".tmp");
        let tmp_path = PathBuf::from(name);
        let mut tmp = File::create(&tmp_path)?;
        tmp.write_all(&encode_u64_frame(KIND_WATERMARK, next_seq))?;
        for (seq_id, stored) in batches {
            tmp.write_all(&stored.entry.frame())?;
            if stored.sent {
                tmp.write_all(&encode_u64_frame(KIND_SENT, *seq_id))?;
            }
        }
        let bytes = tmp.metadata()?.len();
        if bytes > self.config.max_file_bytes {
            return Err(WalError::Full("rewrite exceeds WAL size limit"));
        }
        tmp.sync_all()?;
        drop(tmp);
        let next = OpenOptions::new().append(true).open(&tmp_path)?;
        std::fs::rename(&tmp_path, &self.path)?;
        self.install(inner, next, bytes);
        Ok(())
    }

    /// Never report rollback after a successful rename. Switch to the new
    /// file immediately and retain the sync obligation on failure.
    fn install(&self, inner: &mut WalInner, next: File, bytes: u64) {
        inner.file = next;
        inner.file_bytes = bytes;
        inner.reclaimed = 0;
        inner.repair = Repair::Directory;
        if let Err(error) = self.repair(inner) {
            tracing::warn!(%error, "traffic journal directory sync pending");
        }
    }
}

#[cfg(test)]
mod tests;
