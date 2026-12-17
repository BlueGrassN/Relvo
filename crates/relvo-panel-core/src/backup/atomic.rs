//! Atomic private-file publishing.
use super::{ApiError, TempFileGuard, ensure_dir_0700, internal};
use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Atomic publish: same-dir tmp (0600, [`TempFileGuard`]ed) + file
/// fsync + rename + parent-dir fsync. On dir-sync failure the
/// just-published destination is removed and `Err` returned.
pub(super) fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<(), ApiError> {
    publish(path, bytes, false)
}

/// Replacing a switch journal must never unlink the only record of an
/// earlier phase if fsync reports an error after the atomic rename.
pub(super) fn replace_journal(path: &Path, bytes: &[u8]) -> Result<(), ApiError> {
    publish(path, bytes, true)
}

fn publish(path: &Path, bytes: &[u8], retain_on_sync_failure: bool) -> Result<(), ApiError> {
    let parent = path
        .parent()
        .ok_or_else(|| internal("backup path invalid"))?;
    ensure_dir_0700(parent)?;
    let tmp = parent.join(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut guard = TempFileGuard::new(tmp.clone());
    let write = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if write.is_err() {
        return Err(internal("backup write failed"));
    }
    std::fs::rename(&tmp, path).map_err(|_| internal("backup publish failed"))?;
    guard.disarm();
    let synced = std::fs::File::open(parent).and_then(|dir| dir.sync_all());
    if synced.is_err() {
        if !retain_on_sync_failure {
            let _ = std::fs::remove_file(path);
        }
        return Err(internal("backup directory sync failed"));
    }
    Ok(())
}
