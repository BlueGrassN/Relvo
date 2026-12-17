//! Recover the old executable before asking the service manager to restart.
//! No restart is safe until the restore itself has been verified.
use std::{fs, io, path::Path};

use super::{RestartHook, WatchdogOutcome, WatchdogPaths};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryFailure {
    #[error("backup is missing")]
    MissingBackup,
    #[error("backup is not a regular file")]
    InvalidBackup,
    #[error("could not inspect backup ({0})")]
    Inspect(io::ErrorKind),
    #[error("could not restore backup ({0})")]
    Restore(io::ErrorKind),
    #[error("restored executable does not match the backup")]
    Mismatch,
    #[error("could not sync restored binary directory ({0})")]
    Sync(io::ErrorKind),
    #[error("old executable restored, but service restart failed")]
    Restart,
    #[error("could not clear health acknowledgement ({0})")]
    Ack(io::ErrorKind),
}

pub(super) fn backup_metadata(path: &Path) -> Result<fs::Metadata, RecoveryFailure> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(meta),
        Ok(_) => Err(RecoveryFailure::InvalidBackup),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(RecoveryFailure::MissingBackup),
        Err(e) => Err(RecoveryFailure::Inspect(e.kind())),
    }
}

pub(crate) fn same_binary(expected: &fs::Metadata, current: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(current).is_ok_and(|actual| {
            actual.is_file() && actual.dev() == expected.dev() && actual.ino() == expected.ino()
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (expected, current);
        false
    }
}

pub(crate) fn restore(paths: &WatchdogPaths) -> Result<(), RecoveryFailure> {
    let expected = backup_metadata(&paths.backup_path)?;
    if same_binary(&expected, &paths.current_path) {
        return Err(RecoveryFailure::Mismatch);
    }
    fs::rename(&paths.backup_path, &paths.current_path)
        .map_err(|error| RecoveryFailure::Restore(error.kind()))?;
    if !same_binary(&expected, &paths.current_path) {
        return Err(RecoveryFailure::Mismatch);
    }
    let dir = paths
        .current_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|err| RecoveryFailure::Sync(err.kind()))
}

pub(crate) fn clear_ack(paths: &WatchdogPaths) -> Result<(), RecoveryFailure> {
    match fs::remove_file(&paths.ack_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(RecoveryFailure::Ack(e.kind())),
    }
}

/// Return success only for a verified restore and a successful restart request.
/// An untrusted or missing backup must never start the failed candidate again.
#[must_use]
pub fn rollback(paths: &WatchdogPaths, restart: &dyn RestartHook) -> WatchdogOutcome {
    let cleared = clear_ack(paths);
    if let Err(error) = cleared {
        tracing::error!(%error, "rollback acknowledgement cleanup failed");
    }
    let recovery = restore(paths)
        .and_then(|()| restart.restart().map_err(|_| RecoveryFailure::Restart))
        .and(cleared);
    match recovery {
        Ok(()) => WatchdogOutcome::RolledBack,
        Err(error) => {
            tracing::error!(%error, "agent rollback failed");
            WatchdogOutcome::RecoveryFailed(error)
        }
    }
}
