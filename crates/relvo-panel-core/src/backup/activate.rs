//! Boot-only, single-writer SQLite switch. The service and any external
//! writers must be stopped; the staging and DB directories must share a
//! filesystem with hard links, atomic rename and fsync.
//!
//! 1. Journal the intent and generation epoch *before* modifying staged SQL.
//! 2. Preserve the quiescent previous main + WAL/hot journal under a unique
//!    `<live>.bak-<id>` name (open it with its adjacent sidecars). Keep the
//!    original names untouched until the rollback set, staged image, incoming
//!    link and Prepared journal are durable. A shared-memory index is derived
//!    and must never be installed with either database.
//! 3. Detach old sidecars, sync, atomically rename incoming over live, sync;
//!    only then commit Installed. The staged inode survives throughout.
//! 4. Verify the installed image before removing staged secrets and marker.
//!    Recovery replays these steps without guessing from file existence.
//!
//! Missing staged material without a journal requires offline recovery.
mod files;
mod journal;
use super::internal;
use crate::error::ApiError;
use files::{Image, link_once, live_target, suffixed, sync_file, unlink};
pub(super) use files::{regular, sync_dir};
use journal::{Phase, Switch};
pub(super) use journal::{ensure_marker_not_owned, ensure_no_unfinished_switch};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use std::fs;
use std::path::Path;

/// Checkpoint until the WAL is fully folded (`busy == 0` and all
/// log frames checkpointed), bounded retries, then require it —
/// the caller renames only the main DB file, so no committed
/// frame may remain in a sidecar.
pub(crate) async fn checkpoint_fully(db: &DatabaseConnection) -> Result<(), ApiError> {
    for _ in 0..10 {
        let row = db
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "PRAGMA wal_checkpoint(TRUNCATE)",
            ))
            .await
            .map_err(|_| internal("staged database checkpoint failed"))?
            .ok_or_else(|| internal("staged database checkpoint failed"))?;
        let busy: i64 = row
            .try_get_by_index(0)
            .map_err(|_| internal("staged database checkpoint failed"))?;
        let log: i64 = row
            .try_get_by_index(1)
            .map_err(|_| internal("staged database checkpoint failed"))?;
        let done: i64 = row
            .try_get_by_index(2)
            .map_err(|_| internal("staged database checkpoint failed"))?;
        if busy == 0 && done >= log {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Err(internal("staged database checkpoint busy"))
}

/// Outcome of [`activate_pending_restore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationOutcome {
    None,
    Swapped { new_epoch: String },
    AlreadySwapped,
}

type Step<'a> = &'a mut (dyn FnMut(&'static str) -> Result<(), ApiError> + Send);

fn preserve_previous(s: &Switch, rollback: &Path, step: Step<'_>) -> Result<(), ApiError> {
    if regular(&s.target)? != s.had_live {
        return Err(internal("original restore target changed before switch"));
    }
    for (suffix, point) in [
        ("", "backup-main"),
        ("-wal", "backup-wal"),
        ("-journal", "backup-journal"),
    ] {
        let src = suffixed(&s.target, suffix);
        let dst = suffixed(rollback, suffix);
        if regular(&src)? {
            if !s.had_live {
                return Err(internal(
                    "detached SQLite sidecar without original database",
                ));
            }
            link_once(&src, &dst)?;
            sync_file(&dst)?;
            step(point)?;
        } else if regular(&dst)? {
            return Err(internal(
                "rollback copy does not match the original database set",
            ));
        }
    }
    Ok(())
}

/// Finish any pending switch before constructing a live pool.
pub async fn activate_pending_restore(
    staging_dir: &Path,
    live_db_path: &Path,
    secret_dir: &Path,
    schema: &crate::migration::Schema,
) -> Result<ActivationOutcome, ApiError> {
    activate(staging_dir, live_db_path, secret_dir, schema, &mut |_| {
        Ok(())
    })
    .await
}

async fn activate(
    dir: &Path,
    live: &Path,
    secret: &Path,
    schema: &crate::migration::Schema,
    step: Step<'_>,
) -> Result<ActivationOutcome, ApiError> {
    let Some(marker) = super::read_pending_restore(dir)? else {
        return Ok(ActivationOutcome::None);
    };
    let staged = marker.staged_db_path(dir);
    let ca = marker.staged_ca_path(dir);
    let mut s =
        Switch::begin_or_resume(dir, secret, marker, live_target(live, dir)?, schema).await?;
    let live = s.target.clone();
    let parent = live
        .parent()
        .ok_or_else(|| internal("live database path invalid"))?;
    let incoming = suffixed(&live, &format!(".restore-incoming-{}", s.id.simple()));
    let rollback = suffixed(&live, &format!(".bak-{}", s.id.simple()));
    let new_epoch = format!("epoch-{}", s.id);
    let already_installed = matches!(s.phase, Phase::Installed(_));
    step("intent")?;

    if matches!(s.phase, Phase::Preparing) {
        if !regular(&staged)? || !regular(&ca)? {
            return Err(internal("staged restore files missing"));
        }
        super::sqlite::prepare_at_epoch(&staged, &ca, secret, schema, &new_epoch, || {
            step("sql-commit")
        })
        .await?;
        sync_file(&staged)?;
        sync_dir(dir)?;
        step("staged-checkpoint")?;
        let image = Image::of(&staged)?;
        preserve_previous(&s, &rollback, step)?;
        // Attempt the cross-directory link before touching ANY live name.
        link_once(&staged, &incoming)?;
        sync_dir(parent)?;
        step("rollback-and-incoming-synced")?;
        s.phase = Phase::Ready(image);
        s.save(dir)?;
        step("ready")?;
    }

    if let Phase::Ready(image) = &s.phase {
        image.verify(&staged)?;
        // An interrupted rename may have consumed incoming. Staged is still
        // an independent name for the complete checkpointed image.
        link_once(&staged, &incoming)?;
        for (suffix, point) in [
            ("-wal", "detach-wal"),
            ("-shm", "detach-shm"),
            ("-journal", "detach-journal"),
        ] {
            unlink(&suffixed(&live, suffix))?;
            step(point)?;
        }
        sync_dir(parent)?;
        step("sidecars-synced")?;
        fs::rename(&incoming, &live).map_err(|_| internal("atomic restore switch failed"))?;
        step("renamed")?;
        sync_dir(parent)?;
        step("live-synced")?;
        s.phase = Phase::Installed(image.clone());
        s.save(dir)?;
        step("installed")?;
    }

    let Phase::Installed(image) = &s.phase else {
        return Err(internal("restore switch not committed"));
    };
    image.verify(&live)?;
    // If incoming and live already referred to the same inode POSIX rename
    // is a no-op and can leave an extra link. This cleanup is repeatable.
    unlink(&incoming)?;
    sync_dir(parent)?;
    step("incoming-cleared")?;
    for (suffix, point) in [
        ("-wal", "staged-wal-cleared"),
        ("-shm", "staged-shm-cleared"),
        ("-journal", "staged-journal-cleared"),
        ("", "stage-cleared"),
    ] {
        unlink(&suffixed(&staged, suffix))?;
        step(point)?;
    }
    unlink(&ca)?;
    step("ca-cleared")?;
    sync_dir(dir)?;
    step("cleanup-synced")?;
    super::clear_verified_marker(dir)?;
    step("marker-cleared")?;
    if already_installed {
        Ok(ActivationOutcome::AlreadySwapped)
    } else {
        Ok(ActivationOutcome::Swapped { new_epoch })
    }
}

#[cfg(test)]
#[path = "../../tests/backup/switch_crash.rs"]
mod tests;
