//! Private, bounded switch journal. Keep the last installed receipt until the next restore: no
//! crash window ever deletes the only evidence of the preceding transition.
use super::super::{PendingRestore, atomic, internal, read_bounded_sync};
use super::files::{Image, disjoint, regular, sync_dir};
use crate::error::ApiError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub(super) fn journal_path(dir: &Path) -> PathBuf {
    dir.join(".restore-switch-v1.json")
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) enum Phase {
    Preparing,
    Ready(Image),
    Installed(Image),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Switch {
    pub id: Uuid,
    pub marker: PendingRestore,
    pub target: PathBuf,
    pub had_live: bool,
    pub phase: Phase,
}

impl Switch {
    pub(super) fn load(dir: &Path) -> Result<Option<Self>, ApiError> {
        let path = journal_path(dir);
        if !regular(&path)? {
            return Ok(None);
        }
        let j: Self = serde_json::from_slice(&read_bounded_sync(&path, 128 * 1024)?)
            .map_err(|_| internal("unreadable restore switch journal"))?;
        j.marker.validate_identity()?;
        Ok(Some(j))
    }
    pub(super) async fn begin_or_resume(
        dir: &Path,
        secret: &Path,
        marker: PendingRestore,
        target: PathBuf,
        schema: &crate::migration::Schema,
    ) -> Result<Self, ApiError> {
        if let Some(old) = Self::load(dir)? {
            if old.marker == marker {
                if old.target != target {
                    return Err(internal("restore target changed during activation"));
                }
                disjoint(
                    dir,
                    secret,
                    &marker,
                    &target,
                    !matches!(old.phase, Phase::Preparing),
                )?;
                if !matches!(old.phase, Phase::Installed(_)) {
                    marker.verify_staged_schema(dir, schema).await?;
                }
                // Also covers a previous fsync error following the journal rename.
                sync_dir(dir)?;
                return Ok(old);
            }
            if !matches!(old.phase, Phase::Installed(_)) {
                return Err(internal(
                    "pending marker does not match unfinished restore switch",
                ));
            }
        }
        // A new switch requires both staged files, even when a live database exists.
        if !regular(&marker.staged_db_path(dir))? || !regular(&marker.staged_ca_path(dir))? {
            return Err(internal(
                "restore generation missing; keep marker and recover the staged files offline",
            ));
        }
        disjoint(dir, secret, &marker, &target, false)?;
        marker.verify_staged_schema(dir, schema).await?;
        let switch = Self {
            id: Uuid::new_v4(),
            marker,
            had_live: regular(&target)?,
            target,
            phase: Phase::Preparing,
        };
        switch.save(dir)?;
        Ok(switch)
    }
    pub(super) fn save(&self, dir: &Path) -> Result<(), ApiError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|_| internal("restore journal serialization failed"))?;
        atomic::replace_journal(&journal_path(dir), &bytes)
    }
}

pub(in crate::backup) fn ensure_no_unfinished_switch(dir: &Path) -> Result<(), ApiError> {
    if Switch::load(dir)?.is_some_and(|s| !matches!(s.phase, Phase::Installed(_))) {
        return Err(internal(
            "unfinished restore switch; marker retained for recovery",
        ));
    }
    Ok(())
}

/// Only the verified activation path may clear the marker it owns. A
/// completed journal from a past generation must not block a fresh stage.
pub(in crate::backup) fn ensure_marker_not_owned(dir: &Path) -> Result<(), ApiError> {
    let Some(switch) = Switch::load(dir)? else {
        return Ok(());
    };
    if !matches!(switch.phase, Phase::Installed(_))
        || super::super::read_pending_restore(dir)?.as_ref() == Some(&switch.marker)
    {
        return Err(internal(
            "restore marker owned by activation; retry before clearing",
        ));
    }
    Ok(())
}
