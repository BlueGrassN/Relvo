//! A switch never moves the staged anchor or the old live main out of the
//! way. An incoming link in the destination directory allows a single rename.
use super::super::{PENDING_MARKER_FILENAME, PendingRestore, internal};
use crate::error::ApiError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

pub(in crate::backup) fn regular(path: &Path) -> Result<bool, ApiError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        _ => Err(internal("unexpected restore file type or access error")),
    }
}

pub(in crate::backup) fn sync_dir(dir: &Path) -> Result<(), ApiError> {
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| internal("restore directory sync failed"))
}

pub(super) fn sync_file(path: &Path) -> Result<(), ApiError> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| internal("restore file sync failed"))
}

pub(super) fn live_target(path: &Path, staging: &Path) -> Result<PathBuf, ApiError> {
    resolve_target(path, staging, sync_dir)
}

pub(super) fn resolve_target(
    path: &Path,
    staging: &Path,
    mut sync: impl FnMut(&Path) -> Result<(), ApiError>,
) -> Result<PathBuf, ApiError> {
    let parent = path
        .parent()
        .ok_or_else(|| internal("live database path invalid"))?;
    let name = path
        .file_name()
        .ok_or_else(|| internal("live database path invalid"))?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let mut create = fs::DirBuilder::new();
    create.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        create.mode(0o700);
    }
    // Never chmod a preexisting directory (including paths with '..').
    create
        .create(parent)
        .map_err(|_| internal("live database directory unavailable"))?;
    let actual = parent
        .canonicalize()
        .map_err(|_| internal("live database directory unavailable"))?;
    // Persist child directory entries bottom-up, before writing the switch
    // intent. Also do so on retry: a killed process may have created an
    // apparently-existing directory without syncing its entry in its parent.
    // An ancestor on another filesystem does not own an entry in this one.
    // The staged v1 marker is already our durable input. Do not require
    // reads/sync of unrelated ancestors above the directories' common root.
    let anchor = staging
        .canonicalize()
        .map_err(|_| internal("restore staging directory unavailable"))?;
    #[cfg(unix)]
    let device = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&actual)
            .map_err(|_| internal("live database directory unavailable"))?
            .dev()
    };
    for ancestor in actual.ancestors() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fs::metadata(ancestor)
                .map_err(|_| internal("restore ancestor unavailable"))?
                .dev()
                != device
            {
                break;
            }
        }
        sync(ancestor)?;
        if anchor.starts_with(ancestor) {
            break;
        }
    }
    Ok(actual.join(name))
}

/// Compare canonical *parents* with unchanged final names: rename replaces
/// a directory entry, it does not follow the final symlink. Reject nonregular
/// leaf entries. On native Linux also catch distinct paths to the same inode.
pub(super) fn disjoint(
    dir: &Path,
    secret: &Path,
    marker: &PendingRestore,
    target: &Path,
    publishing: bool,
) -> Result<(), ApiError> {
    let dir = dir
        .canonicalize()
        .map_err(|_| internal("restore staging directory unavailable"))?;
    let secret = secret
        .canonicalize()
        .map_err(|_| internal("restore secret directory unavailable"))?;
    let staged = marker.staged_db_path(&dir);
    let mut protected = vec![
        marker.staged_ca_path(&dir),
        dir.join(PENDING_MARKER_FILENAME),
        super::journal::journal_path(&dir),
        secret.join(crate::services::ca::storage::MASTER_KEY_FILENAME),
    ];
    for suffix in ["", "-wal", "-shm", "-journal"] {
        protected.push(suffixed(&staged, suffix));
    }
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let live = suffixed(target, suffix);
        let live_exists = regular(&live)?;
        for artifact in &protected {
            if live == *artifact {
                return Err(internal("live database overlaps restore artifacts"));
            }
            let artifact_exists = regular(artifact)?;
            // Our own live-main -> staged-main hard link is expected only
            // during replay of (or cleanup after) an already authorized publish.
            if live_exists
                && artifact_exists
                && !(publishing && suffix.is_empty() && *artifact == staged)
                && same_file(&live, artifact)?
            {
                return Err(internal("live database aliases restore artifacts"));
            }
        }
    }
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> Result<bool, ApiError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let id = |p: &Path| {
            fs::symlink_metadata(p)
                .map(|m| (m.dev(), m.ino()))
                .map_err(|_| internal("restore file identity unavailable"))
        };
        Ok(id(a)? == id(b)?)
    }
    #[cfg(not(unix))]
    {
        // The shipped platform is Linux. Without native inode identity use
        // conservative content equivalence rather than accepting aliases.
        Ok(Image::of(a)? == Image::of(b)?)
    }
}

pub(super) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub(super) fn unlink(path: &Path) -> Result<(), ApiError> {
    if regular(path)? {
        fs::remove_file(path).map_err(|_| internal("restore file cleanup failed"))?;
    }
    Ok(())
}

/// Persisted alongside a Prepared/Installed phase; unlike the mere presence
/// of a live file this proves which prepared generation actually occupies it.
#[derive(PartialEq, Eq, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Image {
    bytes: u64,
    sha256: [u8; 32],
}
impl Image {
    pub(super) fn of(path: &Path) -> Result<Self, ApiError> {
        if !regular(path)? {
            return Err(internal("restore database missing"));
        }
        let err = || internal("restore database fingerprint failed");
        let f = File::open(path).map_err(|_| err())?;
        let bytes = f.metadata().map_err(|_| err())?.len();
        let mut reader = f.take(bytes.saturating_add(1));
        let mut buffer = [0; 16 * 1024];
        let mut read = 0u64;
        let mut sha = Sha256::new();
        loop {
            let n = reader.read(&mut buffer).map_err(|_| err())?;
            if n == 0 {
                break;
            }
            sha.update(&buffer[..n]);
            read += n as u64;
        }
        if read != bytes {
            return Err(err());
        }
        Ok(Self {
            bytes,
            sha256: sha.finalize().into(),
        })
    }
    pub(super) fn verify(&self, path: &Path) -> Result<(), ApiError> {
        if !regular(path)?
            || fs::metadata(path)
                .map_err(|_| internal("restore database unavailable"))?
                .len()
                != self.bytes
            || *self != Self::of(path)?
        {
            return Err(internal(
                "restore database does not match the prepared generation",
            ));
        }
        Ok(())
    }
}

pub(super) fn link_once(from: &Path, to: &Path) -> Result<(), ApiError> {
    if !regular(from)? {
        return Err(internal("restore link source missing"));
    }
    match fs::hard_link(from, to) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists && regular(to)? => {
            // Never overwrite a backup, even if the base name is occupied.
            if !same_file(from, to)? {
                return Err(internal("restore link belongs to a different file"));
            }
        }
        Err(_) => {
            return Err(internal(
                "restore hard link failed (same filesystem required)",
            ));
        }
    }
    Ok(())
}
