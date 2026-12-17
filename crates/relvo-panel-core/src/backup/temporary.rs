//! Guards for temporary files whose writers have different lifetimes.
use super::{internal, remove_db_sidecars};
use crate::error::ApiError;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// RAII temp-file guard: removes the file (+ DB sidecars) on drop
/// unless disarmed. Covers error, panic/unwind, and cancellation
/// of the owning future/task.
pub(crate) struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}
impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_db_sidecars(&self.path);
        }
    }
}
/// SQLite's native worker may keep executing after its Rust requester
/// disappears. Guard a directory, not just the filenames that happen to
/// exist during Drop. Detach the whole namespace before cleanup so a late
/// open on the worker's original absolute pathname cannot recreate a DB or
/// journal. On Linux an already-open inode remains private until closed.
pub(super) struct PrivateWorkDir {
    parent: PathBuf,
    active: PathBuf,
    retired: PathBuf,
    detached: bool,
    cleaned: bool,
}
impl PrivateWorkDir {
    pub(super) fn new(parent: &Path, purpose: &str) -> Result<Self, ApiError> {
        let parent = parent
            .canonicalize()
            .map_err(|_| internal("backup work directory unavailable"))?;
        let id = Uuid::new_v4().simple();
        let active = parent.join(format!("{purpose}-{id}"));
        let retired = parent.join(format!(".tmp-reap-{id}"));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&active)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(&active);
        created.map_err(|_| internal("backup work directory creation failed"))?;
        Ok(Self {
            parent,
            active,
            retired,
            detached: false,
            cleaned: false,
        })
    }
    pub(super) fn database(&self) -> PathBuf {
        self.active.join("snapshot.db")
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if self.cleaned {
            return Ok(());
        }
        if !self.detached {
            ignore_missing(fs::rename(&self.active, &self.retired))?;
            self.detached = true;
        }
        ignore_missing(fs::remove_dir_all(&self.retired))?;
        fs::File::open(&self.parent)?.sync_all()?;
        self.cleaned = true;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<(), ApiError> {
        self.cleanup()
            .map_err(|_| internal("backup plaintext cleanup failed"))
    }
}
impl Drop for PrivateWorkDir {
    fn drop(&mut self) {
        // Also covers error/cancellation before SQLite returns. Do not
        // disclose paths and do not pretend a filesystem error erased data.
        if let Err(e) = self.cleanup() {
            #[cfg(target_os = "linux")]
            tracing::error!(io_kind = ?e.kind(), "backup plaintext cleanup failed");
            #[cfg(not(target_os = "linux"))]
            tracing::error!(io_kind = ?e.kind(), "backup plaintext cleanup failed; staging cleanup will retry");
        }
    }
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn uuid_hex(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn owned_temp(name: &str) -> bool {
    if let Some(id) = name
        .strip_prefix(".tmp-reap-")
        .or_else(|| name.strip_prefix(".tmp-"))
    {
        return uuid_hex(id);
    }
    let Some(id) = name
        .strip_prefix("export-")
        .or_else(|| name.strip_prefix("verify-"))
    else {
        return false;
    };
    uuid_hex(id)
        || [".db", ".db-wal", ".db-shm", ".db-journal"]
            .into_iter()
            .any(|suffix| id.strip_suffix(suffix).is_some_and(uuid_hex))
}

/// Reap stale plaintext from interrupted exports/validation only. Retain
/// unrelated archives and pending restore artifacts. Caller holds `op_lock`.
pub(super) fn sweep_stale_temps(dir: &Path) -> Result<(), ApiError> {
    let err = || internal("backup staging cleanup unavailable");
    let mut swept = false;
    for file in fs::read_dir(dir).map_err(|_| err())? {
        let file = file.map_err(|_| err())?;
        if !file.file_name().to_str().is_some_and(owned_temp) {
            continue;
        }
        let path = file.path();
        // Neither operation follows symlinks, including in a directory.
        let remove = if file.file_type().map_err(|_| err())?.is_dir() {
            fs::remove_dir_all(path)
        } else {
            fs::remove_file(path)
        };
        ignore_missing(remove).map_err(|_| err())?;
        swept = true;
    }
    if swept {
        super::activate::sync_dir(dir)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) use validation::ValidationNamespace;

#[cfg(target_os = "linux")]
mod validation {
    use super::{ApiError, Path, PathBuf, fs, ignore_missing, internal, io};
    use uuid::Uuid;

    /// The verifier's active and retired directory names must both live below a
    /// directory that nobody else can populate, even when TMPDIR is a shared /tmp.
    /// Never chmod/sweep the supplied parent. Never recursively remove an outer
    /// name in that parent's namespace.
    pub(in crate::backup) struct ValidationNamespace {
        path: PathBuf,
        cleaned: bool,
    }
    impl ValidationNamespace {
        pub(in crate::backup) fn new(parent: &Path) -> Result<Self, ApiError> {
            let parent = validation_parent(parent)?;
            let path = parent.join(format!("relvo-preflight-{}", Uuid::new_v4().simple()));
            create_private_dir(&path)
                .map_err(|_| internal("backup work directory creation failed"))?;
            Ok(Self {
                path,
                cleaned: false,
            })
        }

        pub(in crate::backup) fn path(&self) -> &Path {
            &self.path
        }

        fn cleanup(&mut self) -> io::Result<()> {
            if !self.cleaned {
                // The inner PrivateWorkDir detaches/reaps before this guard
                // drops, including when SQLite is still draining a cancelled call.
                // If something unexpected remains, fail rather than traverse it.
                ignore_missing(fs::remove_dir(&self.path))?;
                self.cleaned = true;
            }
            Ok(())
        }

        pub(in crate::backup) fn finish(mut self) -> Result<(), ApiError> {
            self.cleanup()
                .map_err(|_| internal("backup plaintext cleanup failed"))
        }
    }
    impl Drop for ValidationNamespace {
        fn drop(&mut self) {
            if let Err(e) = self.cleanup() {
                tracing::error!(io_kind = ?e.kind(), "backup validation namespace cleanup failed");
            }
        }
    }

    fn validation_parent(path: &Path) -> Result<PathBuf, ApiError> {
        checked_linux_parent(path, read_effective_uid())
    }

    fn checked_linux_parent(path: &Path, euid: Option<u32>) -> Result<PathBuf, ApiError> {
        use std::os::unix::fs::MetadataExt as _;

        let unavailable = || internal("backup work directory unavailable");
        let euid = euid.ok_or_else(unavailable)?;
        let parent = path.canonicalize().map_err(|_| unavailable())?;

        // Check canonical ancestors from root to leaf. In an already-checked
        // ancestor, an untrusted user cannot replace a trusted-owned directory:
        // either that ancestor denies writing or its sticky bit protects the
        // entry. Do not follow a path component that is now a symlink.
        let mut ancestor = PathBuf::new();
        for component in parent.components() {
            ancestor.push(component);
            let info = fs::symlink_metadata(&ancestor).map_err(|_| unavailable())?;
            if !info.is_dir() || !trusted_linux_dir(info.uid(), info.mode(), euid) {
                return Err(unavailable());
            }
        }
        Ok(parent)
    }

    fn trusted_linux_dir(owner: u32, mode: u32, euid: u32) -> bool {
        (owner == 0 || owner == euid) && (mode & 0o022 == 0 || mode & 0o1000 != 0)
    }

    fn read_effective_uid() -> Option<u32> {
        use std::io::Read as _;

        const LIMIT: u64 = 64 * 1024;
        let mut status = String::new();
        let read = fs::File::open("/proc/self/status")
            .ok()?
            .take(LIMIT + 1)
            .read_to_string(&mut status)
            .ok()?;
        if u64::try_from(read).ok()? > LIMIT {
            return None;
        }
        parse_effective_uid(&status)
    }

    fn parse_effective_uid(status: &str) -> Option<u32> {
        // Linux's Uid line lists real, effective, saved and filesystem UIDs.
        let line = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
        line.split_ascii_whitespace()
            .nth(1)?
            .parse::<u32>()
            .ok()
            .filter(|uid| *uid != u32::MAX)
    }

    fn create_private_dir(path: &Path) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::backup::{atomic_write_0600, temporary::PrivateWorkDir};
        use std::os::unix::fs::PermissionsExt as _;

        fn mode(path: &Path) -> u32 {
            fs::metadata(path)
                .expect("fixture metadata")
                .permissions()
                .mode()
                & 0o7777
        }

        #[test]
        fn validation_checks_linux_directory_owner_and_mode() {
            let euid = 1200;
            for (owner, mode, trusted) in [
                (0, 0o755, true),
                (0, 0o1777, true),
                (euid, 0o700, true),
                (euid, 0o1770, true),
                (euid, 0o770, false),
                (0, 0o777, false),
                (1300, 0o755, false),
                (1300, 0o1777, false),
            ] {
                assert_eq!(trusted_linux_dir(owner, mode, euid), trusted);
            }
        }

        #[test]
        fn validation_rejects_when_effective_uid_cannot_be_established() {
            let fixture =
                ValidationNamespace::new(&std::env::temp_dir()).expect("private fixture root");
            assert_eq!(
                parse_effective_uid("Name:\trelvo\nUid:\t0\t1200\t0\t1200\n"),
                Some(1200)
            );
            for status in [
                "",
                "Gid:\t0\t1200\t0\t1200",
                "Uid:\t0",
                "Uid:\t0\tunknown\t0\t0",
                "Uid:\t0\t4294967295\t0\t0",
            ] {
                let uid = parse_effective_uid(status);
                assert!(uid.is_none());
                assert!(checked_linux_parent(fixture.path(), uid).is_err());
            }
            assert_eq!(
                fs::read_dir(fixture.path())
                    .expect("fixture listing")
                    .count(),
                0
            );
            fixture.finish().expect("fixture cleanup");
        }

        #[test]
        fn validation_scratch_is_private_and_only_removes_its_own_namespace() {
            let fixture =
                ValidationNamespace::new(&std::env::temp_dir()).expect("private fixture root");
            let parent = fixture.path().join("tmp");
            create_private_dir(&parent).expect("fixture TMPDIR");
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o750)).expect("fixture mode");
            let other = parent.join(".tmp-0123456789abcdef0123456789abcdef");
            fs::write(&other, b"unrelated fixture").expect("sweeper-shaped sentinel");

            for finish in [true, false] {
                let ns = ValidationNamespace::new(&parent).expect("private namespace");
                let path = ns.path().to_owned();
                let work = PrivateWorkDir::new(&path, "verify").expect("private work directory");
                let db = work.database();
                atomic_write_0600(&db, b"synthetic snapshot").expect("fixture snapshot");
                assert_eq!(mode(&path), 0o700);
                assert_eq!(mode(db.parent().expect("work directory")), 0o700);
                assert_eq!(mode(&db), 0o600);
                if finish {
                    work.finish().expect("explicit detach and cleanup");
                    ns.finish().expect("explicit namespace cleanup");
                } else {
                    drop(work);
                    drop(ns);
                }
                assert!(!path.exists());
                assert_eq!(mode(&parent), 0o750);
                assert_eq!(
                    fs::read(&other).expect("preserved sentinel"),
                    b"unrelated fixture"
                );
                assert_eq!(fs::read_dir(&parent).expect("fixture listing").count(), 1);
            }

            // Only weaken this synthetic directory under our enclosing 0700
            // fixture. The checker must refuse it, not chmod or sweep it.
            let descendant = parent.join("private-child");
            create_private_dir(&descendant).expect("private fixture descendant");
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).expect("fixture mode");
            assert!(ValidationNamespace::new(&parent).is_err());
            assert!(ValidationNamespace::new(&descendant).is_err());
            assert_eq!(mode(&parent), 0o777);
            assert_eq!(mode(&descendant), 0o700);
            assert_eq!(
                fs::read_dir(&descendant)
                    .expect("descendant listing")
                    .count(),
                0
            );
            assert_eq!(fs::read_dir(&parent).expect("fixture listing").count(), 2);
            fs::remove_dir(descendant).expect("remove fixture descendant");
            fs::remove_file(other).expect("remove fixture sentinel");
            fs::remove_dir(parent).expect("remove empty fixture TMPDIR");
            fixture.finish().expect("fixture cleanup");
        }
    }
}
