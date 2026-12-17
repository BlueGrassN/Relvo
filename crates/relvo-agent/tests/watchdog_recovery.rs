#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! Exercise the actual production launcher with local wrappers. The process
//! running those wrappers has a private PATH containing no host init tools.
use relvo_agent::{
    service::render::InitSystem,
    updater::watchdog::{
        RecoveryFailure, RestartHook, SelfReexecSpawner, WatchdogOutcome, WatchdogPaths,
        WatchdogSpawner, rollback, watchdog_pidfile,
    },
};
use std::{
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("relvo-recovery-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    fn paths(&self) -> WatchdogPaths {
        let current = self.0.join("agent");
        fs::write(&current, b"old").unwrap();
        let mut paths = WatchdogPaths::for_task(
            &self.0,
            "test-update",
            "2.0.0",
            &current,
            &self.0.join("agent.toml"),
        );
        paths.binary_to_spawn = self.0.join("staged");
        paths
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Restart(AtomicUsize);

impl RestartHook for Restart {
    fn restart(&self) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("synthetic restart error".into())
    }
}

#[test]
fn no_restart_without_verified_restore_and_no_success_on_failed_restart() {
    let fixture = Fixture::new();
    let paths = fixture.paths();
    let restart = Restart(AtomicUsize::new(0));
    let check = |reason| {
        assert_eq!(
            rollback(&paths, &restart),
            WatchdogOutcome::RecoveryFailed(reason)
        );
    };
    check(RecoveryFailure::MissingBackup);
    std::os::unix::fs::symlink(&paths.current_path, &paths.backup_path).unwrap();
    check(RecoveryFailure::InvalidBackup);
    fs::remove_file(&paths.backup_path).unwrap();
    fs::hard_link(&paths.current_path, &paths.backup_path).unwrap();
    check(RecoveryFailure::Mismatch);
    fs::remove_file(&paths.current_path).unwrap();
    fs::create_dir(&paths.current_path).unwrap();
    assert!(matches!(
        rollback(&paths, &restart),
        WatchdogOutcome::RecoveryFailed(RecoveryFailure::Restore(_))
    ));
    assert_eq!(restart.0.load(Ordering::SeqCst), 0);
    fs::remove_dir(&paths.current_path).unwrap();
    fs::write(&paths.current_path, b"new").unwrap();
    check(RecoveryFailure::Restart);
    assert_eq!(restart.0.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(&paths.current_path).unwrap(), b"old");
}

#[test]
fn snapshot_presence_checked_before_any_launch() {
    let fixture = Fixture::new();
    let paths = fixture.paths();
    fs::write(&paths.binary_to_spawn, b"not executable").unwrap();
    let launch = SelfReexecSpawner::new(InitSystem::Procd);
    let missing = launch
        .clone()
        .requiring_snapshot(true)
        .spawn_watchdog(&paths)
        .unwrap_err();
    assert!(missing.contains("snapshot is missing"));
    fs::write(fixture.0.join("snapshot.wal"), b"").unwrap();
    assert!(
        launch
            .spawn_watchdog(&paths)
            .unwrap_err()
            .contains("invalid pre-upgrade snapshot")
    );
}

fn wrapper(path: &Path, text: &str) {
    fs::write(path, format!("#!/bin/sh\nset -eu\n{text}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn delayed_and_failing_launchers() {
    let fixture = Fixture::new();
    // Only this child receives the wrapper directory as its entire PATH.
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "sandbox_launchers"])
        .env("PATH", &fixture.0)
        .env("RELVO_FIXTURE_WRAPPERS", &fixture.0)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
#[ignore = "invoked in the restricted child of delayed_and_failing_launchers"]
fn sandbox_launchers() {
    let bin = PathBuf::from(std::env::var_os("RELVO_FIXTURE_WRAPPERS").unwrap());
    assert_eq!(std::env::var_os("PATH").unwrap(), bin);
    for init in [InitSystem::Systemd, InitSystem::OpenRc, InitSystem::Procd] {
        for success in [false, true] {
            exercise(&bin, init, success);
        }
    }
}

fn exercise(bin: &Path, init: InitSystem, success: bool) {
    let fixture = Fixture::new();
    let paths = fixture.paths();
    fs::hard_link(&paths.current_path, &paths.backup_path).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_relvo-agent"), &paths.binary_to_spawn).unwrap();
    let failing = "/bin/sleep 0.18; exit 9";
    let launch = SelfReexecSpawner::new(init);
    match init {
        InitSystem::Systemd => wrapper(
            &bin.join("systemd-run"),
            if success {
                "shift 2; /bin/sleep 0.18; exec \"$@\""
            } else {
                failing
            },
        ),
        InitSystem::OpenRc => {
            // A stale live PID must not count, even while the launcher lives.
            fs::write(watchdog_pidfile(&paths), std::process::id().to_string()).unwrap();
            wrapper(
                &bin.join("start-stop-daemon"),
                if success {
                    "pidfile=$5; exe=$7; shift 8; (/bin/sleep 0.18; exec \"$exe\" \"$@\") & echo $! > \"$pidfile\""
                } else {
                    failing
                },
            );
        }
        // Direct procd exec has no service wrapper. The failing candidate
        // stays alive briefly but never starts a watchdog.
        InitSystem::Procd if !success => wrapper(&paths.binary_to_spawn, failing),
        InitSystem::Procd => {}
    }
    let started = Instant::now();
    let result = launch.spawn_watchdog(&paths);
    if !success || init != InitSystem::Procd {
        assert!(
            started.elapsed() >= Duration::from_millis(150),
            "wrapper PID accepted before exec"
        );
    }
    if success {
        let pid = result.unwrap();
        let executable = fs::metadata(format!("/proc/{pid}/exe")).unwrap();
        let staged = fs::metadata(&paths.binary_to_spawn).unwrap();
        assert_eq!(
            (executable.dev(), executable.ino()),
            (staged.dev(), staged.ino())
        );
        // Abort pre-commit. No real service manager should ever run.
        fs::remove_file(&paths.backup_path).unwrap();
        if init == InitSystem::Procd {
            launch.cancel_watchdog(&paths).unwrap();
        }
    } else {
        assert!(result.is_err());
    }
    assert_eq!(fs::read(&paths.current_path).unwrap(), b"old");
    assert!(matches!(fs::metadata(&paths.ack_path), Err(e) if e.kind() == io::ErrorKind::NotFound));
}
