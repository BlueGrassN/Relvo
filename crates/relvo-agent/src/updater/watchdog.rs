//! Independent-session watchdog.
//!
//! The watchdog must run outside the service unit's cgroup.
//! Otherwise, `systemctl restart` with the default `KillMode=control-group`
//! would kill it before it could roll back the upgrade.
//! - systemd: `systemd-run --scope --unit=relvo-watchdog-<task_id>
//!   <new_binary> --relvo-watchdog …` puts the watchdog in its own
//!   transient scope unit, independent of `relvo-agent.service`.
//!   Operator semantics: `systemctl stop relvo-agent` does NOT stop
//!   an in-flight watchdog scope (by design, ≤30s); stop it
//!   explicitly with `systemctl stop relvo-watchdog-<task_id>.scope`.
//! - `OpenRC`: `start-stop-daemon --background --make-pidfile` (best
//!   effort detached; `OpenRC` has no per-service cgroup by default).
//! - `procd`: no equivalent detached-unit API in this seam — direct
//!   detached spawn, documented limitation (procd restart semantics
//!   differ; the swap itself is crash-safe via the `.bak` hardlink).
//!
//! The spawner execs the **staged/new binary path explicitly**
//! (`WatchdogPaths::binary_to_spawn`), never `current_exe`, and the
//! updater verifies the watchdog is alive before committing the swap.
//!
//! The spawner invokes the binary as
//! `<binary> --relvo-watchdog <task_id> <ack_path> <backup_path>
//! <current_path> <target_version> <swap_time_unix> <config_path>`.
//! The last argument selects the configuration for the `--self-test`
//! health probe. Parseable by [`watchdog_paths_from_args`] with no
//! other inputs. `swap_time_unix` is whole seconds since the epoch,
//! frozen into the argv at spawn (the updater sets `swap_time`
//! immediately before the spawn+commit sequence; the commit rename
//! follows the liveness check within milliseconds).
//!
//! The watchdog writes its own health acknowledgment through
//! [`run_watchdog_self_ack`] in the `main.rs` dispatch path.
//! The watchdog probes `<current> --version`
//! (exact `relvo-agent <target_version>`) AND requires
//! `<current> --self-test --config <config_path>` to exit 0
//! ([`probe_binary_health`]), requires the combined probe to keep succeeding across a
//! stability window, and on Linux requires a live, initialized
//! supervisor running the replacement inode, observed over a
//! credential-checked local socket. It then atomically writes
//! `<task_id>\n<target_version>\n` to `healthy_ack.<task_id>` and
//! removes `.bak`. This satisfies every [`validate_ack`] requirement
//! (regular file, exact content, mtime at/after `swap_time`) with
//! the new supervisor confirming a successful startup. [`run_watchdog`] remains for a cooperating ack writer;
//! its validation rules are unchanged.
//! The updater clears any pre-existing ack before spawn. Valid ack
//! ⇒ remove `.bak`; timeout/invalid ⇒ rename `.bak` back, fsync
//! dir, restart hook. Abort paths after a successful spawn cancel
//! the watchdog first ([`WatchdogSpawner::cancel_watchdog`]) so no
//! orphan scope can restart the service ~30s later.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod health;
mod spawn;
use crate::service::render::InitSystem;
pub use spawn::{
    SelfReexecSpawner, cancel_argv, parse_pidfile, read_pidfile, watchdog_argv, watchdog_pidfile,
    watchdog_scope_unit, watchdog_unit,
};
#[cfg(target_os = "linux")]
mod launch;
pub(crate) mod recovery;
pub use recovery::{RecoveryFailure, rollback};
#[cfg(target_os = "linux")]
pub(crate) mod ready;
pub use health::run_watchdog_command;
pub use health::{
    probe_binary_health, probe_binary_self_test, probe_binary_version, run_binary_watchdog,
};

/// Reserve eight of the 30 recovery seconds for restoring the backup,
/// restarting the service, replaying the signed snapshot and binding sockets.
pub const HEALTHY_ACK_TIMEOUT: Duration = Duration::from_secs(22);
/// Poll interval while waiting for the ack (prod).
pub const ACK_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Bounded ack content read.
pub const MAX_ACK_BYTES: u64 = 1024;
/// Liveness grace after spawn: the real watchdog pid must appear
/// (systemd wrapper pid / `OpenRC` pidfile pid / procd child pid)
/// within this bound. Poll-based, never a single `try_wait` snapshot.
pub const SPAWN_LIVENESS_TIMEOUT: Duration = Duration::from_secs(2);
pub const SPAWN_LIVENESS_POLL: Duration = Duration::from_millis(20);
/// Stability window for the watchdog-self-ack: the `--version`
/// probe must keep succeeding for this long before ack is written.
pub const SELF_ACK_STABILITY: Duration = Duration::from_secs(3);
/// Per-probe timeout for `<current> --version`.
pub const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Watchdog paths/state for one upgrade task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchdogPaths {
    pub task_id: String,
    pub target_version: String,
    pub ack_path: PathBuf,
    /// The admin installer keeps acknowledgements outside the service account's
    /// writable tree. Only the snapshot and ready witness use this separate path.
    pub service_state: Option<PathBuf>,
    pub backup_path: PathBuf,
    pub current_path: PathBuf,
    /// Binary to exec for the watchdog (the staged/new binary).
    pub binary_to_spawn: PathBuf,
    /// Agent config path for the `--self-test --config` health probe.
    pub config_path: PathBuf,
    /// Swap instant: ack mtime must be at/after this bound.
    pub swap_time: SystemTime,
}

impl WatchdogPaths {
    /// Derive paths in the state dir; `swap_time` is now (the updater
    /// overwrites it at the actual swap/spawn instant).
    #[must_use]
    pub fn for_task(
        state_dir: &Path,
        task_id: &str,
        target_version: &str,
        current_path: &Path,
        config_path: &Path,
    ) -> Self {
        let file_name = current_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("relvo-agent");
        Self {
            task_id: task_id.to_owned(),
            target_version: target_version.to_owned(),
            ack_path: state_dir.join(format!("healthy_ack.{task_id}")),
            service_state: None,
            backup_path: current_path.with_file_name(format!("{file_name}.bak")),
            current_path: current_path.to_path_buf(),
            binary_to_spawn: current_path.to_path_buf(),
            config_path: config_path.to_path_buf(),
            swap_time: SystemTime::now(),
        }
    }

    #[cfg(target_os = "linux")]
    fn snapshot_dir(&self) -> Option<&Path> {
        self.service_state
            .as_deref()
            .or_else(|| self.ack_path.parent())
    }

    /// Expected ack file content: `<task_id>\n<target_version>\n`.
    #[must_use]
    pub fn expected_ack_content(&self) -> String {
        format!("{}\n{}\n", self.task_id, self.target_version)
    }

    /// Swap bound as whole unix seconds (the argv-tail encoding).
    #[must_use]
    pub fn swap_time_unix(&self) -> i64 {
        self.swap_time
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }
}

/// Reconstruct the arguments common to remote and local service upgrades.
pub fn watchdog_paths_from_args(args: &[String]) -> Result<WatchdogPaths, String> {
    let [task_id, ack, bak, current, version, swap, config] = args else {
        return Err(format!(
            "--relvo-watchdog expects 7 arguments, got {}",
            args.len()
        ));
    };
    if task_id.is_empty() || version.is_empty() {
        return Err("--relvo-watchdog task/version must be non-empty".to_owned());
    }
    if config.is_empty() {
        return Err("--relvo-watchdog config path must be non-empty".to_owned());
    }
    let swap_unix: i64 = swap
        .parse()
        .map_err(|_| "--relvo-watchdog swap_time_unix is not an integer".to_owned())?;
    if swap_unix < 0 {
        return Err("--relvo-watchdog swap_time_unix must be >= 0".to_owned());
    }
    #[allow(clippy::cast_sign_loss)]
    let swap_time = UNIX_EPOCH + Duration::from_secs(swap_unix as u64);
    Ok(WatchdogPaths {
        task_id: task_id.clone(),
        target_version: version.clone(),
        ack_path: PathBuf::from(ack),
        service_state: None,
        backup_path: PathBuf::from(bak),
        current_path: PathBuf::from(current),
        binary_to_spawn: PathBuf::from(current),
        config_path: PathBuf::from(config),
        swap_time,
    })
}

/// Watchdog run outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogOutcome {
    /// Ack validated in time; `.bak` removed, new binary kept.
    Healthy,
    /// The backup was restored, synced and the service manager accepted restart.
    RolledBack,
    /// The recovery did not complete. Never report this as a rollback.
    RecoveryFailed(RecoveryFailure),
}

/// Restart hook used after a rollback (supervisor restart).
pub trait RestartHook: Send + Sync {
    fn restart(&self) -> Result<(), String>;
}

/// Spawns the watchdog and returns its pid (verified alive by the
/// production impl before returning).
pub trait WatchdogSpawner: Send + Sync {
    fn spawn_watchdog(&self, paths: &WatchdogPaths) -> Result<u32, String>;

    /// Cancel a previously spawned watchdog. The updater
    /// calls this on every abort path after a successful spawn so
    /// no orphan scope survives to restart the service at its
    /// deadline. Default: no-op (seam fakes that never spawn).
    fn cancel_watchdog(&self, _paths: &WatchdogPaths) -> Result<(), String> {
        Ok(())
    }
}

fn fsync_parent(path: &Path) {
    if let Some(dir) = path.parent()
        && let Ok(f) = fs::File::open(dir)
    {
        let _ = f.sync_all();
    }
}

/// An acknowledgment must be a regular file with exact expected content
/// and an mtime at or after `swap_time`. Symlinks are rejected.
#[must_use]
pub fn validate_ack(paths: &WatchdogPaths) -> bool {
    let Ok(meta) = fs::symlink_metadata(&paths.ack_path) else {
        return false;
    };
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    if mtime < paths.swap_time {
        return false;
    }
    let Ok(file) = fs::File::open(&paths.ack_path) else {
        return false;
    };
    let mut buf = Vec::new();
    // Bounded read: at most MAX_ACK_BYTES+1 pulled from disk.
    if file.take(MAX_ACK_BYTES + 1).read_to_end(&mut buf).is_err() {
        return false;
    }
    if buf.len() as u64 > MAX_ACK_BYTES {
        return false;
    }
    buf == paths.expected_ack_content().as_bytes()
}

/// Watchdog wait/rollback logic (callable from the future
/// `--relvo-watchdog` main dispatch and from tests with short
/// timeouts). Invalid/stale/symlink acks are ignored until deadline.
pub fn run_watchdog(
    paths: &WatchdogPaths,
    timeout: Duration,
    poll_interval: Duration,
    restart: &dyn RestartHook,
) -> WatchdogOutcome {
    let deadline = Instant::now() + timeout;
    loop {
        if validate_ack(paths) {
            let _ = fs::remove_file(&paths.backup_path);
            fsync_parent(&paths.backup_path);
            return WatchdogOutcome::Healthy;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(poll_interval.min(deadline.saturating_duration_since(Instant::now())));
    }
    rollback(paths, restart)
}

/// Atomically write the healthy ack (tmp+fsync+rename+dir fsync).
/// Returns false on any IO failure (caller then rolls back).
#[must_use]
pub fn write_healthy_ack(paths: &WatchdogPaths) -> bool {
    let Some(dir) = paths.ack_path.parent() else {
        return false;
    };
    let tmp = dir.join(format!(
        ".healthy_ack.{}.tmp{}",
        paths.task_id,
        std::process::id()
    ));
    let write_result = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(paths.expected_ack_content().as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &paths.ack_path)
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    fsync_parent(&paths.ack_path);
    validate_ack(paths)
}

/// Parse `<binary> --version` output: exactly
/// `relvo-agent <version>` (first line, trimmed). `None` otherwise.
#[must_use]
pub fn parse_version_output(stdout: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim();
    let version = line.strip_prefix("relvo-agent ")?.trim();
    if version.is_empty() || version.contains(char::is_whitespace) {
        return None;
    }
    Some(version.to_owned())
}

/// Watchdog-self-ack loop (main-wiring ack authorship decision; see
/// module doc): poll `probe(current_path)` until it returns the
/// exact `target_version`, require it to keep returning it across
/// `stability`, then write the ack atomically and remove `.bak`.
/// Any probe mismatch/timeout ⇒ [`rollback`]. A pre-existing ack is
/// removed at entry (the watchdog never trusts an ack it did not
/// write in this mode). `probe` is injected for tests; production
/// uses [`run_binary_watchdog`] to bound both probes by the same deadline.
pub fn run_watchdog_self_ack(
    paths: &WatchdogPaths,
    timeout: Duration,
    poll_interval: Duration,
    stability: Duration,
    restart: &dyn RestartHook,
    probe: &dyn Fn(&Path) -> Option<String>,
) -> WatchdogOutcome {
    if let Err(error) = recovery::clear_ack(paths) {
        tracing::error!(%error, "watchdog cannot clear an existing acknowledgement");
        return rollback(paths, restart);
    }
    let deadline = Instant::now() + timeout;
    let mut first_ok: Option<Instant> = None;
    loop {
        if Instant::now() >= deadline {
            break;
        }
        let version_ok =
            probe(&paths.current_path).as_deref() == Some(paths.target_version.as_str());
        if Instant::now() >= deadline {
            break;
        }
        match (version_ok, first_ok) {
            (true, None) => first_ok = Some(Instant::now()),
            (false, _) => first_ok = None,
            (true, Some(start)) if start.elapsed() >= stability => {
                if write_healthy_ack(paths) {
                    let _ = fs::remove_file(&paths.backup_path);
                    fsync_parent(&paths.backup_path);
                    return WatchdogOutcome::Healthy;
                }
                break;
            }
            _ => {}
        }
        std::thread::sleep(poll_interval.min(deadline.saturating_duration_since(Instant::now())));
    }
    rollback(paths, restart)
}

#[cfg(test)]
mod tests {
    use super::{parse_pidfile, parse_version_output, watchdog_paths_from_args};

    #[test]
    fn pidfile_parsing() {
        assert_eq!(parse_pidfile("4242\n"), Some(4242));
        assert_eq!(parse_pidfile("  17 extra\n"), Some(17));
        assert_eq!(parse_pidfile("nope\n"), None);
        assert_eq!(parse_pidfile(""), None);
    }

    #[test]
    fn version_output_parsing() {
        assert_eq!(
            parse_version_output("relvo-agent 0.2.0\n").as_deref(),
            Some("0.2.0")
        );
        assert_eq!(parse_version_output("relvo-agent0.2.0\n"), None);
        assert_eq!(parse_version_output("other 0.2.0\n"), None);
        assert_eq!(parse_version_output(""), None);
        assert_eq!(parse_version_output("relvo-agent 0.2.0 extra\n"), None);
    }

    #[test]
    fn argv_tail_round_trip() {
        let args: Vec<String> = [
            "task-7",
            "state/healthy_ack.task-7",
            "bin/relvo-agent.bak",
            "bin/relvo-agent",
            "0.2.0",
            "1700000000",
            "agent.toml",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let paths = watchdog_paths_from_args(&args).expect("all watchdog arguments");
        assert_eq!(paths.task_id, "task-7");
        assert_eq!(paths.target_version, "0.2.0");
        assert_eq!(paths.swap_time_unix(), 1_700_000_000);
        assert_eq!(paths.binary_to_spawn, paths.current_path);
        assert_eq!(paths.config_path, std::path::Path::new("agent.toml"));
        assert!(watchdog_paths_from_args(&args[..6]).is_err());
        let mut bad_swap = args.clone();
        bad_swap[5] = "not-a-number".to_owned();
        assert!(watchdog_paths_from_args(&bad_swap).is_err());
    }
}
