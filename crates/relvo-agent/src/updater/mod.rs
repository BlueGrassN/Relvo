//! The updater validates the task, downloads the package, verifies SHA-256
//! and Ed25519, runs `--self-test`, swaps binaries atomically, and
//! restarts the service under watchdog supervision.
//!
//! Signed payload: see [`validate`] module doc (domain
//! `relvo-v1|upgrade|`, field-ordered length-prefixed encoding),
//! built by the shared `relvo_crypto::upgrade_signing` canonical
//! function the offline release signer uses. Release pubkey comes
//! from injected config (hex/base64); missing fails closed.
//!
//! The default non-root systemd service cannot replace root-owned binaries.
//! A local administrator can run `service upgrade` outside the sandbox
//! with the signed task and matching local package. The service account
//! never gets permission to write executable files or manage systemd.
//! No partial installs: staging, self-test, and both verifications
//! complete before any commit step.
//!
//! Terminal reporting: `Succeeded` is reported only AFTER the
//! watchdog's healthy ack validates ([`validate_ack`]) within
//! `healthy_ack_timeout`; ack timeout cancels the watchdog and
//! invokes the existing [`rollback`] hook (`.bak` restore + restart)
//! before `Failed` is reported. Ack authorship is the watchdog
//! itself (main-wiring: version probe + `--self-test --config`
//! health probe + stability window, then atomic ack write — see
//! `watchdog` module doc), so the new binary need not cooperate
//! for `.bak` cleanup/rollback decisions. Caveat: when the restart
//! hook terminates this (old) process, the watchdog ack/rollback
//! remains the authority and the `Succeeded` report is best-effort
//! from whichever process survives the restart.
//!
//! Replay guard: a validated task's `task_id` is persisted in the
//! state-dir replay ledger (`upgrade-seen.txt`, bounded FIFO)
//! BEFORE download; duplicates and corrupt ledgers fail closed.
//! `Command::new` appears only in this module tree (`selftest`,
//! `watchdog` spawner) and in `crate::service`.

pub mod config;
pub mod download;
mod preflight;
pub use preflight::UpdaterModule;
pub mod selftest;
mod stage;
pub mod validate;
pub mod watchdog;

pub use config::{
    CreateRemoveWriteProbe, StatusSink, UpdaterConfig, UpdaterError, UpgradeOutcome, WriteProbe,
    embedded_release_pubkey,
};

use std::fs;

use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use relvo_crypto::Zeroizing;
use relvo_proto::v1::{UpgradeStage, UpgradeStatusReport, UpgradeTask};

pub use download::{DownloadError, FetchFuture, PackageFetcher, ReqwestFetcher};
pub use selftest::{CommandSelfTestRunner, SelfTestError, SelfTestRunner};
pub use validate::{
    MAX_SEEN_ENTRIES, MAX_TASK_TTL_SECS, REPLAY_LEDGER_FILE, ValidateError,
    canonical_signing_payload, check_and_record_seen_task, decode_sha256_hex, decode_signature_b64,
    is_trusted_url, normalize_trusted_origin, parse_release_pubkey, resolve_redirect, runtime_arch,
    runtime_os, seen_task_ids, validate_task, validate_trusted_url,
};
pub use watchdog::{
    HEALTHY_ACK_TIMEOUT, RestartHook, SelfReexecSpawner, WatchdogOutcome, WatchdogPaths,
    WatchdogSpawner, cancel_argv, probe_binary_health, probe_binary_self_test,
    probe_binary_version, rollback, run_watchdog, run_watchdog_self_ack, validate_ack,
    watchdog_argv, watchdog_paths_from_args, watchdog_pidfile, watchdog_scope_unit, watchdog_unit,
    write_healthy_ack,
};

/// The updater. Generic over the injected seams so tests use fakes
/// (no network, no real subprocesses, tempdir paths).
/// Atomic commit rename seam type (prod: `fs::rename`).
pub type CommitRename = Arc<dyn Fn(&Path, &Path) -> Result<(), std::io::Error> + Send + Sync>;

pub struct Updater<
    F: PackageFetcher,
    S: SelfTestRunner,
    W: WatchdogSpawner,
    H: RestartHook,
    P: WriteProbe,
> {
    pub config: UpdaterConfig,
    pub fetcher: F,
    pub self_test: S,
    pub watchdog: W,
    pub restart_hook: H,
    pub write_probe: P,
    pub sink: StatusSink,
    /// Panel-token provider (called only after origin validation).
    pub token_provider: Arc<dyn Fn() -> Option<Zeroizing<String>> + Send + Sync>,
    /// Clock seam (unix seconds).
    pub now_unix: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Atomic commit rename seam (prod: `fs::rename`; tests inject
    /// failures to simulate a crash in the commit step).
    pub commit_rename: CommitRename,
}

fn fsync_dir(dir: &Path) -> Result<(), UpdaterError> {
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

impl<F: PackageFetcher, S: SelfTestRunner, W: WatchdogSpawner, H: RestartHook, P: WriteProbe>
    Updater<F, S, W, H, P>
{
    /// Run one upgrade task. Failures after the atomic swap distinguish
    /// an unsuccessful upgrade from a failed recovery.
    pub async fn run(&self, task: &UpgradeTask) -> Result<UpgradeOutcome, UpdaterError> {
        match self.run_inner(task).await {
            Ok(out) => Ok(out),
            Err(e) => {
                let message = match &e {
                    UpdaterError::Recovery(error) => format!("upgrade recovery failed: {error}"),
                    UpdaterError::NotWritable
                    | UpdaterError::Restart
                    | UpdaterError::WatchdogHealth
                    | UpdaterError::WatchdogSpawn => e.to_string(),
                    _ => "upgrade failed".to_owned(),
                };
                self.report(task, UpgradeStage::Failed, false, "", &message);
                Err(e)
            }
        }
    }

    fn report(
        &self,
        task: &UpgradeTask,
        stage: UpgradeStage,
        success: bool,
        active_version: &str,
        message: &str,
    ) {
        let rep = UpgradeStatusReport {
            task_id: task.task_id.clone(),
            node_id: self.config.node_id.clone(),
            success,
            active_version: active_version.into(),
            message: message.into(),
            reported_at_unix: (self.now_unix)(),
            stage_state: stage as i32,
        };
        (self.sink)(&rep);
    }

    async fn run_inner(&self, task: &UpgradeTask) -> Result<UpgradeOutcome, UpdaterError> {
        let now = (self.now_unix)();
        let mut ready = self.preflight(task, now)?;
        let current = &ready.current;
        let dir = &ready.dir;
        let file_name = current
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("relvo-agent");
        let previous = fs::symlink_metadata(current)?;
        if !previous.is_file() {
            return Err(UpdaterError::Io(std::io::ErrorKind::InvalidInput));
        }
        let staged = dir.join(format!(".{file_name}.new.{}", task.task_id));
        let cleanup = |p: &Path| {
            let _ = fs::remove_file(p);
        };

        // 2-4) Download, verify integrity, self-test the staged bytes.
        let token = ready.token.take();
        self.download_stage_verify(task, &ready, &staged, token)
            .await?;

        // 5) Hard-link the current binary to .bak and fsync the directory
        // so the link survives a power loss. Clear any stale acknowledgment,
        // then spawn and verify the watchdog from the staged binary. Any
        // failure here leaves the live binary intact. Set `swap_time` just
        // before spawning the watchdog and pass it in argv. The commit
        // rename follows the liveness check immediately.
        self.report(task, UpgradeStage::Installing, false, "", "installing");
        let mut paths = WatchdogPaths::for_task(
            &self.config.state_dir,
            &task.task_id,
            &task.target_version,
            current,
            &ready.config_path,
        );
        paths.binary_to_spawn.clone_from(&staged);
        let backup = &paths.backup_path;
        let abort_pre_commit = |e: UpdaterError| -> UpdaterError {
            cleanup(&staged);
            if current.exists() {
                cleanup(backup);
            }
            e
        };
        if let Err(error) = watchdog::recovery::clear_ack(&paths) {
            cleanup(&staged);
            return Err(error.into());
        }
        // Never unlink the backup of a concurrent or incomplete upgrade.
        if let Err(error) = fs::hard_link(current, backup) {
            cleanup(&staged);
            return Err(error.into());
        }
        if let Err(e) = fsync_dir(dir) {
            return Err(abort_pre_commit(e));
        }
        paths.swap_time = SystemTime::now();
        if let Err(error) = self.watchdog.spawn_watchdog(&paths) {
            tracing::error!(%error, "staged watchdog startup failed");
            return Err(abort_pre_commit(UpdaterError::WatchdogSpawn));
        }
        let cancel = || {
            if let Err(error) = self.watchdog.cancel_watchdog(&paths) {
                tracing::error!(%error, "could not cancel watchdog");
            }
        };

        // 6) Single atomic commit: rename(staged -> current) + dir fsync.
        // The old inode stays reachable via the .bak hardlink throughout.
        // Every abort after a successful spawn cancels the watchdog
        // first so no orphan scope survives the failed upgrade.
        if let Err(e) = (self.commit_rename)(&staged, current) {
            cancel();
            return Err(abort_pre_commit(UpdaterError::Io(e.kind())));
        }
        if let Err(e) = fsync_dir(dir) {
            cancel();
            watchdog::recovery::restore(&paths)?;
            return Err(e);
        }

        // 7) Restart; post-commit failure rolls .bak back before
        // returning and cancels the watchdog (its rollback would be
        // a spurious second restart of the restored binary).
        self.report(task, UpgradeStage::Restarting, false, "", "restarting");
        if let Err(error) = self.restart_hook.restart() {
            tracing::error!(%error, "service manager failed to start signed replacement");
            cancel();
            self.recover(&paths, &previous)?;
            return Err(UpdaterError::Restart);
        }
        // 8) Health gate: Succeeded only after the watchdog's
        // healthy ack validates. Timeout cancels the watchdog and
        // invokes the existing rollback hook (.bak restore +
        // restart) before reporting Failed via `run`.
        if !self.await_healthy_ack(&paths).await {
            tracing::error!(
                task_id = %task.task_id,
                "watchdog healthy ack not received in time; cancelling watchdog and rolling back"
            );
            cancel();
            self.recover(&paths, &previous)?;
            return Err(UpdaterError::WatchdogHealth);
        }
        self.report(
            task,
            UpgradeStage::Succeeded,
            true,
            &task.target_version,
            "upgrade succeeded",
        );
        Ok(UpgradeOutcome {
            task_id: task.task_id.clone(),
            active_version: task.target_version.clone(),
        })
    }

    fn recover(&self, paths: &WatchdogPaths, previous: &fs::Metadata) -> Result<(), UpdaterError> {
        // An independent watchdog may already have performed the rename.
        // Never issue a second restart or claim its result from the inode alone.
        if watchdog::recovery::same_binary(previous, &paths.current_path) {
            tracing::warn!("original executable present, watchdog restart unconfirmed");
            return Ok(());
        }
        if let WatchdogOutcome::RecoveryFailed(error) = rollback(paths, &self.restart_hook) {
            return Err(error.into());
        }
        Ok(())
    }

    /// Poll `validate_ack` until the deadline; async sleep between
    /// polls so the executor is not blocked for the whole window.
    async fn await_healthy_ack(&self, paths: &WatchdogPaths) -> bool {
        let deadline = std::time::Instant::now() + self.config.healthy_ack_timeout;
        loop {
            if validate_ack(paths) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(self.config.ack_poll_interval).await;
        }
    }
}
