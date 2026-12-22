//! Interval-based backup scheduler: export -> push to every
//! enabled sink -> prune local backups beyond `keep_last`.
//!
//! Scheduling is a plain tokio interval (no cron syntax in v1);
//! `run_on_start` controls the immediate first tick. The binary
//! owns spawning via [`BackupScheduler::start`] and shutdown via
//! [`SchedulerHandle::stop`].

pub mod status;

use super::s3::S3Config;
use super::tg::TgConfig;
use super::webdav::WebdavConfig;
use super::{BackupService, bad, ensure_dir_0700, internal};
use crate::error::ApiError;
use relvo_crypto::Zeroizing;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Scheduler tuning. `interval` is injected (production builds it
/// from a seconds setting; tests use sub-second durations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerConfig {
    pub interval: Duration,
    pub run_on_start: bool,
    pub keep_last: usize,
}
impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(3600),
            run_on_start: true,
            keep_last: 7,
        }
    }
}
impl SchedulerConfig {
    fn validate(&self) -> Result<(), ApiError> {
        if self.interval.is_zero() {
            return Err(bad("backup interval must be positive"));
        }
        if self.keep_last == 0 {
            return Err(bad("backup keep_last must be at least 1"));
        }
        Ok(())
    }
}
/// Outcome of one scheduler tick. A failed sink never fails the
/// tick: the local backup already succeeded, and the failure is
/// reported per-sink for the caller's alerting.
#[derive(Debug, Clone)]
pub struct SchedulerReport {
    pub backup_path: PathBuf,
    pub pushed: Vec<String>,
    pub failed_sinks: Vec<String>,
    pub pruned_count: usize,
}
/// Interval scheduler over a [`BackupService`] + optional sinks.
/// Pushers build their own redirect-disabled clients internally;
/// no caller-supplied HTTP client is accepted anywhere.
pub struct BackupScheduler {
    service: Arc<BackupService>,
    config: SchedulerConfig,
    backup_dir: PathBuf,
    tg: Option<TgConfig>,
    s3: Option<S3Config>,
    webdav: Option<WebdavConfig>,
    ticks: Arc<AtomicU64>,
    alerts: Option<Arc<dyn crate::traits::EventBus>>,
}
impl BackupScheduler {
    #[must_use]
    pub fn new(
        service: Arc<BackupService>,
        config: SchedulerConfig,
        backup_dir: PathBuf,
        tg: Option<TgConfig>,
        s3: Option<S3Config>,
        webdav: Option<WebdavConfig>,
    ) -> Self {
        Self {
            service,
            config,
            backup_dir,
            tg,
            s3,
            webdav,
            ticks: Arc::new(AtomicU64::new(0)),
            alerts: None,
        }
    }
    #[must_use]
    pub fn with_alerts(mut self, alerts: Arc<dyn crate::traits::EventBus>) -> Self {
        self.alerts = Some(alerts);
        self
    }

    #[must_use]
    pub fn tick_count(&self) -> u64 {
        self.ticks.load(Ordering::SeqCst)
    }
    /// One tick: export to `backup_dir`, push everywhere enabled,
    /// prune to `keep_last`. Export failure is the only `Err` —
    /// sink/prune failures are reported, never hidden.
    pub async fn run_once(&self, passphrase: &[u8]) -> Result<SchedulerReport, ApiError> {
        let result = self.export_and_push(passphrase).await;
        self.service
            .record_schedule(self.alerts.as_deref(), result.as_ref().ok())
            .await;
        result
    }

    async fn export_and_push(&self, passphrase: &[u8]) -> Result<SchedulerReport, ApiError> {
        self.config.validate()?;
        ensure_dir_0700(&self.backup_dir)?;
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let file_name = format!(
            "relvo-backup-{stamp}-{}.rvbk",
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let out_path = self.backup_dir.join(&file_name);
        self.service.export_to(passphrase, &out_path).await?;
        let mut pushed = Vec::new();
        let mut failed_sinks = Vec::new();
        if let Some(cfg) = &self.tg {
            match super::tg::push_file(cfg, &file_name, &out_path).await {
                Ok(()) => pushed.push("telegram".to_owned()),
                Err(_) => failed_sinks.push("telegram".to_owned()),
            }
        }
        if let Some(cfg) = &self.s3 {
            match super::s3::push_file(cfg, &file_name, &out_path).await {
                Ok(()) => pushed.push("s3".to_owned()),
                Err(_) => failed_sinks.push("s3".to_owned()),
            }
        }
        if let Some(cfg) = &self.webdav {
            match super::webdav::push_file(cfg, &file_name, &out_path).await {
                Ok(()) => pushed.push("webdav".to_owned()),
                Err(_) => failed_sinks.push("webdav".to_owned()),
            }
        }
        let pruned_count =
            if let Ok(n) = prune_backups(&self.backup_dir, self.config.keep_last).await {
                n
            } else {
                tracing::warn!("backup pruning failed");
                0
            };
        Ok(SchedulerReport {
            backup_path: out_path,
            pushed,
            failed_sinks,
            pruned_count,
        })
    }
    /// Spawn the interval loop. `passphrase` moves into the task
    /// as zeroizing material and is never logged.
    #[must_use]
    pub fn start(self: &Arc<Self>, passphrase: Zeroizing<Vec<u8>>) -> SchedulerHandle {
        let this = Arc::clone(self);
        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(this.config.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume tokio's immediate first tick exactly once,
            // then run immediately only for run_on_start; every
            // later run waits for its tick first.
            ticker.tick().await;
            if this.config.run_on_start {
                let _ = this.run_once(&passphrase).await;
                this.ticks.fetch_add(1, Ordering::SeqCst);
            }
            loop {
                ticker.tick().await;
                let _ = this.run_once(&passphrase).await;
                this.ticks.fetch_add(1, Ordering::SeqCst);
            }
        });
        SchedulerHandle { task: Some(task) }
    }
}
/// Handle for the spawned scheduler task.
pub struct SchedulerHandle {
    task: Option<JoinHandle<()>>,
}
impl SchedulerHandle {
    /// Abort the loop and await its exit.
    pub async fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}
/// Delete all but the newest `keep_last` files matching the
/// scheduler's own naming scheme in `dir`. Foreign files are
/// never touched. A missing dir prunes nothing.
pub async fn prune_backups(dir: &Path, keep_last: usize) -> Result<usize, ApiError> {
    if keep_last == 0 {
        return Err(bad("backup keep_last must be at least 1"));
    }
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut entries: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
    let mut read = tokio::fs::read_dir(dir)
        .await
        .map_err(|_| internal("backup directory unavailable"))?;
    loop {
        let Some(entry) = read
            .next_entry()
            .await
            .map_err(|_| internal("backup directory read failed"))?
        else {
            break;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("relvo-backup-") || !name.ends_with(".rvbk") {
            continue;
        }
        let is_file = entry.file_type().await.is_ok_and(|t| t.is_file());
        if !is_file {
            continue;
        }
        let modified = entry
            .metadata()
            .await
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
        entries.push((entry.path(), modified));
    }
    entries.sort_by_key(|a| std::cmp::Reverse(a.1));
    let mut pruned = 0usize;
    for (path, _) in entries.into_iter().skip(keep_last) {
        if tokio::fs::remove_file(&path).await.is_ok() {
            pruned += 1;
        }
    }
    Ok(pruned)
}
