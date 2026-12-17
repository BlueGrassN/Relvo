//! Updater errors/config/seams (split from `mod.rs` for size cap).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use relvo_proto::v1::UpgradeStatusReport;

use super::download::DownloadError;
use super::selftest::SelfTestError;
use super::validate::{ValidateError, normalize_trusted_origin};
/// Updater failures (static, redacted; never URLs/sigs/secrets).
#[derive(Debug, thiserror::Error)]
pub enum UpdaterError {
    #[error("task validation failed")]
    Validate(#[from] ValidateError),
    #[error("release signature verification failed")]
    Signature,
    #[error("required panel token unavailable")]
    MissingPanelToken,
    #[error("download failed")]
    Download(#[from] DownloadError),
    #[error("package size mismatch")]
    SizeMismatch,
    #[error("package sha256 mismatch")]
    ShaMismatch,
    #[error("self-test failed")]
    SelfTest(#[from] SelfTestError),
    #[error(
        "target directory is read-only under the service sandbox; on systemd use service upgrade as a local administrator"
    )]
    NotWritable,
    #[error("agent config path not configured for staged self-test")]
    MissingConfigPath,
    #[error("watchdog health check failed")]
    WatchdogHealth,
    #[error("upgrade recovery failed: {0}")]
    Recovery(#[from] super::watchdog::RecoveryFailure),
    #[error("filesystem operation failed")]
    Io(std::io::ErrorKind),
    #[error("watchdog spawn failed")]
    WatchdogSpawn,
    #[error("service restart failed")]
    Restart,
}

impl From<std::io::Error> for UpdaterError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}

/// Successful upgrade outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeOutcome {
    pub task_id: String,
    pub active_version: String,
}

/// Status sink (mirrors the diag `DiagSink` seam): every stage
/// transition emits one `UpgradeStatusReport`.
pub type StatusSink = Arc<dyn Fn(&UpgradeStatusReport) + Send + Sync>;

/// Target-dir writability probe seam.
pub trait WriteProbe: Send + Sync {
    fn can_write_dir(&self, dir: &Path) -> bool;
}

/// Production probe: create+remove a probe file in the directory.
#[derive(Debug, Default)]
pub struct CreateRemoveWriteProbe;

impl WriteProbe for CreateRemoveWriteProbe {
    fn can_write_dir(&self, dir: &Path) -> bool {
        let probe = dir.join(format!(".relvo-write-probe-{}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(_) => {
                let _ = fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }
}

pub use relvo_crypto::upgrade_signing::embedded_release_pubkey;

/// Updater configuration (all trust material injected; `main.rs` /
/// runtime wiring is a follow-up slice).
#[derive(Clone)]
pub struct UpdaterConfig {
    pub node_id: String,
    /// Current binary version (display string). Replay/TTL
    /// enforcement lives in `validate` (persisted seen-task ledger +
    /// max task TTL); version strings are never semver-parsed
    /// (protocol display-only) and `target_version == current_version`
    /// remains unenforced.
    pub current_version: String,
    /// Release pubkey, hex (64) or base64 (44). `None`/empty = fail closed.
    pub release_pubkey: Option<String>,
    /// Trusted panel origins, raw `https://host[:port]` entries
    /// (normalized at construction).
    pub trusted_origins: Vec<String>,
    /// Live binary path being replaced.
    pub current_binary: PathBuf,
    /// State dir holding `healthy_ack.<task_id>` and the replay
    /// ledger (`upgrade-seen.txt`).
    pub state_dir: PathBuf,
    /// Agent config file path handed to the staged binary as
    /// `--self-test --config <path>`. `None` fails closed before
    /// download: the self-test must load the real config to be
    /// non-vacuous.
    pub config_path: Option<PathBuf>,
    /// Deadline for the watchdog healthy-ack after restart before
    /// the updater rolls back and reports `Failed`.
    pub healthy_ack_timeout: std::time::Duration,
    /// Poll interval while awaiting the healthy ack.
    pub ack_poll_interval: std::time::Duration,
}

impl UpdaterConfig {
    /// Normalize trusted origins; fails closed on any bad entry.
    pub fn normalized_origins(&self) -> Result<Vec<String>, UpdaterError> {
        self.trusted_origins
            .iter()
            .map(|o| normalize_trusted_origin(o).map_err(UpdaterError::Validate))
            .collect()
    }
}
