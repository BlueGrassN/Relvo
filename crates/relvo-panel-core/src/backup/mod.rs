//! AEAD-encrypted SQLite backup export, staged restore, and off-site delivery.
//!
//! # Format v2
//! `file = u32be(metadata_len)‖metadata‖RVBK1`, where
//! `metadata = "relvo-backup-v2|"‖cluster_epoch_at_backup` (AEAD AAD
//! for both envelopes). The `RVBK1` plaintext container is
//! `"RVOL2\n"‖u32be‖manifest_json‖u32be‖sqlite‖u32be‖RVCA1_root‖`
//! `u32be‖RVCA1_panel‖u32be‖ca_cert_pem‖u32be‖RVCA1_retiring`. The last
//! frame is empty only when the snapshot has one root. Export rewraps the
//! keys in `ca_store` under the backup passphrase.
//!
//! # Restore: staged, restart-required (no hot pool swap)
//! [`BackupService::stage_restore`] fully verifies a bundle without
//! touching the live DB, then writes staged DB + staged CA blob
//! (re-wrapped under the target host master key) + pending marker.
//!
//! # Activation hook contract (binary startup, outside this module)
//! At boot, before opening the live pool, call
//! [`activate_pending_restore`] (staging dir, live DB path, secret
//! dir, target schema). Use the same filesystem and quiesce SQLite writers. See
//! [`activate`] for the durable switch and crash recovery.
//! [`prepare_activation`] remains for callers owning the rename themselves.
pub mod activate;
mod atomic;
use atomic::atomic_write_0600;
pub mod crypto;
mod destinations;
pub mod events;
mod retirement;
pub mod s3;
pub mod scheduler;
pub mod sqlite;
mod temporary;
pub mod tg;
pub mod webdav;
use crate::error::ApiError;
use crate::migration::Schema;
pub use activate::{ActivationOutcome, activate_pending_restore};
use sea_orm::DatabaseConnection;
use serde::{Deserialize, Serialize};
pub use sqlite::prepare_activation;
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use temporary::{TempFileGuard, sweep_stale_temps};
use tokio::sync::Mutex as AsyncMutex;
/// Plaintext cap handed to `RVBK1` (mirrors the crypto layer).
pub const MAX_BACKUP_PLAINTEXT: usize = 64 * 1024 * 1024;
/// Cleartext outer-metadata cap (also the crypto AAD cap).
pub const MAX_METADATA_LEN: usize = 64 * 1024;
/// Largest accepted backup file (plaintext + overhead + header).
pub const MAX_BUNDLE_BYTES: usize = MAX_BACKUP_PLAINTEXT + 49 + MAX_METADATA_LEN + 4;
/// Staged DB filename prefix (unique suffix per stage, recorded
/// in the pending marker so artifacts can never mix across backups).
pub const STAGED_DB_PREFIX: &str = "restore-staged-";
/// Staged CA blob filename prefix (unique suffix per stage).
pub const STAGED_CA_PREFIX: &str = "staged-ca-";
/// Pending-restore marker filename in the staging dir.
pub const PENDING_MARKER_FILENAME: &str = "pending-restore.json";
const METADATA_PREFIX: &str = "relvo-backup-v2|";
/// Manifest/marker format version (v2 layout above).
pub const BACKUP_FORMAT_VERSION: u32 = 2;
pub(crate) fn bad(message: &str) -> ApiError {
    ApiError::bad_request(message.to_owned())
}
pub(crate) fn internal(message: &str) -> ApiError {
    ApiError::internal(message.to_owned())
}
/// AEAD-authenticated manifest inside every backup container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BackupManifest {
    pub format: u32,
    pub created_at_unix: i64,
    pub cluster_epoch: String,
    pub system_meta_epoch: Option<String>,
    pub migrations: Vec<String>,
    pub db_len: u64,
    pub app_version: String,
}
/// Outcome of [`BackupService::export_to`].
#[derive(Debug, Clone)]
pub struct ExportReport {
    pub path: PathBuf,
    pub manifest: BackupManifest,
}
/// Dry-run result of [`BackupService::validate_restore`].
#[derive(Debug, Clone)]
pub struct ValidateReport {
    pub manifest: BackupManifest,
    pub ca_verified: bool,
    /// External stores cannot be replaced by the embedded file activator.
    pub requires_offline_import: bool,
}
/// Outcome of [`BackupService::stage_restore`].
#[derive(Debug, Clone)]
pub struct StageReport {
    pub staged_db_path: PathBuf,
    pub staged_ca_path: PathBuf,
    pub marker_path: PathBuf,
    pub validation: ValidateReport,
}
/// Pending-restore marker: the binary startup hook's contract file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRestore {
    pub format: u32,
    pub staged_db_file: String,
    pub staged_ca_file: String,
    pub cluster_epoch_at_backup: String,
    pub created_at_unix: i64,
    pub migrations: Vec<String>,
}
impl PendingRestore {
    // Both the standalone marker and the switch journal carry this identity.
    // The journal can outlive the marker after a completed installation.
    fn validate_identity(&self) -> Result<(), ApiError> {
        let generated = |name: &str, prefix: &str, suffix: &str| {
            name.strip_prefix(prefix)
                .and_then(|n| n.strip_suffix(suffix))
                .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        if self.format != BACKUP_FORMAT_VERSION
            || !generated(&self.staged_db_file, STAGED_DB_PREFIX, ".db")
            || !generated(&self.staged_ca_file, STAGED_CA_PREFIX, ".bin")
        {
            return Err(bad("invalid pending-restore marker"));
        }
        Ok(())
    }

    /// Check the target edition before recording the switch intent or resuming
    /// it. Once installed, the journal can finish cleanup without staged files.
    pub async fn verify_staged_schema(
        &self,
        staging_dir: &Path,
        schema: &Schema,
    ) -> Result<(), ApiError> {
        let (migrations, _) =
            sqlite::inspect_dump(&self.staged_db_path(staging_dir), schema).await?;
        if self.migrations != migrations {
            return Err(bad("backup manifest mismatch"));
        }
        Ok(())
    }

    #[must_use]
    pub fn staged_db_path(&self, staging_dir: &Path) -> PathBuf {
        staging_dir.join(&self.staged_db_file)
    }
    #[must_use]
    pub fn staged_ca_path(&self, staging_dir: &Path) -> PathBuf {
        staging_dir.join(&self.staged_ca_file)
    }
}
/// Read the pending marker if present; corrupt/traversing markers
/// are rejected, never followed.
pub fn read_pending_restore(staging_dir: &Path) -> Result<Option<PendingRestore>, ApiError> {
    let path = staging_dir.join(PENDING_MARKER_FILENAME);
    if !activate::regular(&path)? {
        activate::ensure_no_unfinished_switch(staging_dir)?;
        return Ok(None);
    }
    let marker: PendingRestore = serde_json::from_slice(&read_bounded_sync(&path, 64 * 1024)?)
        .map_err(|_| bad("corrupt pending-restore marker"))?;
    marker.validate_identity()?;
    Ok(Some(marker))
}
/// Remove only the marker (after a successful binary swap).
pub fn clear_pending_restore(staging_dir: &Path) -> Result<(), ApiError> {
    activate::ensure_marker_not_owned(staging_dir)?;
    clear_verified_marker(staging_dir)
}

fn clear_verified_marker(staging_dir: &Path) -> Result<(), ApiError> {
    match std::fs::remove_file(staging_dir.join(PENDING_MARKER_FILENAME)) {
        Ok(()) => activate::sync_dir(staging_dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(internal("pending-restore marker removal failed")),
    }
}
/// Remove marker + staged artifacts (operator abandoning a restore;
/// before activation; an in-flight switch must be recovered on boot).
pub fn discard_staged_restore(staging_dir: &Path) -> Result<(), ApiError> {
    activate::ensure_marker_not_owned(staging_dir)?;
    if let Ok(Some(marker)) = read_pending_restore(staging_dir) {
        remove_db_sidecars(&marker.staged_db_path(staging_dir));
        remove_db_sidecars(&marker.staged_ca_path(staging_dir));
    }
    if let Ok(entries) = std::fs::read_dir(staging_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if name.starts_with(STAGED_DB_PREFIX) || name.starts_with(STAGED_CA_PREFIX) {
                remove_db_sidecars(&entry.path());
            }
        }
    }
    clear_pending_restore(staging_dir)
}
pub(crate) fn remove_db_sidecars(path: &Path) {
    let _ = std::fs::remove_file(path);
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(side));
    }
}
/// Optional backend for stores that cannot use the local file snapshot path.
/// The result must be a complete standalone SQLite image from one consistent
/// read snapshot. The caller owns the private directory and performs all
/// schema and identity checks on that image before packaging it.
#[async_trait::async_trait]
pub trait SnapshotWriter: Send + Sync {
    async fn write(&self, destination: &Path) -> Result<(), ApiError>;
}

/// Export and staging service over a live pool, CA secret directory and
/// staging directory. It uses the master key from `services::ca::storage`.
#[derive(Clone)]
pub struct BackupService {
    snapshot: Option<std::sync::Arc<dyn SnapshotWriter>>,
    pub(crate) db: DatabaseConnection,
    pub(crate) secret_dir: PathBuf,
    pub(crate) staging_dir: PathBuf,
    schema: std::sync::Arc<Schema>,
    last_schedule: tokio::sync::watch::Sender<Option<scheduler::status::ScheduledBackupStatus>>,
    pub(crate) op_lock: std::sync::Arc<AsyncMutex<()>>,
}
impl BackupService {
    #[must_use]
    pub fn new(
        db: DatabaseConnection,
        secret_dir: PathBuf,
        staging_dir: PathBuf,
        schema: Schema,
    ) -> Self {
        Self {
            db,
            secret_dir,
            staging_dir,
            snapshot: None,
            schema: std::sync::Arc::new(schema),
            last_schedule: tokio::sync::watch::Sender::new(None),
            op_lock: std::sync::Arc::new(AsyncMutex::new(())),
        }
    }
    /// External stores support export and verification. Activation requires
    /// an offline importer because the database lives outside the filesystem.
    #[must_use]
    pub fn with_snapshot_writer(mut self, writer: std::sync::Arc<dyn SnapshotWriter>) -> Self {
        self.snapshot = Some(writer);
        self
    }

    pub(crate) fn try_op_lock(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, ApiError> {
        self.op_lock.try_lock().map_err(|_| {
            ApiError::new(
                crate::error::ErrorCode::Conflict,
                "backup operation already in progress",
            )
        })
    }
    pub(crate) fn ensure_staging(&self) -> Result<(), ApiError> {
        ensure_dir_0700(&self.staging_dir)?;
        sweep_stale_temps(&self.staging_dir)
    }
}
pub(crate) fn ensure_dir_0700(path: &Path) -> Result<(), ApiError> {
    // Empty path = bare-filename parent (`relvo-panel.db` in the
    // cwd, the compiled-in default): there is no directory to
    // create or chmod. No-op rather than `set_permissions("")`
    // failing — and never normalise to `.`, which would chmod
    // the process cwd to 0700.
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        // Create missing ancestors one by one so 0700 applies to each.
        let mut current = PathBuf::new();
        for component in path.components() {
            current.push(component);
            match std::fs::DirBuilder::new().mode(0o700).create(&current) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(internal("backup directory unavailable")),
            }
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| internal("backup directory permissions failed"))?;
    }
    #[cfg(not(unix))]
    {
        // No mode bits off unix: create the directory tree only
        // (sys-io cfg-fallback precedent); content protections
        // (0600 writes) degrade the same way in atomic_write_0600.
        std::fs::create_dir_all(path).map_err(|_| internal("backup directory unavailable"))?;
    }
    Ok(())
}
/// AAD metadata binding the epoch at backup. `|` is the separator
/// and can never appear inside an epoch.
pub(crate) fn backup_metadata(cluster_epoch: &str) -> Result<Vec<u8>, ApiError> {
    if cluster_epoch.is_empty()
        || cluster_epoch.len() > 256
        || cluster_epoch.chars().any(|c| c == '|' || c.is_control())
    {
        return Err(bad("invalid cluster epoch for backup"));
    }
    Ok(format!("{METADATA_PREFIX}{cluster_epoch}").into_bytes())
}
pub(crate) fn epoch_from_metadata(metadata: &[u8]) -> Result<String, ApiError> {
    let text = std::str::from_utf8(metadata).map_err(|_| bad("invalid backup metadata"))?;
    text.strip_prefix(METADATA_PREFIX)
        .filter(|epoch| !epoch.is_empty() && !epoch.chars().any(char::is_control))
        .map(ToOwned::to_owned)
        .ok_or_else(|| bad("invalid backup metadata"))
}
/// Minimum backup passphrase length in bytes. A 1-byte floor left
/// the whole disaster-recovery bundle brute-forceable offline
/// (Argon2id slows but does not save a 1-byte secret); 12 bytes is
/// the enforced floor, mirrored in `relvo_crypto::aead`.
pub(crate) const MIN_PASSPHRASE_BYTES: usize = 12;

pub(crate) fn validate_passphrase(passphrase: &[u8]) -> Result<(), ApiError> {
    if passphrase.len() < MIN_PASSPHRASE_BYTES || passphrase.len() > 1024 {
        return Err(bad(
            "backup passphrase must be at least 12 bytes (12..=1024 bytes)",
        ));
    }
    Ok(())
}
/// Bounded sync read (`.take(max+1)`) for marker/staged-CA files.
pub(crate) fn read_bounded_sync(path: &Path, max: usize) -> Result<Vec<u8>, ApiError> {
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|_| bad("backup file unavailable"))?;
    let mut buf = Vec::new();
    file.take(u64::try_from(max + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .map_err(|_| internal("backup file read failed"))?;
    if buf.len() > max {
        return Err(bad("backup file too large"));
    }
    Ok(buf)
}
/// Bounded async read (`.take(max+1)`) for backup payloads.
pub(crate) async fn read_bounded_async(path: &Path, max: usize) -> Result<Vec<u8>, ApiError> {
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| bad("backup file unavailable"))?;
    let mut buf = Vec::new();
    file.take(u64::try_from(max + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .await
        .map_err(|_| internal("backup file read failed"))?;
    if buf.len() > max {
        return Err(bad("backup file too large"));
    }
    Ok(buf)
}
/// Pusher HTTP client factory: redirects disabled (credentials
/// must never follow one), bounded total timeout. Pushers build
/// their own client through here — no caller-supplied client is
/// accepted anywhere in the backup push paths.
pub fn http_client() -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|_| internal("HTTP client build failed"))
}
/// Pusher response check: status only; bodies are never echoed
/// or logged (they can carry sink/provider diagnostics).
pub(crate) async fn ensure_push_success(
    response: reqwest::Response,
    sink: &'static str,
) -> Result<(), ApiError> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    tracing::warn!(sink, status = status.as_u16(), "backup push failed");
    Err(internal("backup push failed"))
}
/// Percent-encode one URI path segment (RFC 3986 unreserved kept).
#[must_use]
pub fn uri_encode_segment(segment: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
/// Reject sink object names that could escape their prefix/bucket.
pub(crate) fn validate_file_name(file_name: &str) -> Result<(), ApiError> {
    if file_name.is_empty()
        || file_name.len() > 512
        || file_name.contains(['/', '\\', '\0'])
        || file_name.chars().any(char::is_control)
        || file_name == ".."
    {
        return Err(bad("invalid backup file name"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_dir_0700_empty_parent_is_noop() {
        // Bare-filename live DB (`relvo-panel.db`): its parent is
        // the empty path; activation must not fail on it (and
        // must not chmod the cwd by normalising to `.`).
        ensure_dir_0700(Path::new("")).expect("empty parent is a no-op");
    }
}
