//! SQLite connection to the exact physical staged/snapshot path.
use super::super::{bad, internal};
use crate::error::ApiError;
use sea_orm::sqlx::sqlite::SqliteJournalMode;
use sea_orm::{ConnectOptions, Database, DatabaseConnection};
use std::path::Path;
use std::time::Duration;

/// Use the canonical native filename, not a SQLite URL assembled from it:
/// literal percent escapes or '?' in a staging directory must not select a
/// different file. SQLite itself must open existing-only (no TOCTOU create).
pub(crate) async fn open_existing(path: &Path) -> Result<DatabaseConnection, ApiError> {
    open_native(path, true).await
}

pub(in crate::backup) async fn open_existing_read_only(
    path: &Path,
) -> Result<DatabaseConnection, ApiError> {
    open_native(path, false).await
}

async fn open_native(path: &Path, write: bool) -> Result<DatabaseConnection, ApiError> {
    if !super::super::activate::regular(path)? {
        return Err(bad("staged database not found"));
    }
    let actual = path
        .canonicalize()
        .map_err(|_| bad("staged database not found"))?;
    // Driver selection only: the mapped native filename replaces the URL's.
    let mut options = ConnectOptions::new("sqlite://restore-existing?mode=rw");
    options.map_sqlx_sqlite_opts(move |opts| {
        let opts = opts
            .filename(&actual)
            .create_if_missing(false)
            .read_only(!write)
            .busy_timeout(Duration::from_millis(crate::state::SQLITE_BUSY_TIMEOUT_MS));
        if write {
            opts.journal_mode(SqliteJournalMode::Wal)
        } else {
            opts
        }
    });
    Database::connect(options)
        .await
        .map_err(|_| internal("staged database open failed"))
}
