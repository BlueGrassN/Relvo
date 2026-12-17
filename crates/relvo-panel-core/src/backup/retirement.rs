//! A portable v1 archive/stage has only the active Root CA and panel
//! signing key. The retiring root in a DB snapshot is sealed to the
//! source master and source epoch, not to the backup/restoring host.
use super::{bad, internal};
use crate::error::{ApiError, ErrorCode};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};

const RETAIN_AND_REEXPORT: &str = "backup v1 cannot carry a retiring CA; keep the source and existing archives,      then re-export when CA rotation is confirmed complete or use a supported newer format";

/// Only the active root can be carried by a portable backup.
async fn has_retiring_ca(db: &DatabaseConnection) -> Result<bool, ApiError> {
    let err = || internal("backup CA rotation state unavailable");
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT EXISTS(SELECT 1 FROM main.ca_store WHERE retiring_root_pem IS NOT NULL)",
        ))
        .await
        .map_err(|_| err())?
        .ok_or_else(err)?;
    Ok(row.try_get_by_index::<i64>(0).map_err(|_| err())? != 0)
}

pub(super) async fn require_v1_export(db: &DatabaseConnection) -> Result<(), ApiError> {
    if has_retiring_ca(db).await? {
        return Err(ApiError::new(ErrorCode::Conflict, RETAIN_AND_REEXPORT));
    }
    Ok(())
}

pub(super) async fn require_v1_restore(db: &DatabaseConnection) -> Result<(), ApiError> {
    if has_retiring_ca(db).await? {
        return Err(bad(RETAIN_AND_REEXPORT));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/backup/retiring_ca_v1.rs"]
mod tests;
