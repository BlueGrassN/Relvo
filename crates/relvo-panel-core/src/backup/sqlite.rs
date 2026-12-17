//! SQLite staging primitives and restore activation.

mod open;
pub(crate) use open::open_existing;
pub(super) use open::open_existing_read_only;

use super::crypto::{CONTAINER_MAGIC, StagedCa, Verified, frames, take_len_prefixed};
use super::{
    BACKUP_FORMAT_VERSION, BackupManifest, MAX_BUNDLE_BYTES, MAX_METADATA_LEN, atomic_write_0600,
    bad, ensure_dir_0700, epoch_from_metadata, internal, read_bounded_sync, validate_passphrase,
};
use crate::error::ApiError;
use crate::migration::Schema;
use crate::services::auth::sha256::hex_encode;
use crate::services::ca::storage;
use chrono::Utc;
use relvo_crypto::aead;
use relvo_crypto::ca::RootCa;
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement, TransactionTrait, Value};
use std::path::Path;
use uuid::Uuid;

/// Must match `services::ca::load::aad` exactly (landed AAD format).
pub(crate) fn ca_store_aad(epoch: &str) -> Vec<u8> {
    format!("relvo-ca-store-v1|{epoch}").into_bytes()
}

fn ca_fail() -> ApiError {
    bad("backup CA key invalid")
}

/// `PRAGMA integrity_check` must answer exactly `ok`.
pub(crate) async fn integrity_ok(db: &DatabaseConnection) -> Result<(), ApiError> {
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "PRAGMA integrity_check",
        ))
        .await
        .map_err(|_| bad("backup database integrity check failed"))?
        .ok_or_else(|| bad("backup database integrity check failed"))?;
    let verdict: String = row
        .try_get_by_index(0)
        .map_err(|_| bad("backup database integrity check failed"))?;
    if verdict != "ok" {
        return Err(bad("backup database integrity check failed"));
    }
    Ok(())
}

/// Only accept a complete database with the exact current migration set.
pub(crate) async fn inspect_dump(path: &Path, schema: &Schema) -> Result<Vec<String>, ApiError> {
    // A dump that cannot even be opened is an unrecognized backup,
    // not a server fault (garbage/non-SQLite payloads land here).
    let db = match open_existing_read_only(path).await {
        Ok(db) => db,
        Err(e) if e.code == crate::error::ErrorCode::BadRequest => return Err(e),
        Err(_) => return Err(bad("backup database schema unrecognized")),
    };
    let result = async {
        let migrations = inspect_open(&db, schema).await?;
        super::retirement::require_v1_restore(&db).await?;
        Ok::<_, ApiError>(migrations)
    }
    .await;
    let closed = db
        .close()
        .await
        .map_err(|_| internal("staged database close failed"));
    let migrations = result?;
    closed?;
    Ok(migrations)
}

pub(crate) async fn inspect_open(
    db: &DatabaseConnection,
    schema: &Schema,
) -> Result<Vec<String>, ApiError> {
    integrity_ok(db).await?;
    schema
        .verify(db)
        .await
        .map_err(|_| bad("backup schema does not match this panel"))?;
    crate::services::route::model::check_stored_guards(db)
        .await
        .map_err(|err| bad(&format!("backup route check failed: {err}")))?;
    Ok(schema.migration_names())
}

/// `VACUUM INTO` a consistent standalone dump of the live WAL DB.
/// The caller owns a fresh private directory for this destination.
pub(crate) async fn vacuum_into(db: &DatabaseConnection, dest: &Path) -> Result<(), ApiError> {
    if db.get_database_backend() != DbBackend::Sqlite {
        return Err(bad("backup requires SQLite"));
    }
    let filename = dest
        .to_str()
        .ok_or_else(|| internal("database snapshot filename invalid"))?;
    // SQLite accepts an existing empty target. Start it at 0600 instead
    // of relying on process umask until VACUUM has written the snapshot.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(dest)
        .map_err(|_| internal("database snapshot file creation failed"))?;
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "VACUUM INTO ?",
        vec![Value::String(Some(filename.to_owned()))],
    ))
    .await
    .map_err(|_| internal("database snapshot failed"))?;
    Ok(())
}

fn panel_pubkey_hex(panel_der: &[u8]) -> Result<String, ApiError> {
    let seed = storage::seed_from_pkcs8_der(panel_der)?;
    let seed_hex = relvo_crypto::Zeroizing::new(hex_encode(&seed));
    let key = relvo_crypto::ed25519::private_key_from_hex(&seed_hex)
        .map_err(|_| internal("panel key invalid"))?;
    Ok(relvo_crypto::ed25519::public_key_to_hex(
        &key.verifying_key(),
    ))
}

/// Prepare a staged restore for the binary's rename-on-boot swap:
/// check the schema, mint a fresh epoch, and rewrite
/// `system_meta` + `ca_store` in one transaction, then checkpoint
/// WAL so the staged file is standalone. Returns the new epoch.
/// The caller must quiesce other writers (boot-time hook does).
pub async fn prepare_activation(
    staged_db: &Path,
    staged_ca_path: &Path,
    secret_dir: &Path,
    schema: &Schema,
) -> Result<String, ApiError> {
    let epoch = format!("epoch-{}", Uuid::new_v4());
    prepare_at_epoch(
        staged_db,
        staged_ca_path,
        secret_dir,
        schema,
        &epoch,
        || Ok(()),
    )
    .await?;
    Ok(epoch)
}

/// The boot switch persists this epoch before touching the DB. A crash
/// between SQL commit and the following checkpoint can retry the same
/// activation with the same cluster identity.
pub(super) async fn prepare_at_epoch(
    staged_db: &Path,
    staged_ca_path: &Path,
    secret_dir: &Path,
    schema: &Schema,
    new_epoch: &str,
    after_commit: impl FnOnce() -> Result<(), ApiError>,
) -> Result<(), ApiError> {
    let staged = StagedCa::parse(&read_bounded_sync(staged_ca_path, 256 * 1024)?)?;
    epoch_from_metadata(&staged.metadata)?;
    let master = storage::load_or_create_master_key(secret_dir)?;
    let root_der = aead::decrypt_ca_key(&master, &staged.metadata, &staged.root_rvck1)
        .map_err(|_| ca_fail())?;
    RootCa::from_pem(&staged.cert_pem, &root_der).map_err(|_| ca_fail())?;
    let panel_der = aead::decrypt_ca_key(&master, &staged.metadata, &staged.panel_rvck1)
        .map_err(|_| ca_fail())?;
    let panel_pubkey = panel_pubkey_hex(&panel_der)?;
    let db = open_existing(staged_db).await?;
    inspect_open(&db, schema).await?;
    super::retirement::require_v1_restore(&db).await?;
    let aad = ca_store_aad(new_epoch);
    let root_wrapped = aead::encrypt_ca_key(&master, &aad, &root_der)
        .map_err(|_| internal("CA activation wrap failed"))?;
    let panel_wrapped = aead::encrypt_ca_key(&master, &aad, &panel_der)
        .map_err(|_| internal("CA activation wrap failed"))?;
    apply_activation(
        &db,
        new_epoch,
        &staged.cert_pem,
        &root_wrapped,
        &panel_wrapped,
        &panel_pubkey,
    )
    .await?;
    after_commit()?;
    super::activate::checkpoint_fully(&db).await?;
    integrity_ok(&db).await?;
    db.close()
        .await
        .map_err(|_| internal("staged database close failed"))?;
    Ok(())
}

async fn apply_activation(
    db: &DatabaseConnection,
    new_epoch: &str,
    cert_pem: &str,
    root_wrapped: &[u8],
    panel_wrapped: &[u8],
    panel_pubkey: &str,
) -> Result<(), ApiError> {
    let now = Value::ChronoDateTimeUtc(Some(Utc::now()));
    let txn = db
        .begin()
        .await
        .map_err(|_| internal("activation transaction failed"))?;
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO system_meta (id, cluster_epoch, updated_at) VALUES (1, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET cluster_epoch=excluded.cluster_epoch, \
         updated_at=excluded.updated_at",
        vec![Value::String(Some(new_epoch.to_owned())), now.clone()],
    ))
    .await
    .map_err(|_| internal("activation transaction failed"))?;
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO ca_store (id, cluster_epoch, ca_cert_pem, ca_key_wrapped_hex, \
         panel_pubkey_hex, panel_key_wrapped_hex, crl_version, revoked_serials_json, \
         issued_serials_json, updated_at) VALUES (1, ?, ?, ?, ?, ?, 0, '[]', '{}', ?) \
         ON CONFLICT(id) DO UPDATE SET cluster_epoch=excluded.cluster_epoch, \
         ca_cert_pem=excluded.ca_cert_pem, ca_key_wrapped_hex=excluded.ca_key_wrapped_hex, \
         panel_pubkey_hex=excluded.panel_pubkey_hex, \
         panel_key_wrapped_hex=excluded.panel_key_wrapped_hex, updated_at=excluded.updated_at",
        vec![
            Value::String(Some(new_epoch.to_owned())),
            Value::String(Some(cert_pem.to_owned())),
            Value::String(Some(hex_encode(root_wrapped))),
            Value::String(Some(panel_pubkey.to_owned())),
            Value::String(Some(hex_encode(panel_wrapped))),
            now,
        ],
    ))
    .await
    .map_err(|_| internal("activation transaction failed"))?;
    txn.commit()
        .await
        .map_err(|_| internal("activation transaction failed"))
}
fn restore_and_check_root(
    master: &[u8; 32],
    pass: &[u8],
    meta: &[u8],
    rvca: &[u8],
    cert: &str,
) -> Result<Vec<u8>, ApiError> {
    let rvck1 = aead::restore_ca_key(master, pass, meta, rvca).map_err(|_| ca_fail())?;
    let der = aead::decrypt_ca_key(master, meta, &rvck1).map_err(|_| ca_fail())?;
    RootCa::from_pem(cert, &der).map_err(|_| ca_fail())?;
    Ok(rvck1)
}
/// Decrypt + CA-verify + temp-file sqlite inspection. Writes one
/// uuid temp dump in `staging_dir`, always removes it, and touches
/// nothing canonical.
pub(crate) async fn verify_bundle(
    bytes: &[u8],
    passphrase: &[u8],
    target_master: &[u8; 32],
    staging_dir: &Path,
    schema: &Schema,
) -> Result<Verified, ApiError> {
    validate_passphrase(passphrase)?;
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(bad("backup file too large"));
    }
    let mut pos = 0usize;
    let metadata = take_len_prefixed(bytes, &mut pos)?.to_vec();
    if metadata.len() > MAX_METADATA_LEN {
        return Err(bad("backup metadata too large"));
    }
    let epoch = epoch_from_metadata(&metadata)?;
    let plaintext = aead::decrypt_backup(passphrase, &metadata, &bytes[pos..])
        .map_err(|_| bad("backup decryption failed"))?;
    let f = frames(&plaintext, CONTAINER_MAGIC, 5)?;
    let manifest: BackupManifest =
        serde_json::from_slice(f[0]).map_err(|_| bad("invalid backup manifest"))?;
    let sqlite = f[1].to_vec();
    if manifest.format != BACKUP_FORMAT_VERSION
        || manifest.cluster_epoch != epoch
        || manifest.db_len != u64::try_from(sqlite.len()).unwrap_or(u64::MAX)
    {
        return Err(bad("backup manifest mismatch"));
    }
    let cert_pem = std::str::from_utf8(f[4])
        .map_err(|_| bad("invalid backup CA certificate"))?
        .to_owned();
    let root_rvck1 = restore_and_check_root(target_master, passphrase, &metadata, f[2], &cert_pem)?;
    let panel_rvck1 =
        aead::restore_ca_key(target_master, passphrase, &metadata, f[3]).map_err(|_| ca_fail())?;
    aead::decrypt_ca_key(target_master, &metadata, &panel_rvck1).map_err(|_| ca_fail())?;
    ensure_dir_0700(staging_dir)?;
    let work = super::temporary::PrivateWorkDir::new(staging_dir, "verify")?;
    let tmp = work.database();
    let inspected = match atomic_write_0600(&tmp, &sqlite) {
        Ok(()) => inspect_dump(&tmp, schema).await,
        Err(e) => Err(e),
    };
    work.finish()?;
    if manifest.migrations != inspected? {
        return Err(bad("backup manifest mismatch"));
    }
    Ok(Verified {
        manifest,
        metadata,
        sqlite,
        root_rvck1,
        panel_rvck1,
        cert_pem,
    })
}
