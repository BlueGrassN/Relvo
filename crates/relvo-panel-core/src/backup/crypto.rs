//! Backup container format, bundle verification, and the
//! `BackupService` export/validate/stage operations.

use super::sqlite::{
    ca_store_aad, inspect_open, open_existing_read_only, vacuum_into, verify_bundle,
};
use super::{
    BACKUP_FORMAT_VERSION, BackupManifest, BackupService, ExportReport, MAX_BACKUP_PLAINTEXT,
    MAX_BUNDLE_BYTES, PENDING_MARKER_FILENAME, PendingRestore, STAGED_CA_PREFIX, STAGED_DB_PREFIX,
    StageReport, ValidateReport, atomic_write_0600, backup_metadata, bad, internal,
    read_bounded_async, read_pending_restore, remove_db_sidecars, validate_passphrase,
};
use crate::entity::{ca_store, system_meta};
use crate::error::ApiError;
use crate::services::auth::sha256::hex_decode;
use crate::services::ca::storage;
use relvo_crypto::aead;
use sea_orm::EntityTrait;
use std::path::Path;
use uuid::Uuid;

pub(crate) const CONTAINER_MAGIC: &[u8; 6] = b"RVOL1\n";
const STAGED_CA_MAGIC: &[u8; 6] = b"RVST1\n";

fn put_len_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(data);
}
pub(crate) fn take_len_prefixed<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
) -> Result<&'a [u8], ApiError> {
    let head = bytes
        .get(*pos..*pos + 4)
        .ok_or_else(|| bad("truncated backup"))?;
    let len = usize::try_from(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
        .map_err(|_| bad("invalid backup framing"))?;
    *pos += 4;
    let out = bytes
        .get(*pos..*pos + len)
        .ok_or_else(|| bad("truncated backup"))?;
    *pos += len;
    Ok(out)
}
pub(crate) fn frames<'a>(
    bytes: &'a [u8],
    magic: &[u8],
    count: usize,
) -> Result<Vec<&'a [u8]>, ApiError> {
    if bytes.get(..magic.len()) != Some(magic) {
        return Err(bad("invalid backup framing"));
    }
    let mut pos = magic.len();
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(take_len_prefixed(bytes, &mut pos)?);
    }
    if pos != bytes.len() {
        return Err(bad("trailing backup data"));
    }
    Ok(out)
}
pub(crate) fn assemble_container(
    manifest: &BackupManifest,
    sqlite: &[u8],
    rvca_pair: &[Vec<u8>; 2],
    cert_pem: &str,
) -> Result<Vec<u8>, ApiError> {
    let manifest_json =
        serde_json::to_vec(manifest).map_err(|_| internal("backup manifest failed"))?;
    let mut out =
        Vec::with_capacity(16 + manifest_json.len() + sqlite.len() + cert_pem.len() + 128);
    out.extend_from_slice(CONTAINER_MAGIC);
    for part in [
        manifest_json.as_slice(),
        sqlite,
        &rvca_pair[0],
        &rvca_pair[1],
    ] {
        put_len_prefixed(&mut out, part);
    }
    put_len_prefixed(&mut out, cert_pem.as_bytes());
    Ok(out)
}
pub(crate) fn build_outer(metadata: &[u8], bundle: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(metadata.len() + bundle.len() + 4);
    put_len_prefixed(&mut out, metadata);
    out.extend_from_slice(bundle);
    out
}
/// Staged CA blob: target-master `RVCK1` pair + backup metadata
/// (its AAD) + root cert PEM, written by stage, read by activation.
pub(crate) struct StagedCa {
    pub(crate) metadata: Vec<u8>,
    pub(crate) root_rvck1: Vec<u8>,
    pub(crate) panel_rvck1: Vec<u8>,
    pub(crate) cert_pem: String,
}
impl StagedCa {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, ApiError> {
        let f = frames(bytes, STAGED_CA_MAGIC, 4)?;
        Ok(Self {
            metadata: f[0].to_vec(),
            root_rvck1: f[1].to_vec(),
            panel_rvck1: f[2].to_vec(),
            cert_pem: std::str::from_utf8(f[3])
                .map_err(|_| bad("invalid staged CA certificate"))?
                .to_owned(),
        })
    }
}
pub(crate) fn assemble_staged_ca(v: &Verified) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(STAGED_CA_MAGIC);
    put_len_prefixed(&mut out, &v.metadata);
    put_len_prefixed(&mut out, &v.root_rvck1);
    put_len_prefixed(&mut out, &v.panel_rvck1);
    put_len_prefixed(&mut out, v.cert_pem.as_bytes());
    out
}
/// A bundle that passed decrypt + CA + sqlite verification.
pub(crate) struct Verified {
    pub(crate) manifest: BackupManifest,
    pub(crate) metadata: Vec<u8>,
    pub(crate) sqlite: Vec<u8>,
    pub(crate) root_rvck1: Vec<u8>,
    pub(crate) panel_rvck1: Vec<u8>,
    pub(crate) cert_pem: String,
}
/// Translate a `ca_store`-sealed key (store AAD) into a passphrase
/// `RVCA1` backup entry (backup-metadata AAD): decrypt, re-seal
/// under the backup AAD, then `rewrap_ca_key`. PKCS#8 is validated
/// by the crypto layer on both sides.
pub(crate) fn rewrap_stored(
    master: &[u8; 32],
    passphrase: &[u8],
    backup_metadata: &[u8],
    store_aad: &[u8],
    stored_wrapped: &[u8],
) -> Result<Vec<u8>, ApiError> {
    let der = aead::decrypt_ca_key(master, store_aad, stored_wrapped)
        .map_err(|_| internal("CA rewrap failed"))?;
    let sealed = aead::encrypt_ca_key(master, backup_metadata, &der)
        .map_err(|_| internal("CA rewrap failed"))?;
    aead::rewrap_ca_key(master, passphrase, backup_metadata, &sealed)
        .map_err(|_| internal("CA rewrap failed"))
}
#[cfg(target_os = "linux")]
async fn verify_archive(
    bytes: &[u8],
    passphrase: &[u8],
    schema: &crate::migration::Schema,
) -> Result<Verified, ApiError> {
    use crate::services::auth::sha256::random_bytes_32;
    use relvo_crypto::Zeroizing;

    let namespace = super::temporary::ValidationNamespace::new(&std::env::temp_dir())?;
    // The verifier rewraps and opens both archive keys. It needs a wrapping
    // key, not the destination's identity. Nothing sealed under this one-use
    // OS-random key is published or returned to the caller of validate_restore.
    let ephemeral = Zeroizing::new(random_bytes_32());
    let result = verify_bundle(bytes, passphrase, &ephemeral, namespace.path(), schema).await;
    namespace.finish()?;
    result
}

impl BackupService {
    fn target_master(&self) -> Result<relvo_crypto::Zeroizing<[u8; 32]>, ApiError> {
        storage::load_or_create_master_key(&self.secret_dir)
    }
    async fn verify(&self, bytes: &[u8], passphrase: &[u8]) -> Result<Verified, ApiError> {
        self.ensure_staging()?;
        let master = self.target_master()?;
        verify_bundle(bytes, passphrase, &master, &self.staging_dir, &self.schema).await
    }
    /// Export live DB + re-wrapped CA keys to encrypted file bytes.
    pub async fn export_bytes(
        &self,
        passphrase: &[u8],
    ) -> Result<(Vec<u8>, BackupManifest), ApiError> {
        let _guard = self.try_op_lock()?;
        self.export_inner(passphrase).await
    }
    /// Export and atomically publish the backup file (0600).
    pub async fn export_to(
        &self,
        passphrase: &[u8],
        out_path: &Path,
    ) -> Result<ExportReport, ApiError> {
        let _guard = self.try_op_lock()?;
        let (bytes, manifest) = self.export_inner(passphrase).await?;
        atomic_write_0600(out_path, &bytes)?;
        Ok(ExportReport {
            path: out_path.to_path_buf(),
            manifest,
        })
    }
    async fn export_inner(&self, passphrase: &[u8]) -> Result<(Vec<u8>, BackupManifest), ApiError> {
        validate_passphrase(passphrase)?;
        self.ensure_staging()?;
        // Snapshot FIRST: manifest + CA material derive solely from
        // the vacuumed dump, never from later live reads.
        let work = super::temporary::PrivateWorkDir::new(&self.staging_dir, "export")?;
        let tmp = work.database();
        vacuum_into(&self.db, &tmp).await?;
        let (migrations, row, system_epoch) = {
            let dump = open_existing_read_only(&tmp).await?;
            let inspect = async {
                let migrations = inspect_open(&dump, &self.schema).await?;
                super::retirement::require_v1_export(&dump).await?;
                let row = ca_store::Entity::find_by_id(1)
                    .one(&dump)
                    .await
                    .map_err(|_| internal("CA material unavailable"))?
                    .ok_or_else(|| internal("CA material not provisioned"))?;
                let system_epoch = system_meta::Entity::find_by_id(1)
                    .one(&dump)
                    .await
                    .ok()
                    .flatten()
                    .map(|meta| meta.cluster_epoch);
                Ok::<_, ApiError>((migrations, row, system_epoch))
            }
            .await;
            let closed = dump
                .close()
                .await
                .map_err(|_| internal("database snapshot close failed"));
            let result = inspect?;
            closed?;
            result
        };
        let sqlite_bytes = read_bounded_async(&tmp, MAX_BACKUP_PLAINTEXT).await?;
        work.finish()?;
        let cert_pem = row
            .ca_cert_pem
            .clone()
            .filter(|pem| !pem.trim().is_empty())
            .ok_or_else(|| internal("CA material not provisioned"))?;
        let metadata = backup_metadata(&row.cluster_epoch)?;
        let master = self.target_master()?;
        let decode = |hex: &Option<String>| {
            hex.as_deref()
                .and_then(hex_decode)
                .ok_or_else(|| internal("CA material corrupt"))
        };
        let rvca_pair = [
            rewrap_stored(
                &master,
                passphrase,
                &metadata,
                &ca_store_aad(&row.cluster_epoch),
                &decode(&row.ca_key_wrapped_hex)?,
            )?,
            rewrap_stored(
                &master,
                passphrase,
                &metadata,
                &ca_store_aad(&row.cluster_epoch),
                &decode(&row.panel_key_wrapped_hex)?,
            )?,
        ];
        let manifest = BackupManifest {
            format: BACKUP_FORMAT_VERSION,
            created_at_unix: chrono::Utc::now().timestamp(),
            cluster_epoch: row.cluster_epoch.clone(),
            system_meta_epoch: system_epoch,
            migrations,
            db_len: u64::try_from(sqlite_bytes.len()).unwrap_or(u64::MAX),
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        let container = assemble_container(&manifest, &sqlite_bytes, &rvca_pair, &cert_pem)?;
        if container.len() > MAX_BACKUP_PLAINTEXT {
            return Err(bad("database exceeds backup size limit"));
        }
        let bundle = aead::encrypt_backup(passphrase, &metadata, &container)
            .map_err(|_| internal("backup encryption failed"))?;
        Ok((build_outer(&metadata, &bundle), manifest))
    }
    /// Refuse staging while a restore is pending (marker present
    /// or unreadable): discard it first, so a failed stage can
    /// never mix one backup's DB with another backup's CA keys.
    fn refuse_if_pending(&self) -> Result<(), ApiError> {
        match read_pending_restore(&self.staging_dir) {
            Ok(Some(_)) => Err(ApiError::new(
                crate::error::ErrorCode::Conflict,
                "pending restore exists; discard it before staging",
            )),
            Ok(None) => Ok(()),
            Err(_) => Err(ApiError::new(
                crate::error::ErrorCode::Conflict,
                "pending restore marker unreadable; discard it before staging",
            )),
        }
    }
    /// Dry-run restore: decrypt + verify everything, stage nothing.
    /// `bytes` must be pre-bounded by the caller
    /// (≤ [`MAX_BUNDLE_BYTES`]); prefer
    /// [`Self::validate_restore_path`] for files.
    pub async fn validate_restore(
        &self,
        bytes: &[u8],
        passphrase: &[u8],
    ) -> Result<ValidateReport, ApiError> {
        let _guard = self.try_op_lock()?;
        #[cfg(target_os = "linux")]
        let v = verify_archive(bytes, passphrase, &self.schema).await?;
        #[cfg(not(target_os = "linux"))]
        let v = self.verify(bytes, passphrase).await?;
        Ok(ValidateReport {
            manifest: v.manifest,
            ca_verified: true,
        })
    }
    /// Dry-run restore from a file, read bounded
    /// (≤ [`MAX_BUNDLE_BYTES`]) inside this module.
    pub async fn validate_restore_path(
        &self,
        path: &Path,
        passphrase: &[u8],
    ) -> Result<ValidateReport, ApiError> {
        let bytes = read_bounded_async(path, MAX_BUNDLE_BYTES).await?;
        self.validate_restore(&bytes, passphrase).await
    }
    /// Verify, then write uniquely-named staged DB + staged CA
    /// blob + marker (marker last = commit point, dir-fsynced by
    /// the atomic write). Refuses while another restore is
    /// pending. Live DB is never touched; write failures remove
    /// the marker and partially staged artifacts together.
    /// The staged CA blob is sealed under this service's secret-dir
    /// master key, so staging must run on (or for) the target host
    /// whose secret dir activation will use. `bytes` must be
    /// pre-bounded (≤ [`MAX_BUNDLE_BYTES`]); prefer
    /// [`Self::stage_restore_path`] for files.
    pub async fn stage_restore(
        &self,
        bytes: &[u8],
        passphrase: &[u8],
    ) -> Result<StageReport, ApiError> {
        let _guard = self.try_op_lock()?;
        self.refuse_if_pending()?;
        let v = self.verify(bytes, passphrase).await?;
        let db_name = format!("{STAGED_DB_PREFIX}{}.db", Uuid::new_v4().simple());
        let ca_name = format!("{STAGED_CA_PREFIX}{}.bin", Uuid::new_v4().simple());
        let staged_db = self.staging_dir.join(&db_name);
        let staged_ca = self.staging_dir.join(&ca_name);
        let marker_path = self.staging_dir.join(PENDING_MARKER_FILENAME);
        let cleanup = |e: ApiError| {
            remove_db_sidecars(&staged_db);
            let _ = std::fs::remove_file(&staged_ca);
            let _ = std::fs::remove_file(&marker_path);
            e
        };
        atomic_write_0600(&staged_db, &v.sqlite).map_err(cleanup)?;
        atomic_write_0600(&staged_ca, &assemble_staged_ca(&v)).map_err(cleanup)?;
        let marker = PendingRestore {
            format: BACKUP_FORMAT_VERSION,
            staged_db_file: db_name,
            staged_ca_file: ca_name,
            cluster_epoch_at_backup: v.manifest.cluster_epoch.clone(),
            created_at_unix: chrono::Utc::now().timestamp(),
            migrations: v.manifest.migrations.clone(),
        };
        let json =
            serde_json::to_vec(&marker).map_err(|_| cleanup(internal("restore marker failed")))?;
        atomic_write_0600(&marker_path, &json).map_err(cleanup)?;
        Ok(StageReport {
            staged_db_path: staged_db,
            staged_ca_path: staged_ca,
            marker_path,
            validation: ValidateReport {
                manifest: v.manifest,
                ca_verified: true,
            },
        })
    }
    /// Stage a restore from a file, read bounded
    /// (≤ [`MAX_BUNDLE_BYTES`]) inside this module.
    pub async fn stage_restore_path(
        &self,
        path: &Path,
        passphrase: &[u8],
    ) -> Result<StageReport, ApiError> {
        let bytes = read_bounded_async(path, MAX_BUNDLE_BYTES).await?;
        self.stage_restore(&bytes, passphrase).await
    }
}
