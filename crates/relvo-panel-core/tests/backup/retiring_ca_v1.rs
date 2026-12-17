//! Uses fresh local runtime-generated CAs and databases only. The deliberately
//! old writer is fixture code; the production writer must refuse dual-root v1.
use crate::backup::crypto::{
    Verified, assemble_container, assemble_staged_ca, build_outer, rewrap_stored,
};
use crate::backup::sqlite::{ca_store_aad, inspect_open, open_existing, vacuum_into};
use crate::backup::{
    ActivationOutcome, BACKUP_FORMAT_VERSION, BackupManifest, BackupService,
    PENDING_MARKER_FILENAME, PendingRestore, STAGED_CA_PREFIX, STAGED_DB_PREFIX,
    activate_pending_restore, atomic_write_0600, backup_metadata, read_pending_restore,
};
use crate::entity::ca_store;
use crate::error::ErrorCode;
use crate::migration::{Migrator, Schema};
use crate::services::auth::sha256::hex_decode;
use crate::services::ca::{CaService, storage};
use crate::state::connect_sqlite;
use relvo_crypto::{Zeroizing, aead, ca::RootCa};
use sea_orm::{DatabaseConnection, EntityTrait};
use sea_orm_migration::MigratorTrait;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

const PASS: &[u8] = b"ephemeral local backup passphrase";
const SOURCE_EPOCH: &str = "rotation-source";
const TARGET_EPOCH: &str = "rotation-target";

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("relvo-backup-v1-retiring-{}", Uuid::new_v4()));
        fs::create_dir(&dir).expect("create scratch");
        Self(dir)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("clean only generated fixtures");
    }
}

async fn create(db: &Path, secret: &Path, epoch: &str) -> (DatabaseConnection, Arc<CaService>) {
    let db = connect_sqlite(&format!("sqlite://{}", db.display()))
        .await
        .expect("fixture connection");
    Migrator::up(&db, None).await.expect("fixture migrations");
    let ca = CaService::load_or_create(db.clone(), secret, epoch)
        .await
        .expect("fixture root");
    (db, ca)
}

async fn rotate(ca: &CaService) -> String {
    let previous = ca.root_cert_pem();
    let next = Arc::new(
        RootCa::generate("Native fixture replacement CA", chrono::Utc::now())
            .expect("fixture replacement"),
    );
    ca.rotate_to(next)
        .await
        .expect("rotate genuine local fixture");
    assert_eq!(ca.retiring_root_pem().as_deref(), Some(previous.as_str()));
    assert_eq!(
        relvo_crypto::provisioned::ca_roots(&ca.ca_bundle_pem())
            .expect("both roots parse")
            .roots
            .len(),
        2
    );
    previous
}

struct Legacy {
    manifest: BackupManifest,
    metadata: Vec<u8>,
    sqlite: Vec<u8>,
    pair: [Vec<u8>; 2],
    cert: String,
}
impl Legacy {
    fn encrypted(&self) -> Vec<u8> {
        let container = Zeroizing::new(
            assemble_container(&self.manifest, &self.sqlite, &self.pair, &self.cert)
                .expect("frozen five-frame format"),
        );
        let encrypted =
            aead::encrypt_backup(PASS, &self.metadata, &container).expect("real archive AEAD");
        build_outer(&self.metadata, &encrypted)
    }

    fn stage_from_older_writer(self, secret: &Path, dir: &Path) -> PendingRestore {
        let master = storage::load_or_create_master_key(secret).expect("independent target master");
        let wrap = |frame: &[u8]| {
            aead::restore_ca_key(&master, PASS, &self.metadata, frame)
                .expect("old writer restores active/panel keys")
        };
        let verified = Verified {
            root_rvck1: wrap(&self.pair[0]),
            panel_rvck1: wrap(&self.pair[1]),
            cert_pem: self.cert,
            manifest: self.manifest,
            metadata: self.metadata,
            sqlite: self.sqlite,
        };
        let marker = PendingRestore {
            format: BACKUP_FORMAT_VERSION,
            staged_db_file: format!("{STAGED_DB_PREFIX}{}.db", Uuid::new_v4().simple()),
            staged_ca_file: format!("{STAGED_CA_PREFIX}{}.bin", Uuid::new_v4().simple()),
            migrations: verified.manifest.migrations.clone(),
            cluster_epoch_at_backup: verified.manifest.cluster_epoch.clone(),
            created_at_unix: verified.manifest.created_at_unix,
        };
        atomic_write_0600(&marker.staged_db_path(dir), &verified.sqlite).expect("old staged DB");
        atomic_write_0600(&marker.staged_ca_path(dir), &assemble_staged_ca(&verified))
            .expect("old staged RVST1");
        atomic_write_0600(
            &dir.join(PENDING_MARKER_FILENAME),
            &serde_json::to_vec(&marker).expect("old marker JSON"),
        )
        .expect("old marker");
        marker
    }
}

async fn legacy_dual(db: &DatabaseConnection, secret: &Path, tmp: &Path) -> Legacy {
    vacuum_into(db, tmp)
        .await
        .expect("consistent legacy snapshot");
    let snapshot = open_existing(tmp).await.expect("open fixture snapshot");
    let row = ca_store::Entity::find_by_id(1)
        .one(&snapshot)
        .await
        .expect("fixture CA row query")
        .expect("fixture CA row");
    let migrations = inspect_open(&snapshot, &Schema::new(Migrator))
        .await
        .expect("legacy inspection");
    snapshot.close().await.expect("snapshot connection closed");
    let metadata = backup_metadata(&row.cluster_epoch).expect("v1 backup metadata");
    let master = storage::load_or_create_master_key(secret).expect("fixture source master");
    let wrap = |value: Option<String>| {
        let sealed = hex_decode(&value.expect("stored ciphertext")).expect("stored hex");
        rewrap_stored(
            &master,
            PASS,
            &metadata,
            &ca_store_aad(&row.cluster_epoch),
            &sealed,
        )
        .expect("v1 active/panel rewrap")
    };
    let pair = [
        wrap(row.ca_key_wrapped_hex),
        wrap(row.panel_key_wrapped_hex),
    ];
    let sqlite = fs::read(tmp).expect("fixture snapshot bytes");
    Legacy {
        manifest: BackupManifest {
            format: BACKUP_FORMAT_VERSION,
            created_at_unix: chrono::Utc::now().timestamp(),
            cluster_epoch: row.cluster_epoch,
            system_meta_epoch: None,
            migrations,
            db_len: u64::try_from(sqlite.len()).expect("fixture size"),
            app_version: "legacy-fixture".to_owned(),
        },
        cert: row.ca_cert_pem.expect("fixture certificate"),
        metadata,
        sqlite,
        pair,
    }
}

#[tokio::test]
async fn genuine_dual_root_v1_never_exports_stages_or_overwrites_the_live_db() {
    let scratch = Scratch::new();
    let source_secret = scratch.0.join("source-secret");
    let (source_db, source_ca) =
        create(&scratch.0.join("source.db"), &source_secret, SOURCE_EPOCH).await;
    let old = rotate(&source_ca).await;
    let source_stage = scratch.0.join("source-stage");
    let service = BackupService::new(
        source_db.clone(),
        source_secret.clone(),
        source_stage,
        Schema::new(Migrator),
    );
    let export_path = scratch.0.join("should-not-exist.rvbk");
    let refused = service
        .export_to(PASS, &export_path)
        .await
        .expect_err("cannot produce portable v1 during a real dual rotation");
    assert_eq!(refused.code, ErrorCode::Conflict);
    assert!(refused.message.contains("re-export") && !refused.message.contains(&old));
    assert!(!export_path.exists());
    let legacy = legacy_dual(&source_db, &source_secret, &scratch.0.join("legacy.db")).await;

    let live = scratch.0.join("target.db");
    let target_secret = scratch.0.join("target-secret");
    let stage_dir = scratch.0.join("target-stage");
    let (target_db, unrelated_ca) = create(&live, &target_secret, TARGET_EPOCH).await;
    let target_pem = unrelated_ca.root_cert_pem();
    let target = BackupService::new(
        target_db.clone(),
        target_secret.clone(),
        stage_dir.clone(),
        Schema::new(Migrator),
    );
    let archive = legacy.encrypted();
    let refused = target
        .validate_restore(&archive, PASS)
        .await
        .expect_err("authentic legacy archive is not portable");
    assert_eq!(refused.code, ErrorCode::BadRequest);
    assert!(refused.message.contains("retiring CA") && !refused.message.contains(&old));
    assert!(target.stage_restore(&archive, PASS).await.is_err());
    assert!(
        read_pending_restore(&stage_dir)
            .expect("read marker")
            .is_none()
    );
    assert_eq!(
        fs::read_dir(&stage_dir).expect("staging readable").count(),
        0
    );
    drop(target);
    drop(unrelated_ca);
    target_db
        .close()
        .await
        .expect("close the live pool before offline test");
    let previous_live = fs::read(&live).expect("record independent target DB");

    let marker = legacy.stage_from_older_writer(&target_secret, &stage_dir);
    let staged_db = fs::read(marker.staged_db_path(&stage_dir)).expect("legacy stage");
    let staged_ca = fs::read(marker.staged_ca_path(&stage_dir)).expect("legacy stage CA");
    for _ in 0..2 {
        let refused =
            activate_pending_restore(&stage_dir, &live, &target_secret, &Schema::new(Migrator))
                .await
                .expect_err("already-staged v1 refuses before switch");
        assert!(refused.message.contains("retiring CA") && !refused.message.contains(&target_pem));
        assert_eq!(
            read_pending_restore(&stage_dir).expect("marker remains"),
            Some(marker.clone())
        );
        assert_eq!(fs::read(&live).expect("target unchanged"), previous_live);
        assert_eq!(
            fs::read(marker.staged_db_path(&stage_dir)).expect("recoverable staged DB"),
            staged_db
        );
        assert_eq!(
            fs::read(marker.staged_ca_path(&stage_dir)).expect("recoverable staged CA"),
            staged_ca
        );
        assert!(
            !stage_dir.join(".restore-switch-v1.json").exists(),
            "unsupported legacy stage must not own the switch marker"
        );
    }
    assert_eq!(
        source_ca.retiring_root_pem(),
        Some(old),
        "no destructive attempt on source"
    );
    drop(service);
    drop(source_ca);
    source_db.close().await.expect("close source");
}

#[tokio::test]
async fn unrotated_v1_still_restores_on_an_independent_master_and_next_boot_is_noop() {
    let scratch = Scratch::new();
    let source_secret = scratch.0.join("old-secret");
    let (db, ca) = create(&scratch.0.join("source.db"), &source_secret, SOURCE_EPOCH).await;
    let root = ca.root_cert_pem();
    let service = BackupService::new(
        db.clone(),
        source_secret,
        scratch.0.join("source-stage"),
        Schema::new(Migrator),
    );
    let (bytes, manifest) = service
        .export_bytes(PASS)
        .await
        .expect("valid single-root v1");
    assert_eq!(manifest.format, 1);
    let secret = scratch.0.join("new-secret");
    let live = scratch.0.join("live.db");
    let (target_db, target_ca) = create(&live, &secret, TARGET_EPOCH).await;
    assert_ne!(target_ca.root_cert_pem(), root);
    let staging = scratch.0.join("target-stage");
    let target = BackupService::new(
        target_db.clone(),
        secret.clone(),
        staging.clone(),
        Schema::new(Migrator),
    );
    target
        .validate_restore(&bytes, PASS)
        .await
        .expect("independent master validation");
    target
        .stage_restore(&bytes, PASS)
        .await
        .expect("single-root stage");
    drop(target);
    drop(target_ca);
    target_db.close().await.expect("close target");
    let ActivationOutcome::Swapped { new_epoch } =
        activate_pending_restore(&staging, &live, &secret, &Schema::new(Migrator))
            .await
            .expect("activate")
    else {
        panic!("must install the snapshot");
    };
    let restored_db = open_existing(&live)
        .await
        .expect("reopen restored database");
    let restored = CaService::load_or_create(restored_db.clone(), &secret, &new_epoch)
        .await
        .expect("CA loads under fresh epoch");
    assert_eq!(restored.root_cert_pem(), root);
    assert!(restored.retiring_root_pem().is_none());
    drop(restored);
    restored_db.close().await.expect("close restored DB");
    assert_eq!(
        activate_pending_restore(&staging, &live, &secret, &Schema::new(Migrator))
            .await
            .expect("second boot"),
        ActivationOutcome::None
    );
    drop(service);
    drop(ca);
    db.close().await.expect("close source");
}
