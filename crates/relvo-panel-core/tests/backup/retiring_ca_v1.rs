//! Uses fresh local runtime-generated CAs and databases only. The deliberately
//! old writer exists only to demonstrate refusal before activation.
use crate::backup::crypto::{build_outer, rewrap_stored};
use crate::backup::sqlite::{ca_store_aad, inspect_open, open_existing, vacuum_into};
use crate::backup::{
    ActivationOutcome, BackupManifest, BackupService, PENDING_MARKER_FILENAME, PendingRestore,
    STAGED_CA_PREFIX, STAGED_DB_PREFIX, activate_pending_restore, atomic_write_0600,
    read_pending_restore,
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
fn old_frames(magic: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut data = magic.to_vec();
    for part in parts {
        data.extend_from_slice(
            &u32::try_from(part.len())
                .expect("small frame")
                .to_be_bytes(),
        );
        data.extend_from_slice(part);
    }
    data
}

impl Legacy {
    fn encrypted(&self) -> Vec<u8> {
        let container = Zeroizing::new(old_frames(
            b"RVOL1\n",
            &[
                &serde_json::to_vec(&self.manifest).unwrap(),
                &self.sqlite,
                &self.pair[0],
                &self.pair[1],
                self.cert.as_bytes(),
            ],
        ));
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
        let ca = old_frames(
            b"RVST1\n",
            &[
                &self.metadata,
                &wrap(&self.pair[0]),
                &wrap(&self.pair[1]),
                self.cert.as_bytes(),
            ],
        );
        let marker = PendingRestore {
            format: 1,
            staged_db_file: format!("{STAGED_DB_PREFIX}{}.db", Uuid::new_v4().simple()),
            staged_ca_file: format!("{STAGED_CA_PREFIX}{}.bin", Uuid::new_v4().simple()),
            migrations: self.manifest.migrations.clone(),
            cluster_epoch_at_backup: self.manifest.cluster_epoch.clone(),
            created_at_unix: self.manifest.created_at_unix,
        };
        atomic_write_0600(&marker.staged_db_path(dir), &self.sqlite).expect("old staged DB");
        atomic_write_0600(&marker.staged_ca_path(dir), &ca).expect("old staged RVST1");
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
    let metadata = format!("relvo-backup-v1|{}", row.cluster_epoch).into_bytes();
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
            format: 1,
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
async fn genuine_dual_root_v1_cannot_stage_or_overwrite_the_live_db() {
    let scratch = Scratch::new();
    let source_secret = scratch.0.join("source-secret");
    let (source_db, source_ca) =
        create(&scratch.0.join("source.db"), &source_secret, SOURCE_EPOCH).await;
    let old = rotate(&source_ca).await;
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
    assert!(!refused.message.contains(&old));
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
        assert!(!refused.message.contains(&target_pem));
        assert!(read_pending_restore(&stage_dir).is_err());
        assert_eq!(
            fs::read(stage_dir.join(PENDING_MARKER_FILENAME)).expect("marker remains"),
            serde_json::to_vec(&marker).expect("original marker")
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
    drop(source_ca);
    source_db.close().await.expect("close source");
}

#[tokio::test]
async fn both_root_states_restore_on_an_independent_master_and_next_boot_is_noop() {
    for overlap in [false, true] {
        round_trip(overlap).await;
    }
}

async fn round_trip(overlap: bool) {
    let scratch = Scratch::new();
    let source_secret = scratch.0.join("old-secret");
    let (db, ca) = create(&scratch.0.join("source.db"), &source_secret, SOURCE_EPOCH).await;
    let previous = if overlap {
        Some(rotate(&ca).await)
    } else {
        None
    };
    let root = ca.root_cert_pem();
    let bundle = ca.ca_bundle_pem();
    let panel_public = ca.panel_public_key_hex();
    ca.revoke_serial("deadbeef").await.expect("revoke");
    let original = ca_store::Entity::find_by_id(1)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    let service = BackupService::new(
        db.clone(),
        source_secret,
        scratch.0.join("source-stage"),
        Schema::new(Migrator),
    );
    let (bytes, manifest) = service
        .export_bytes(PASS)
        .await
        .expect("current portable archive");
    assert_eq!(manifest.format, 2);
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
        .expect("verified stage");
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
    assert_ne!(new_epoch, SOURCE_EPOCH);
    assert_eq!(restored.retiring_root_pem(), previous);
    assert_eq!(restored.ca_bundle_pem(), bundle);
    assert_eq!(restored.panel_public_key_hex(), panel_public);
    assert!(restored.is_revoked("deadbeef"));
    let row = ca_store::Entity::find_by_id(1)
        .one(&restored_db)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(row.ca_key_wrapped_hex, original.ca_key_wrapped_hex);
    assert_ne!(row.panel_key_wrapped_hex, original.panel_key_wrapped_hex);
    if overlap {
        assert_ne!(row.retiring_root_pem, original.retiring_root_pem);
    }
    verify_restored_issuer(&restored, &bundle).await;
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

async fn verify_restored_issuer(restored: &CaService, bundle: &str) {
    let (_, trusted) = restored
        .control_credentials("control.example")
        .expect("restored control issuer");
    assert_eq!(trusted, bundle);
    let key = relvo_crypto::ed25519::generate_keypair().unwrap();
    let issued = restored
        .issue_node_cert(
            Uuid::new_v4(),
            &[],
            &[],
            &relvo_crypto::ed25519::public_key_to_hex(&key.verifying_key()),
        )
        .await
        .unwrap();
    assert_eq!(issued.ca_bundle_pem, bundle);
}
