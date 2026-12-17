//! Integration tests exercise the panel's startup restore helper
//! (`assemble::activate_pending_restore_if_any`) in a temporary directory.
//! They export a database and call `stage_restore` under
//! `<secret_dir>/backup-staging`, matching the production layout in
//! `assemble_with_schema`. The first activation swaps the staged database
//! into the live file. The second call has no effect. Corrupt staging
//! must fail without touching the live database.
#![allow(dead_code, clippy::too_many_lines)]

#[path = "../src/assemble.rs"]
mod panel_assemble;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use relvo_panel_core::backup::{
    ActivationOutcome, BackupService, PENDING_MARKER_FILENAME, read_pending_restore,
};
use relvo_panel_core::entity::{system_meta, workspace};
use relvo_panel_core::migration::{Migrator, Schema};
use relvo_panel_core::services::ca::CaService;
use relvo_panel_core::state::connect_sqlite;
use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, Set};
use sea_orm_migration::MigratorTrait as _;
use uuid::Uuid;

const PASS: &[u8] = b"correct horse battery staple passphrase";
const SOURCE_EPOCH: &str = "epoch-source-1";
const LIVE_EPOCH: &str = "epoch-live-1";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("relvo-{tag}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

async fn migrated_db(
    path: &Path,
    secret_dir: &Path,
    epoch: &str,
    ws_name: &str,
) -> (DatabaseConnection, Uuid, Arc<CaService>) {
    let db = connect_sqlite(&format!("sqlite://{}", path.display()))
        .await
        .expect("connect");
    Migrator::up(&db, None).await.expect("migrate");
    system_meta::ActiveModel {
        id: Set(1),
        cluster_epoch: Set(epoch.to_owned()),
        updated_at: Set(chrono::Utc::now()),
    }
    .insert(&db)
    .await
    .expect("seed system_meta");
    let ws_id = Uuid::new_v4();
    workspace::ActiveModel {
        id: Set(ws_id),
        kind: Set("personal".to_owned()),
        name: Set(ws_name.to_owned()),
        status: Set("active".to_owned()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(&db)
    .await
    .expect("seed workspace");
    let ca = CaService::load_or_create(db.clone(), secret_dir, epoch)
        .await
        .expect("ca load");
    (db, ws_id, ca)
}

async fn workspace_name(db: &DatabaseConnection, id: Uuid) -> Option<String> {
    workspace::Entity::find_by_id(id)
        .one(db)
        .await
        .expect("workspace query")
        .map(|row| row.name)
}

async fn system_epoch(db: &DatabaseConnection) -> String {
    system_meta::Entity::find_by_id(1)
        .one(db)
        .await
        .expect("meta query")
        .expect("meta row")
        .cluster_epoch
}

struct StagedFixture {
    dir: PathBuf,
    live_db: PathBuf,
    live_url: String,
    secret_target: PathBuf,
    staging_target: PathBuf,
    staged_db_path: PathBuf,
    staged_ca_path: PathBuf,
    seed_ws: Uuid,
    live_ws: Uuid,
    source_panel_hex: String,
    source_cert_pem: String,
}

/// Seed (source host) -> export bytes -> target live DB (distinct
/// epoch/workspace/CA master) -> `stage_restore` with the target
/// service wired exactly like production
/// (`secret_dir/backup-staging`). Both connections are closed
/// before returning, mirroring a stopped panel at boot time.
async fn staged_fixture() -> StagedFixture {
    let dir = temp_dir("restore-activation");
    let secret_source = dir.join("secret-source");
    let (source_db, seed_ws, source_ca) = migrated_db(
        &dir.join("source.db"),
        &secret_source,
        SOURCE_EPOCH,
        "Seed WS",
    )
    .await;
    let source_svc = BackupService::new(
        source_db.clone(),
        secret_source.clone(),
        dir.join("staging-source"),
        Schema::new(Migrator),
    );
    let (bytes, _) = source_svc.export_bytes(PASS).await.expect("export");
    let source_panel_hex = source_ca.panel_public_key_hex();
    let source_cert_pem = source_ca.root_cert_pem();
    source_db.close().await.expect("close source db");

    let secret_target = dir.join("secrets");
    let live_db = dir.join("panel.db");
    let (live_conn, live_ws, _live_ca) =
        migrated_db(&live_db, &secret_target, LIVE_EPOCH, "Live WS").await;
    let staging_target = secret_target.join(panel_assemble::BACKUP_STAGING_DIR_NAME);
    let target_svc = BackupService::new(
        live_conn.clone(),
        secret_target.clone(),
        staging_target.clone(),
        Schema::new(Migrator),
    );
    let stage = target_svc
        .stage_restore(&bytes, PASS)
        .await
        .expect("stage restore");
    live_conn.close().await.expect("close live db");
    StagedFixture {
        live_url: format!("sqlite://{}?mode=rwc", live_db.display()),
        dir,
        live_db,
        secret_target,
        staging_target,
        staged_db_path: stage.staged_db_path,
        staged_ca_path: stage.staged_ca_path,
        seed_ws,
        live_ws,
        source_panel_hex,
        source_cert_pem,
    }
}

async fn reopen(url: &str) -> DatabaseConnection {
    connect_sqlite(url).await.expect("reopen db")
}

#[tokio::test]
async fn boot_activation_replaces_live_db_and_second_call_is_noop() {
    let fx = staged_fixture().await;
    // Stage wrote the marker where production activation reads it,
    // and the live DB still holds the pre-restore state.
    let marker = read_pending_restore(&fx.staging_target)
        .expect("marker")
        .expect("pending marker");
    assert_eq!(marker.staged_db_path(&fx.staging_target), fx.staged_db_path);
    assert!(fx.staged_db_path.is_file() && fx.staged_ca_path.is_file());
    {
        let live = reopen(&fx.live_url).await;
        assert_eq!(system_epoch(&live).await, LIVE_EPOCH);
        assert_eq!(
            workspace_name(&live, fx.live_ws).await.as_deref(),
            Some("Live WS")
        );
        live.close().await.expect("close live");
    }

    let outcome = panel_assemble::activate_pending_restore_if_any(
        &fx.live_url,
        &fx.secret_target,
        &Schema::new(Migrator),
    )
    .await
    .expect("boot activation");
    let new_epoch = match outcome {
        ActivationOutcome::Swapped { new_epoch } => new_epoch,
        other => panic!("expected Swapped, got {other:?}"),
    };
    assert!(new_epoch.starts_with("epoch-"));
    assert_ne!(new_epoch, SOURCE_EPOCH);
    assert_ne!(new_epoch, LIVE_EPOCH);
    assert!(
        read_pending_restore(&fx.staging_target)
            .expect("marker")
            .is_none()
    );
    assert!(!fx.staged_db_path.exists() && !fx.staged_ca_path.exists());

    // Live DB replaced by the restore set; CA secret material
    // recovered (same panel key + root cert, master key on disk).
    let live = reopen(&fx.live_url).await;
    assert_eq!(system_epoch(&live).await, new_epoch);
    assert_eq!(
        workspace_name(&live, fx.seed_ws).await.as_deref(),
        Some("Seed WS")
    );
    assert_eq!(workspace_name(&live, fx.live_ws).await, None);
    let ca = CaService::load_or_create(live.clone(), &fx.secret_target, "")
        .await
        .expect("ca reload after activation");
    assert_eq!(ca.panel_public_key_hex(), fx.source_panel_hex);
    assert_eq!(ca.root_cert_pem(), fx.source_cert_pem);
    assert!(fx.secret_target.join("ca_master.key").is_file());
    live.close().await.expect("close activated live db");

    // Second boot: no marker, no-op, live DB unchanged.
    let outcome = panel_assemble::activate_pending_restore_if_any(
        &fx.live_url,
        &fx.secret_target,
        &Schema::new(Migrator),
    )
    .await
    .expect("second activation call");
    assert_eq!(outcome, ActivationOutcome::None);
    let live = reopen(&fx.live_url).await;
    assert_eq!(system_epoch(&live).await, new_epoch);
    live.close().await.expect("close live db");
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[tokio::test]
async fn boot_activation_without_marker_is_noop() {
    let dir = temp_dir("restore-no-pending");
    let secret_dir = dir.join("secrets");
    let live_db = dir.join("panel.db");
    let (conn, ws_id, _ca) = migrated_db(&live_db, &secret_dir, LIVE_EPOCH, "Live WS").await;
    conn.close().await.expect("close live db");
    let url = format!("sqlite://{}?mode=rwc", live_db.display());
    let outcome =
        panel_assemble::activate_pending_restore_if_any(&url, &secret_dir, &Schema::new(Migrator))
            .await
            .expect("no-marker activation");
    assert_eq!(outcome, ActivationOutcome::None);
    let live = reopen(&url).await;
    assert_eq!(system_epoch(&live).await, LIVE_EPOCH);
    assert_eq!(
        workspace_name(&live, ws_id).await.as_deref(),
        Some("Live WS")
    );
    live.close().await.expect("close live db");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn staged_database_with_complete_history_but_missing_table_is_not_installed() {
    use sea_orm::ConnectionTrait;

    let fx = staged_fixture().await;
    let live = std::fs::read(&fx.live_db).unwrap();
    let staged = reopen(&format!("sqlite://{}", fx.staged_db_path.display())).await;
    staged
        .execute_unprepared("DROP TABLE agent_control")
        .await
        .unwrap();
    staged.close().await.unwrap();

    let before = std::fs::read(&fx.staged_db_path).unwrap();
    let err = panel_assemble::activate_pending_restore_if_any(
        &fx.live_url,
        &fx.secret_target,
        &Schema::new(Migrator),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("BAD_REQUEST"));
    let marker = read_pending_restore(&fx.staging_target).unwrap().unwrap();
    let mismatch = marker
        .verify_staged_schema(&fx.staging_target, &Schema::new(Migrator))
        .await
        .unwrap_err();
    assert!(mismatch.message.contains("schema does not match"));
    assert!(read_pending_restore(&fx.staging_target).unwrap().is_some());
    assert_eq!(std::fs::read(&fx.live_db).unwrap(), live);
    assert_eq!(std::fs::read(&fx.staged_db_path).unwrap(), before);
    std::fs::remove_dir_all(&fx.dir).unwrap();
}

#[tokio::test]
async fn corrupt_staging_fails_closed_and_leaves_live_untouched() {
    let fx = staged_fixture().await;
    let live_bytes_before = std::fs::read(&fx.live_db).expect("read live db");
    std::fs::write(&fx.staged_db_path, b"garbage, not a sqlite database")
        .expect("corrupt staged db");
    let err = panel_assemble::activate_pending_restore_if_any(
        &fx.live_url,
        &fx.secret_target,
        &Schema::new(Migrator),
    )
    .await
    .expect_err("corrupt staging must fail closed");
    // Category-only failure: no filesystem paths leak into it.
    let rendered = err.to_string();
    assert!(
        !rendered.contains(&fx.dir.display().to_string()),
        "{rendered}"
    );
    // Marker retained for operator repair; live file byte-identical.
    assert!(
        read_pending_restore(&fx.staging_target)
            .expect("marker")
            .is_some()
    );
    assert_eq!(
        std::fs::read(&fx.live_db).expect("read live db"),
        live_bytes_before
    );
    let live = reopen(&fx.live_url).await;
    assert_eq!(system_epoch(&live).await, LIVE_EPOCH);
    assert_eq!(
        workspace_name(&live, fx.live_ws).await.as_deref(),
        Some("Live WS")
    );
    live.close().await.expect("close live db");
    let _ = std::fs::remove_dir_all(&fx.dir);
}

#[tokio::test]
async fn boot_activation_marker_directory_fails_closed() {
    // A directory at the marker path is a corrupt marker shape:
    // `read_pending_restore` reports `None` for non-files, so the
    // helper must still refuse to boot over the old database.
    let dir = temp_dir("restore-marker-dir");
    let secret_dir = dir.join("secrets");
    let live_db = dir.join("panel.db");
    let (conn, ws_id, _ca) = migrated_db(&live_db, &secret_dir, LIVE_EPOCH, "Live WS").await;
    conn.close().await.expect("close live db");
    let staging_dir = secret_dir.join(panel_assemble::BACKUP_STAGING_DIR_NAME);
    let marker_dir = staging_dir.join(PENDING_MARKER_FILENAME);
    std::fs::create_dir_all(&marker_dir).expect("mkdir marker dir");
    let url = format!("sqlite://{}?mode=rwc", live_db.display());
    let err =
        panel_assemble::activate_pending_restore_if_any(&url, &secret_dir, &Schema::new(Migrator))
            .await
            .expect_err("marker directory must fail closed");
    assert!(
        !err.to_string().contains(&dir.display().to_string()),
        "{err}"
    );
    assert!(marker_dir.is_dir());
    let live = reopen(&url).await;
    assert_eq!(system_epoch(&live).await, LIVE_EPOCH);
    assert_eq!(
        workspace_name(&live, ws_id).await.as_deref(),
        Some("Live WS")
    );
    live.close().await.expect("close live db");
    let _ = std::fs::remove_dir_all(&dir);
}
