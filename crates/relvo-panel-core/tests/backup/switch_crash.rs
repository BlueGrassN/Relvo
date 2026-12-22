//! Abrupt process-exit matrix, against generated local SQLite files only.
//! The failpoint is a private Rust callback and is never an option on the
//! shipped binary. Exiting a separate test process avoids unwinding the pool.
use super::*;
use crate::backup::{
    BackupService, PENDING_MARKER_FILENAME, discard_staged_restore, read_pending_restore,
};
use crate::migration::{Migrator, Schema};
use crate::services::ca::CaService;
use crate::state::connect_sqlite;
use sea_orm_migration::MigratorTrait;
use std::path::PathBuf;
use uuid::Uuid;

const DIR_ENV: &str = "RELVO_TEST_SWITCH_FIXTURE";
const STOP_ENV: &str = "RELVO_TEST_SWITCH_STOP";
const PASS: &[u8] = b"local fixture passphrase";
const POINTS: &[&str] = &[
    "intent",
    "sql-commit",
    "staged-checkpoint",
    "backup-main",
    "backup-wal",
    "backup-journal",
    "rollback-and-incoming-synced",
    "ready",
    "detach-wal",
    "detach-shm",
    "detach-journal",
    "sidecars-synced",
    "renamed",
    "live-synced",
    "installed",
    "incoming-cleared",
    "staged-wal-cleared",
    "staged-shm-cleared",
    "staged-journal-cleared",
    "stage-cleared",
    "ca-cleared",
    "cleanup-synced",
    "marker-cleared",
];

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("relvo-switch-test-{}", Uuid::new_v4()));
        fs::create_dir(&path).expect("fresh private fixture directory");
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("clean only generated local fixture");
    }
}

async fn open(path: &Path) -> DatabaseConnection {
    connect_sqlite(&format!("sqlite://{}", path.display()))
        .await
        .expect("open fixture")
}
async fn execute(db: &DatabaseConnection, sql: &str) {
    db.execute_raw(Statement::from_string(DbBackend::Sqlite, sql))
        .await
        .expect("fixture SQL");
}
async fn scalar(db: &DatabaseConnection, sql: &str) -> String {
    db.query_one_raw(Statement::from_string(DbBackend::Sqlite, sql))
        .await
        .expect("fixture query")
        .expect("row")
        .try_get_by_index(0)
        .expect("text")
}

/// One real encrypted export/stage, then copy only our quiescent fixture
/// files for each crash case. The previous live DB has a row that exists
/// exclusively in its WAL; the new DB deliberately uses the same table.
async fn template(root: &Path) {
    let db = open(&root.join("source.db")).await;
    Migrator::up(&db, None).await.expect("migrate");
    execute(&db, "INSERT INTO system_meta (id, cluster_epoch, updated_at) VALUES (1, 'snapshot', CURRENT_TIMESTAMP)").await;
    execute(&db, "CREATE TABLE probe (value TEXT NOT NULL)").await;
    execute(&db, "INSERT INTO probe VALUES ('restored')").await;
    let secret = root.join("secret");
    let staging = root.join("staging");
    CaService::load_or_create(db.clone(), &secret, "snapshot")
        .await
        .expect("fixture CA");
    let svc = BackupService::new(db.clone(), secret, staging, Schema::new(Migrator));
    let (bytes, _) = svc.export_bytes(PASS).await.expect("fixture export");
    svc.stage_restore(&bytes, PASS)
        .await
        .expect("fixture stage");
    drop(svc);
    db.close().await.expect("source close");

    let working = root.join("wal-source.db");
    let old = open(&working).await;
    execute(&old, "CREATE TABLE probe (value TEXT NOT NULL)").await;
    execute(&old, "INSERT INTO probe VALUES ('old-main')").await;
    checkpoint_fully(&old).await.expect("old base checkpoint");
    execute(&old, "UPDATE probe SET value='old-wal-commit'").await;
    let live = root.join("live.db");
    for suffix in ["", "-wal", "-shm"] {
        fs::copy(suffixed(&working, suffix), suffixed(&live, suffix))
            .expect("copy frozen WAL snapshot");
    }
    assert!(fs::metadata(suffixed(&live, "-wal")).expect("wal").len() > 32);
    // SQLite PERSIST may leave an empty, non-hot rollback journal behind.
    fs::write(suffixed(&live, "-journal"), []).expect("empty sidecar");
    old.close().await.expect("close source after copying");
    let main_only = root.join("without-wal.db");
    fs::copy(&live, &main_only).expect("copy main alone");
    let main_only = open(&main_only).await;
    assert_eq!(
        scalar(&main_only, "SELECT value FROM probe").await,
        "old-main"
    );
    main_only.close().await.expect("close main alone");
}

fn clone_fixture(source: &Path, case: &Path) {
    fs::create_dir(case).expect("new case");
    for sub in ["staging", "secret"] {
        fs::create_dir(case.join(sub)).expect("subdirectory");
        for e in fs::read_dir(source.join(sub)).expect("fixture files") {
            let e = e.expect("fixture entry");
            if e.file_type().expect("type").is_file() {
                fs::copy(e.path(), case.join(sub).join(e.file_name())).expect("copy fixture");
            }
        }
    }
    for suffix in ["", "-wal", "-shm", "-journal"] {
        fs::copy(
            suffixed(&source.join("live.db"), suffix),
            suffixed(&case.join("live.db"), suffix),
        )
        .expect("old SQLite set");
    }
}

#[test]
fn abrupt_stop_worker() {
    let Some(dir) = std::env::var_os(DIR_ENV) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let stop = std::env::var(STOP_ENV).expect("test-only stop point");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("child runtime");
    let _result = rt.block_on(activate(
        &dir.join("staging"),
        &dir.join("live.db"),
        &dir.join("secret"),
        &Schema::new(Migrator),
        &mut |p| {
            if p == stop {
                std::process::exit(73);
            }
            Ok(())
        },
    ));
    panic!("child did not reach requested point: {stop}");
}

fn interrupt(case: &Path, stop: &str) {
    let out = std::process::Command::new(std::env::current_exe().expect("unit test executable"))
        .args([
            "--exact",
            "backup::activate::tests::abrupt_stop_worker",
            "--nocapture",
        ])
        .env(DIR_ENV, case)
        .env(STOP_ENV, stop)
        .output()
        .expect("run isolated child");
    assert_eq!(
        out.status.code(),
        Some(73),
        "stop {stop}: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn assert_switch_owns_target(dir: &Path, secret: &Path, other: &Path) {
    assert!(
        discard_staged_restore(dir).is_err(),
        "unfinished switch owns the marker"
    );
    assert!(
        activate_pending_restore(dir, other, secret, &Schema::new(Migrator))
            .await
            .is_err()
    );
    assert!(!other.exists(), "wrong target must not be created");
}

#[tokio::test]
async fn recovers_each_abrupt_exit_with_wal_and_second_boot() {
    let scratch = Scratch::new();
    template(&scratch.0).await;
    for &stop in POINTS {
        let case = scratch.0.join(stop);
        clone_fixture(&scratch.0, &case);
        let dir = case.join("staging");
        let live = case.join("live.db");
        let secret = case.join("secret");
        let marker = read_pending_restore(&dir)
            .expect("read v2 marker")
            .expect("pending");
        interrupt(&case, stop);
        let intent = Switch::load(&dir)
            .expect("journal readable")
            .expect("intent persisted");
        let epoch = format!("epoch-{}", intent.id);
        let bak = suffixed(&live, &format!(".bak-{}", intent.id.simple()));
        if stop != "marker-cleared" {
            assert!(
                dir.join(PENDING_MARKER_FILENAME).is_file(),
                "{stop}: never acknowledge early"
            );
        }
        if matches!(stop, "ready" | "detach-wal") {
            assert_switch_owns_target(&dir, &secret, &case.join("other.db")).await;
        }
        let outcome = activate_pending_restore(&dir, &live, &secret, &Schema::new(Migrator))
            .await
            .unwrap_or_else(|e| panic!("restart after {stop}: {e:?}"));
        match stop {
            "marker-cleared" => assert_eq!(outcome, ActivationOutcome::None),
            "installed"
            | "incoming-cleared"
            | "staged-wal-cleared"
            | "staged-shm-cleared"
            | "staged-journal-cleared"
            | "stage-cleared"
            | "ca-cleared"
            | "cleanup-synced" => assert_eq!(outcome, ActivationOutcome::AlreadySwapped),
            _ => assert_eq!(
                outcome,
                ActivationOutcome::Swapped {
                    new_epoch: epoch.clone()
                }
            ),
        }
        assert!(!dir.join(PENDING_MARKER_FILENAME).exists());
        assert!(!marker.staged_db_path(&dir).exists() && !marker.staged_ca_path(&dir).exists());
        assert!(!suffixed(&live, &format!(".restore-incoming-{}", intent.id.simple())).exists());
        for suffix in ["-wal", "-shm", "-journal"] {
            assert!(!suffixed(&live, suffix).exists());
        }
        let old = open(&bak).await;
        assert_eq!(
            scalar(&old, "SELECT value FROM probe").await,
            "old-wal-commit",
            "{stop}: rollback retained WAL-only commit"
        );
        old.close().await.expect("rollback close");
        for _ in 0..2 {
            let db = open(&live).await;
            assert_eq!(
                scalar(&db, "SELECT value FROM probe").await,
                "restored",
                "{stop}"
            );
            assert_eq!(
                scalar(&db, "SELECT cluster_epoch FROM system_meta").await,
                epoch
            );
            assert_eq!(
                scalar(&db, "SELECT cluster_epoch FROM ca_store").await,
                epoch
            );
            assert_eq!(scalar(&db, "PRAGMA integrity_check").await, "ok");
            db.close().await.expect("live close");
            assert_eq!(
                activate_pending_restore(&dir, &live, &secret, &Schema::new(Migrator))
                    .await
                    .expect("next boot"),
                ActivationOutcome::None
            );
        }
    }
}

#[tokio::test]
async fn boot_rejects_stale_marker_and_receipt_without_changing_the_database() {
    use serde_json::{Value, json};
    let scratch = Scratch::new();
    template(&scratch.0).await;
    let dir = scratch.0.join("staging");
    let live = scratch.0.join("live.db");
    let secret = scratch.0.join("secret");
    let schema = Schema::new(Migrator);
    let marker_path = dir.join(PENDING_MARKER_FILENAME);
    let marker = fs::read(&marker_path).expect("pending marker");
    let mut stale: Value = serde_json::from_slice(&marker).expect("parse marker");
    stale["old_db_name"] = json!("old.db");
    fs::write(&marker_path, stale.to_string()).expect("alter fixture marker");
    assert!(
        activate_pending_restore(&dir, &live, &secret, &schema)
            .await
            .is_err()
    );
    let receipt = journal::journal_path(&dir);
    assert!(!receipt.exists());
    fs::write(&marker_path, marker).expect("put back current marker");
    activate_pending_restore(&dir, &live, &secret, &schema)
        .await
        .expect("install");
    assert!(!marker_path.exists());
    let original = fs::read(&receipt).expect("receipt");
    let image = Image::of(&live).expect("installed database");
    for (pointer, key, value) in [
        ("/marker", "format", json!(1)),
        ("/marker", "staged_ca_file", json!("../other.bin")),
        ("/marker", "old_db_name", json!("old.db")),
        ("/phase/Installed", "old_hash", json!(0)),
        ("", "old_target", json!("old.db")),
    ] {
        let mut stale: Value = serde_json::from_slice(&original).expect("parse receipt");
        stale.pointer_mut(pointer).expect("receipt field")[key] = value;
        let bytes = serde_json::to_vec(&stale).expect("serialize fixture");
        fs::write(&receipt, &bytes).expect("alter fixture receipt");
        assert!(
            activate_pending_restore(&dir, &live, &secret, &schema)
                .await
                .is_err()
        );
        assert_eq!(fs::read(&receipt).expect("receipt retained"), bytes);
        assert!(!marker_path.exists());
        image.verify(&live).expect("installed database unchanged");
    }
    fs::write(&receipt, original).expect("put back current receipt");
    assert_eq!(
        activate_pending_restore(&dir, &live, &secret, &schema)
            .await
            .expect("restart"),
        ActivationOutcome::None
    );
}

#[tokio::test]
async fn installed_receipt_requires_exact_live_image_even_after_stage_cleanup() {
    let scratch = Scratch::new();
    template(&scratch.0).await;
    let case = scratch.0.join("receipt");
    clone_fixture(&scratch.0, &case);
    interrupt(&case, "stage-cleared");
    let dir = case.join("staging");
    let live = case.join("live.db");
    // Model a changed file by substituting another generated database,
    // without modifying the only good installed inode.
    fs::rename(&live, case.join("keep-installed.db")).expect("save installed inode");
    fs::copy(scratch.0.join("without-wal.db"), &live).expect("different known fixture");
    for _ in 0..2 {
        assert!(
            activate_pending_restore(&dir, &live, &case.join("secret"), &Schema::new(Migrator))
                .await
                .is_err()
        );
        assert!(dir.join(PENDING_MARKER_FILENAME).is_file());
        assert!(
            discard_staged_restore(&dir).is_err(),
            "cannot clear an unverified receipt"
        );
    }
    fs::rename(case.join("keep-installed.db"), &live).expect("put back expected image");
    assert_eq!(
        activate_pending_restore(&dir, &live, &case.join("secret"), &Schema::new(Migrator))
            .await
            .expect("recover"),
        ActivationOutcome::AlreadySwapped
    );
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_lexical_parent_symlink_final_symlink_and_inode_aliases_before_intent() {
    use std::os::unix::fs::symlink;
    let scratch = Scratch::new();
    template(&scratch.0).await;
    let case = scratch.0.join("overlap");
    clone_fixture(&scratch.0, &case);
    let dir = case.join("staging");
    let secret = case.join("secret");
    let marker = read_pending_restore(&dir)
        .expect("marker")
        .expect("pending");
    let staged = marker.staged_db_path(&dir);
    let ca = marker.staged_ca_path(&dir);
    let before = fs::read(&staged).expect("staged before");
    fs::create_dir(dir.join("child")).expect("real directory");
    symlink(&dir, case.join("dir-alias")).expect("directory alias");
    symlink(&staged, case.join("leaf-alias")).expect("final component symlink");
    fs::hard_link(&staged, case.join("hard-alias")).expect("different directory entry, same inode");
    fs::hard_link(&ca, suffixed(&case.join("colliding.db"), "-wal"))
        .expect("old sidecar aliases staged CA");
    for wrong in [
        staged.clone(),
        dir.join("child/..").join(&marker.staged_db_file),
        case.join("dir-alias").join(&marker.staged_db_file),
        case.join("leaf-alias"),
        case.join("hard-alias"),
        case.join("colliding.db"),
        ca,
        journal::journal_path(&dir),
        dir.join(PENDING_MARKER_FILENAME),
        secret.join(crate::services::ca::storage::MASTER_KEY_FILENAME),
    ] {
        assert!(
            activate_pending_restore(&dir, &wrong, &secret, &Schema::new(Migrator))
                .await
                .is_err(),
            "reject {wrong:?}"
        );
        assert!(dir.join(PENDING_MARKER_FILENAME).is_file());
        assert!(
            Switch::load(&dir).expect("journal").is_none(),
            "must fail before SQL intent"
        );
        assert_eq!(fs::read(&staged).expect("staged preserved"), before);
    }
    // A normal sibling in the same directory is NOT an overlap.
    let distinct = dir.join("different.db");
    assert!(matches!(
        activate_pending_restore(&dir, &distinct, &secret, &Schema::new(Migrator))
            .await
            .expect("distinct path"),
        ActivationOutcome::Swapped { .. }
    ));
    assert!(distinct.is_file());
}

#[test]
fn cold_target_syncs_each_new_directory_entry_bottom_up_and_retries_sync_errors() {
    let scratch = Scratch::new();
    let durable = scratch.0.join("stage");
    fs::create_dir(&durable).expect("already durable staging");
    let live = scratch.0.join("new/nested/leaf/panel.db");
    assert!(!scratch.0.join("new").exists());
    let mut seen = vec![];
    let failed = files::resolve_target(&live, &durable, |parent| {
        sync_dir(parent)?;
        seen.push(parent.to_owned());
        if seen.len() == 2 {
            Err(internal("injected parent fsync error"))
        } else {
            Ok(())
        }
    });
    assert!(failed.is_err());
    assert!(
        !live.exists(),
        "no empty database or premature marker clearing"
    );
    let root = scratch.0.canonicalize().expect("root");
    let expected = [
        root.join("new/nested/leaf"),
        root.join("new/nested"),
        root.join("new"),
        root.clone(),
    ];
    assert_eq!(seen, expected[..2]);
    seen.clear();
    let fixed = files::resolve_target(&live, &durable, |parent| {
        sync_dir(parent)?;
        seen.push(parent.to_owned());
        Ok(())
    })
    .expect("retry already created but possibly unsynced entries");
    assert_eq!(seen, expected);
    assert_eq!(fixed, root.join("new/nested/leaf/panel.db"));
}

#[tokio::test]
async fn prepares_and_installs_the_literal_staging_filename_not_a_reparsed_url() {
    let scratch = Scratch::new();
    template(&scratch.0).await;
    // Include both a valid percent-escape and a literal query delimiter.
    let case = scratch.0.join("host%20backup?tag=local");
    clone_fixture(&scratch.0, &case);
    let live = case.join("live.db");
    let dir = case.join("staging");
    let outcome =
        activate_pending_restore(&dir, &live, &case.join("secret"), &Schema::new(Migrator))
            .await
            .expect("literal path switch");
    let ActivationOutcome::Swapped { new_epoch } = outcome else {
        panic!("must install a new generation");
    };
    let db = crate::backup::sqlite::open_existing(&live)
        .await
        .expect("open exact installed file");
    assert_eq!(scalar(&db, "SELECT value FROM probe").await, "restored");
    assert_eq!(
        scalar(&db, "SELECT cluster_epoch FROM system_meta").await,
        new_epoch
    );
    db.close().await.expect("closed installed database");
    assert!(!scratch.0.join("host backup").exists());
}
