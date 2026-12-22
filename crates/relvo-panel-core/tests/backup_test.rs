//! Integration tests for encrypted export, staged restore +
//! activation epoch bump, tamper rejection, pusher shapes (pure +
//! loopback capture), scheduler ticks/pruning. No external network.

use hmac::{Hmac, KeyInit, Mac};
use relvo_crypto::Zeroizing;
use relvo_panel_core::backup::scheduler::{BackupScheduler, SchedulerConfig};
use relvo_panel_core::backup::{
    ActivationOutcome, BackupService, MAX_BUNDLE_BYTES, PENDING_MARKER_FILENAME, STAGED_CA_PREFIX,
    STAGED_DB_PREFIX, activate_pending_restore, clear_pending_restore, discard_staged_restore,
    prepare_activation, read_pending_restore,
};
use relvo_panel_core::backup::{s3, tg, webdav};
use relvo_panel_core::entity::{system_meta, workspace};
use relvo_panel_core::error::ErrorCode;
use relvo_panel_core::migration::{Migrator, Schema};
use relvo_panel_core::services::ca::CaService;
use relvo_panel_core::state::connect_sqlite;
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, Set, Statement,
};
use sea_orm_migration::MigratorTrait;
use sha2::Sha256;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

const PASS: &[u8] = b"correct horse battery staple passphrase";
const EPOCH: &str = "epoch-backup-1";

struct Fixture {
    dir: PathBuf,
    db: DatabaseConnection,
    #[allow(dead_code)]
    secret_dir: PathBuf,
    staging_dir: PathBuf,
    svc: Arc<BackupService>,
    ca: Arc<CaService>,
    workspace_id: Uuid,
}
async fn fixture(steps: Option<u32>) -> Fixture {
    let dir = std::env::temp_dir().join(format!("relvo-backup-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("panel.db");
    let db = connect_sqlite(&format!("sqlite://{}", db_path.display()))
        .await
        .expect("connect");
    Migrator::up(&db, steps).await.expect("migrate");
    system_meta::ActiveModel {
        id: Set(1),
        cluster_epoch: Set(EPOCH.to_owned()),
        updated_at: Set(chrono::Utc::now()),
    }
    .insert(&db)
    .await
    .expect("seed system_meta");
    let workspace_id = Uuid::new_v4();
    workspace::ActiveModel {
        id: Set(workspace_id),
        kind: Set("personal".to_owned()),
        name: Set("Backup WS".to_owned()),
        status: Set("active".to_owned()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(&db)
    .await
    .expect("seed workspace");
    let secret_dir = dir.join("secret");
    let ca = CaService::load_or_create(db.clone(), &secret_dir, EPOCH)
        .await
        .expect("ca load");
    let staging_dir = dir.join("staging");
    let svc = Arc::new(BackupService::new(
        db.clone(),
        secret_dir.clone(),
        staging_dir.clone(),
        Schema::new(Migrator),
    ));
    Fixture {
        dir,
        db,
        secret_dir,
        staging_dir,
        svc,
        ca,
        workspace_id,
    }
}
async fn workspace_name(db: &DatabaseConnection, id: Uuid) -> String {
    workspace::Entity::find_by_id(id)
        .one(db)
        .await
        .expect("workspace query")
        .expect("workspace row")
        .name
}
async fn system_epoch(db: &DatabaseConnection) -> String {
    system_meta::Entity::find_by_id(1)
        .one(db)
        .await
        .expect("meta query")
        .expect("meta row")
        .cluster_epoch
}
#[cfg(unix)]
fn mode_0600(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
        == 0o600
}
#[cfg(not(unix))]
fn mode_0600(_path: &Path) -> bool {
    true
}
fn staged_leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(std::result::Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(STAGED_DB_PREFIX) || n.starts_with(STAGED_CA_PREFIX))
                .collect()
        })
        .unwrap_or_default()
}
fn temp_leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(std::result::Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| {
                    n.starts_with("export-") || n.starts_with("verify-") || n.starts_with(".tmp-")
                })
                .collect()
        })
        .unwrap_or_default()
}
async fn open_db(path: &Path) -> DatabaseConnection {
    connect_sqlite(&format!("sqlite://{}", path.display()))
        .await
        .expect("open staged db")
}

#[tokio::test]
async fn backup_roundtrip_stage_activate_on_copy() {
    let fx = fixture(None).await;
    let backup_path = fx.dir.join("backup.rvbk");
    let report = fx.svc.export_to(PASS, &backup_path).await.expect("export");
    assert_eq!(report.manifest.cluster_epoch, EPOCH);
    assert_eq!(report.manifest.system_meta_epoch.as_deref(), Some(EPOCH));
    assert!(mode_0600(&backup_path), "backup file must be 0600");
    // Mutate live state after the backup.
    let row = workspace::Entity::find_by_id(fx.workspace_id)
        .one(&fx.db)
        .await
        .expect("query")
        .expect("row");
    let mut model: workspace::ActiveModel = row.into();
    model.name = Set("Mutated WS".to_owned());
    model.update(&fx.db).await.expect("mutate workspace");
    let mut meta: system_meta::ActiveModel = system_meta::Entity::find_by_id(1)
        .one(&fx.db)
        .await
        .expect("query")
        .expect("row")
        .into();
    meta.cluster_epoch = Set("epoch-mutated".to_owned());
    meta.update(&fx.db).await.expect("mutate meta");
    // Stage on the *target* host service (fresh secret dir/master):
    // staging re-wraps CA keys under that host's master key.
    let bytes = std::fs::read(&backup_path).expect("read backup");
    let target_secret = fx.dir.join("secret-target");
    let target_staging = fx.dir.join("staging-target");
    let target_svc = BackupService::new(
        fx.db.clone(),
        target_secret.clone(),
        target_staging.clone(),
        Schema::new(Migrator),
    );
    let stage = target_svc
        .stage_restore(&bytes, PASS)
        .await
        .expect("stage restore");
    assert!(mode_0600(&stage.staged_db_path) && mode_0600(&stage.staged_ca_path));
    let marker = read_pending_restore(&target_staging)
        .expect("marker")
        .expect("pending marker");
    assert_eq!(marker.cluster_epoch_at_backup, EPOCH);
    assert_eq!(marker.staged_db_path(&target_staging), stage.staged_db_path);
    assert_eq!(workspace_name(&fx.db, fx.workspace_id).await, "Mutated WS");
    let staged_db = open_db(&stage.staged_db_path).await;
    assert_eq!(
        workspace_name(&staged_db, fx.workspace_id).await,
        "Backup WS"
    );
    assert_eq!(system_epoch(&staged_db).await, EPOCH);
    // Activate on a fresh target secret dir (different master key).
    let new_epoch = prepare_activation(
        &stage.staged_db_path,
        &stage.staged_ca_path,
        &target_secret,
        &Schema::new(Migrator),
    )
    .await
    .expect("activation");
    assert!(new_epoch.starts_with("epoch-") && new_epoch != EPOCH && new_epoch != "epoch-mutated");
    let conn = open_db(&stage.staged_db_path).await;
    assert_eq!(system_epoch(&conn).await, new_epoch);
    assert_eq!(workspace_name(&conn, fx.workspace_id).await, "Backup WS");
    let ca2 = CaService::load_or_create(conn, &target_secret, "")
        .await
        .expect("ca reload after activation");
    assert_eq!(ca2.cluster_epoch(), new_epoch);
    assert_eq!(ca2.panel_public_key_hex(), fx.ca.panel_public_key_hex());
    assert_eq!(ca2.root_cert_pem(), fx.ca.root_cert_pem());
    clear_pending_restore(&target_staging).expect("clear marker");
    assert!(
        read_pending_restore(&target_staging)
            .expect("marker")
            .is_none()
    );
}

#[tokio::test]
async fn backup_wrong_passphrase_leaves_no_staged_state() {
    let fx = fixture(None).await;
    let (bytes, _) = fx.svc.export_bytes(PASS).await.expect("export");
    let err = fx
        .svc
        .stage_restore(&bytes, b"definitely wrong passphrase")
        .await
        .expect_err("stage must fail");
    assert_eq!(err.code, ErrorCode::BadRequest);
    assert!(!err.message.contains("wrong passphrase"));
    assert!(!fx.staging_dir.join(PENDING_MARKER_FILENAME).exists());
    assert_eq!(staged_leftovers(&fx.staging_dir), Vec::<String>::new());
    let validated = fx
        .svc
        .validate_restore(&bytes, b"definitely wrong passphrase")
        .await;
    assert!(validated.is_err());
    assert_eq!(workspace_name(&fx.db, fx.workspace_id).await, "Backup WS");
    assert_eq!(system_epoch(&fx.db).await, EPOCH);
}

#[tokio::test]
async fn backup_tamper_corrupt_oversized_rejected() {
    let fx = fixture(None).await;
    let (bytes, _) = fx.svc.export_bytes(PASS).await.expect("export");
    let ok = fx
        .svc
        .validate_restore(&bytes, PASS)
        .await
        .expect("valid bundle validates");
    assert!(ok.ca_verified);
    let mut meta_tampered = bytes.clone();
    meta_tampered[8] ^= 0xFF; // inside cleartext metadata (AAD)
    assert!(fx.svc.validate_restore(&meta_tampered, PASS).await.is_err());
    let mut ct_tampered = bytes.clone();
    let last = ct_tampered.len() - 1;
    ct_tampered[last] ^= 0xFF;
    assert!(fx.svc.validate_restore(&ct_tampered, PASS).await.is_err());
    let truncated = &bytes[..bytes.len() / 2];
    assert!(fx.svc.validate_restore(truncated, PASS).await.is_err());
    let oversized = vec![0u8; MAX_BUNDLE_BYTES + 1];
    let err = fx
        .svc
        .validate_restore(&oversized, PASS)
        .await
        .expect_err("oversized must fail");
    assert_eq!(err.code, ErrorCode::BadRequest);
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
fn hmac_hex(key: &[u8], data: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize()
        .into_bytes()
        .iter()
        .fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

#[tokio::test]
async fn backup_pusher_request_construction() {
    assert_eq!(
        webdav::basic_auth_value("Aladdin", "open sesame"),
        "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
    );
    let dav = webdav::WebdavConfig::new("https://dav.example.com/backups", "user", "pass");
    let req = webdav::build_request(&dav, "my backup.rvbk", b"hello").expect("webdav request");
    assert_eq!(req.method(), reqwest::Method::PUT);
    assert_eq!(req.url().path(), "/backups/my%20backup.rvbk");
    assert_eq!(
        req.headers()
            .get("authorization")
            .expect("auth")
            .to_str()
            .expect("auth str"),
        "Basic dXNlcjpwYXNz"
    );
    let tgc = tg::TgConfig::new("123:TESTTOKEN", "42");
    let (ct, body) = tg::build_multipart_body("42", "b.rvbk", b"hello-payload");
    assert!(ct.starts_with("multipart/form-data; boundary="));
    assert!(find_bytes(&body, b"name=\"chat_id\"\r\n\r\n42\r\n"));
    assert!(find_bytes(&body, b"filename=\"b.rvbk\""));
    assert!(find_bytes(&body, b"hello-payload"));
    let req = tg::build_request(&tgc, "b.rvbk", b"hello").expect("tg request");
    assert_eq!(
        req.url().as_str(),
        "https://api.telegram.org/bot123:TESTTOKEN/sendDocument"
    );
    let oversized = vec![0u8; tg::MAX_TELEGRAM_BYTES + 1];
    assert!(tg::build_request(&tgc, "b.rvbk", &oversized).is_err());
    // S3 SigV4: exact canonical string + independent HMAC recompute.
    let mut cfg = s3::S3Config::new(
        "https://s3.example.com",
        "mybucket",
        "AKIDEXAMPLE",
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    );
    cfg.prefix = "backups".to_owned();
    let hash = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"; // sha256("hello")
    let amz_date = "20150830T123600Z";
    let canonical = format!(
        "PUT\n/backups/test.rvbk\n\nhost:mybucket.s3.example.com\nx-amz-content-sha256:{hash}\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\n{hash}"
    );
    assert_eq!(
        s3::canonical_request(
            "mybucket.s3.example.com",
            "/backups/test.rvbk",
            hash,
            amz_date
        ),
        canonical
    );
    let scope = "20150830/us-east-1/s3/aws4_request";
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        s3::sha256_hex(canonical.as_bytes())
    );
    let k_date = {
        let mut m = Hmac::<Sha256>::new_from_slice(b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
            .expect("hmac");
        m.update(b"20150830");
        m.finalize().into_bytes().to_vec()
    };
    let sign = |key: &[u8], data: &[u8]| {
        let mut m = Hmac::<Sha256>::new_from_slice(key).expect("hmac");
        m.update(data);
        m.finalize().into_bytes().to_vec()
    };
    let sig_key = sign(&sign(&sign(&k_date, b"us-east-1"), b"s3"), b"aws4_request");
    let signature = hmac_hex(&sig_key, sts.as_bytes());
    // Independent libcurl SigV4 PUT with these fixed example inputs.
    // In particular, CanonicalHeaders ends with LF before the separator.
    assert_eq!(
        signature,
        "6c038cd56b5ebbaaf46d68ef267effe2258be302f7f64843440dd44f0c323df7"
    );
    let expected = format!(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={signature}"
    );
    let req = s3::build_request(&cfg, "test.rvbk", b"hello", amz_date).expect("s3 request");
    assert_eq!(req.method(), reqwest::Method::PUT);
    assert_eq!(
        req.url().as_str(),
        "https://mybucket.s3.example.com/backups/test.rvbk"
    );
    assert_eq!(
        req.headers()
            .get("x-amz-content-sha256")
            .expect("hash")
            .to_str()
            .expect("hash str"),
        hash
    );
    assert_eq!(
        req.headers()
            .get("authorization")
            .expect("auth")
            .to_str()
            .expect("auth str"),
        expected
    );
}

#[allow(deprecated)]
fn ensure_crypto_provider() {
    // reqwest uses rustls-no-provider: the binary installs ring in
    // main; tests must do the same before building any Client.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

async fn capture_once() -> (u16, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = sock.read(&mut chunk).await.expect("read");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break;
                }
            }
        }
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await;
        String::from_utf8_lossy(&buf).into_owned()
    });
    (port, handle)
}

#[tokio::test]
async fn backup_pushers_loopback_capture() {
    ensure_crypto_provider();
    let (port, handle) = capture_once().await;
    let mut dav =
        webdav::WebdavConfig::new(format!("http://127.0.0.1:{port}/dav/"), "user", "pass");
    dav.allow_http = true;
    webdav::push_bytes(&dav, "b.rvbk", b"payload-123")
        .await
        .expect("webdav push");
    let captured = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("capture timeout")
        .expect("capture task");
    assert!(captured.contains("PUT /dav/b.rvbk"), "captured: {captured}");
    assert!(captured.contains("Basic dXNlcjpwYXNz"));
    assert!(captured.contains("payload-123"));
    let (port, handle) = capture_once().await;
    let mut tgc = tg::TgConfig::new("123:TESTTOKEN", "42");
    tgc.api_base = format!("http://127.0.0.1:{port}");
    tg::push_bytes(&tgc, "b.rvbk", b"tg-payload-9")
        .await
        .expect("tg push");
    let captured = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("capture timeout")
        .expect("capture task");
    assert!(
        captured.contains("POST /bot123:TESTTOKEN/sendDocument"),
        "captured: {captured}"
    );
    assert!(captured.contains("name=\"chat_id\""));
    assert!(captured.contains("filename=\"b.rvbk\""));
    assert!(captured.contains("tg-payload-9"));
}

#[tokio::test]
async fn backup_scheduler_run_once_prunes_and_ticks() {
    let fx = fixture(None).await;
    ensure_crypto_provider();
    let backup_dir = fx.dir.join("scheduled");
    std::fs::create_dir_all(&backup_dir).expect("backup dir");
    for old in ["relvo-backup-old1.rvbk", "relvo-backup-old2.rvbk"] {
        std::fs::write(backup_dir.join(old), b"x").expect("dummy");
    }
    std::fs::write(backup_dir.join("keep.txt"), b"x").expect("foreign file");
    let config = SchedulerConfig {
        interval: Duration::from_millis(50),
        run_on_start: true,
        keep_last: 1,
    };
    let scheduler = Arc::new(BackupScheduler::new(
        fx.svc.clone(),
        config,
        backup_dir.clone(),
        None,
        None,
        None,
    ));
    let report = scheduler.run_once(PASS).await.expect("run_once");
    assert!(report.backup_path.is_file());
    assert!(report.pushed.is_empty() && report.failed_sinks.is_empty());
    assert!(report.pruned_count >= 2);
    let remaining: Vec<String> = std::fs::read_dir(&backup_dir)
        .expect("read dir")
        .filter_map(std::result::Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rvbk"))
        })
        .collect();
    assert_eq!(remaining.len(), 1, "remaining: {remaining:?}");
    assert!(backup_dir.join("keep.txt").exists());
    let handle = scheduler.start(Zeroizing::new(PASS.to_vec()));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while scheduler.tick_count() < 2 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    handle.stop().await;
    assert!(
        scheduler.tick_count() >= 2,
        "ticks: {}",
        scheduler.tick_count()
    );
}

#[tokio::test]
async fn backup_incomplete_schema_is_rejected_without_migration() {
    let fx = fixture(Some(4)).await;
    let err = fx
        .svc
        .export_bytes(PASS)
        .await
        .expect_err("must not export an incomplete schema");
    assert_eq!(err.code, ErrorCode::BadRequest);
    assert!(err.message.contains("schema does not match"));
    assert_eq!(
        Migrator::get_applied_migrations(&fx.db)
            .await
            .unwrap()
            .len(),
        4
    );
    assert!(read_pending_restore(&fx.staging_dir).unwrap().is_none());
}

#[tokio::test]
async fn backup_stage_conflict_preserves_pending() {
    let fx = fixture(None).await;
    let (bytes_a, _) = fx.svc.export_bytes(PASS).await.expect("export a");
    let stage_a = fx.svc.stage_restore(&bytes_a, PASS).await.expect("stage a");
    let staged_bytes_a = std::fs::read(&stage_a.staged_db_path).expect("staged a bytes");
    let marker_a = read_pending_restore(&fx.staging_dir)
        .expect("marker")
        .expect("pending a");
    let err = fx
        .svc
        .stage_restore(&bytes_a, b"wrong passphrase x")
        .await
        .expect_err("stage b must conflict");
    assert_eq!(err.code, ErrorCode::Conflict);
    let err = fx
        .svc
        .stage_restore(&bytes_a, PASS)
        .await
        .expect_err("stage b must conflict");
    assert_eq!(err.code, ErrorCode::Conflict);
    let marker_now = read_pending_restore(&fx.staging_dir)
        .expect("marker")
        .expect("pending still a");
    assert_eq!(marker_now, marker_a);
    assert_eq!(
        std::fs::read(&stage_a.staged_db_path).expect("staged a bytes after"),
        staged_bytes_a
    );
    assert!(stage_a.staged_ca_path.is_file());
    discard_staged_restore(&fx.staging_dir).expect("discard a");
    assert!(
        read_pending_restore(&fx.staging_dir)
            .expect("marker")
            .is_none()
    );
    assert_eq!(staged_leftovers(&fx.staging_dir), Vec::<String>::new());
    fx.svc
        .stage_restore(&bytes_a, PASS)
        .await
        .expect("stage b after discard");
}

#[tokio::test]
async fn backup_aborted_export_leaves_no_plaintext_temp() {
    let fx = fixture(None).await;
    fx.db
        .execute_raw(Statement::from_string(
            DbBackend::Sqlite,
            "CREATE TABLE backup_big (data BLOB)",
        ))
        .await
        .expect("create blob table");
    fx.db
        .execute_raw(Statement::from_string(
            DbBackend::Sqlite,
            "INSERT INTO backup_big VALUES (zeroblob(4194304))",
        ))
        .await
        .expect("insert blob");
    for _ in 0..3 {
        let svc = fx.svc.clone();
        let handle = tokio::spawn(async move { svc.export_bytes(PASS).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        handle.abort();
        let _ = handle.await;
        assert!(
            temp_leftovers(&fx.staging_dir).is_empty(),
            "temps after abort: {:?}",
            temp_leftovers(&fx.staging_dir)
        );
    }
    fx.svc
        .export_bytes(PASS)
        .await
        .expect("export after aborts");
    assert_eq!(temp_leftovers(&fx.staging_dir), Vec::<String>::new());
}

#[tokio::test]
async fn backup_scheduler_run_on_start_false_waits_first_interval() {
    // Deterministic: an empty passphrase fails run_once before any
    // vacuum/Argon2 work, so a buggy immediate start would count
    // within milliseconds; correct behavior stays at 0 (false) or
    // exactly 1 (true) inside the first interval window.
    let fx = fixture(None).await;
    ensure_crypto_provider();
    let make = |run_on_start: bool, dir: &str| {
        Arc::new(BackupScheduler::new(
            fx.svc.clone(),
            SchedulerConfig {
                interval: Duration::from_millis(80),
                run_on_start,
                keep_last: 1,
            },
            fx.dir.join(dir),
            None,
            None,
            None,
        ))
    };
    let scheduler = make(false, "scheduled-false");
    let handle = scheduler.start(Zeroizing::new(Vec::new()));
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(scheduler.tick_count(), 0);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while scheduler.tick_count() < 1 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(scheduler.tick_count() >= 1);
    handle.stop().await;
    let scheduler = make(true, "scheduled-true");
    let handle = scheduler.start(Zeroizing::new(Vec::new()));
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(scheduler.tick_count(), 1);
    handle.stop().await;
}

#[tokio::test]
async fn backup_newer_schema_rejected() {
    let fx = fixture(None).await;
    fx.db
        .execute_raw(Statement::from_string(
            DbBackend::Sqlite,
            "INSERT INTO seaql_migrations (version, applied_at) VALUES ('m9999_future', 1)",
        ))
        .await
        .expect("insert future migration");
    let err = fx
        .svc
        .export_bytes(PASS)
        .await
        .expect_err("export must reject newer schema");
    assert_eq!(err.code, ErrorCode::BadRequest);
    assert!(
        err.message.contains("schema does not match"),
        "message: {}",
        err.message
    );
}

#[tokio::test]
async fn backup_garbage_database_rejected() {
    use relvo_panel_core::services::ca::storage;
    let fx = fixture(None).await;
    let master = storage::load_or_create_master_key(&fx.secret_dir).expect("master");
    let metadata = b"relvo-backup-v2|epoch-garbage-1".to_vec();
    let root_ca = relvo_crypto::ca::RootCa::generate("Relvo Panel Root CA", chrono::Utc::now())
        .expect("root ca");
    let wrap = |der: &[u8]| {
        let sealed = relvo_crypto::aead::encrypt_ca_key(&master, &metadata, der).expect("seal");
        relvo_crypto::aead::rewrap_ca_key(&master, PASS, &metadata, &sealed).expect("rewrap")
    };
    let rvca_root = wrap(&root_ca.private_key_der());
    let panel_der = storage::pkcs8_der_from_seed(&[8u8; 32]);
    let rvca_panel = wrap(&panel_der);
    let garbage = b"this is not a sqlite database file, definitely garbage bytes........".to_vec();
    let manifest = serde_json::json!({
        "format": 2,
        "created_at_unix": 1_700_000_000,
        "cluster_epoch": "epoch-garbage-1",
        "system_meta_epoch": null,
        "migrations": [],
        "db_len": garbage.len(),
        "app_version": "0.1.0"
    });
    let manifest_json = serde_json::to_vec(&manifest).expect("manifest json");
    let lp = |out: &mut Vec<u8>, data: &[u8]| {
        out.extend_from_slice(&u32::try_from(data.len()).expect("len fits").to_be_bytes());
        out.extend_from_slice(data);
    };
    let mut container = b"RVOL2\n".to_vec();
    lp(&mut container, &manifest_json);
    lp(&mut container, &garbage);
    lp(&mut container, &rvca_root);
    lp(&mut container, &rvca_panel);
    lp(&mut container, root_ca.certificate_pem().as_bytes());
    lp(&mut container, &[]);
    let bundle = relvo_crypto::aead::encrypt_backup(PASS, &metadata, &container).expect("encrypt");
    let mut file = Vec::new();
    lp(&mut file, &metadata);
    file.extend_from_slice(&bundle);
    let err = fx
        .svc
        .validate_restore(&file, PASS)
        .await
        .expect_err("garbage db must be rejected");
    assert_eq!(err.code, ErrorCode::BadRequest);
    assert!(fx.svc.stage_restore(&file, PASS).await.is_err());
    assert!(
        read_pending_restore(&fx.staging_dir)
            .expect("marker")
            .is_none()
    );
}

#[tokio::test]
async fn backup_activation_helper_swap_and_crash_retry() {
    let fx = fixture(None).await;
    let (bytes, _) = fx.svc.export_bytes(PASS).await.expect("export");
    let live = fx.dir.join("live.db");
    let outcome = activate_pending_restore(
        &fx.staging_dir,
        &live,
        &fx.secret_dir,
        &Schema::new(Migrator),
    )
    .await
    .expect("no pending");
    assert_eq!(outcome, ActivationOutcome::None);
    fx.svc.stage_restore(&bytes, PASS).await.expect("stage");
    let outcome = activate_pending_restore(
        &fx.staging_dir,
        &live,
        &fx.secret_dir,
        &Schema::new(Migrator),
    )
    .await
    .expect("activate");
    let new_epoch = match outcome {
        ActivationOutcome::Swapped { new_epoch } => new_epoch,
        other => panic!("expected Swapped, got {other:?}"),
    };
    assert!(
        read_pending_restore(&fx.staging_dir)
            .expect("marker")
            .is_none()
    );
    let conn = open_db(&live).await;
    assert_eq!(system_epoch(&conn).await, new_epoch);
    conn.close().await.expect("close live");
    // A v2 marker with its staged file missing does not prove an older
    // binary committed. In its *first* rename window live is still old.
    let stage = fx
        .svc
        .stage_restore(&bytes, PASS)
        .await
        .expect("stage again");
    let live2 = fx.dir.join("live2.db");
    std::fs::copy(&live, &live2).expect("existing older live database");
    let before = std::fs::read(&live2).expect("old live");
    let old_tmp = fx.dir.join("live2.db.restore-tmp-orphan");
    std::fs::rename(&stage.staged_db_path, &old_tmp).expect("old implementation first rename");
    for _ in 0..2 {
        activate_pending_restore(
            &fx.staging_dir,
            &live2,
            &fx.secret_dir,
            &Schema::new(Migrator),
        )
        .await
        .expect_err("ambiguous legacy swap must not be acknowledged");
        assert!(
            read_pending_restore(&fx.staging_dir)
                .expect("marker")
                .is_some()
        );
        assert!(stage.staged_ca_path.is_file() && old_tmp.is_file());
        assert_eq!(std::fs::read(&live2).expect("untouched live"), before);
    }
}

#[tokio::test]
async fn backup_activation_missing_live_and_staged_fails_loudly() {
    let fx = fixture(None).await;
    let (bytes, _) = fx.svc.export_bytes(PASS).await.expect("export");
    let stage = fx.svc.stage_restore(&bytes, PASS).await.expect("stage");
    // Swap crash window: staged DB gone and no live DB present.
    std::fs::remove_file(&stage.staged_db_path).expect("remove staged db");
    let live = fx.dir.join("live-missing.db");
    let err = activate_pending_restore(
        &fx.staging_dir,
        &live,
        &fx.secret_dir,
        &Schema::new(Migrator),
    )
    .await
    .expect_err("must fail loudly");
    assert_eq!(err.code, ErrorCode::InternalError);
    assert!(
        read_pending_restore(&fx.staging_dir)
            .expect("marker")
            .is_some()
    );
    assert!(stage.staged_ca_path.is_file());
    assert!(!live.exists());
}

#[tokio::test]
async fn backup_passphrase_minimum_twelve_bytes_enforced() {
    let fx = fixture(None).await;
    ensure_crypto_provider();
    // 0..=11 bytes rejected at export AND restore validation, with
    // the rule stated in the error.
    for short in [&b""[..], b"a", b"12345678901"] {
        let err = fx
            .svc
            .export_bytes(short)
            .await
            .expect_err("short passphrase must fail export");
        assert!(
            err.message.contains("at least 12 bytes"),
            "error states the rule: {err:?}"
        );
    }
    let (bytes, _) = fx.svc.export_bytes(PASS).await.expect("export");
    let err = fx
        .svc
        .validate_restore(&bytes, b"short")
        .await
        .expect_err("short passphrase must fail validate");
    assert!(err.message.contains("at least 12 bytes"), "{err:?}");
    // Exactly 12 bytes works end to end.
    let (bytes12, _) = fx
        .svc
        .export_bytes(b"123456789012")
        .await
        .expect("12-byte passphrase export");
    fx.svc
        .validate_restore(&bytes12, b"123456789012")
        .await
        .expect("12-byte passphrase validates");
}

fn vacuum_has_written_snapshot(staging: &Path) -> bool {
    std::fs::read_dir(staging).is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|entry| {
            let dir = entry.path();
            dir.join("snapshot.db-journal").is_file()
                || std::fs::metadata(dir.join("snapshot.db")).is_ok_and(|m| m.len() > 0)
        })
    })
}

#[tokio::test]
async fn backup_cancel_hides_plaintext_while_native_vacuum_is_still_running() {
    use sea_orm::SqlxSqliteConnector;
    use sea_orm::sqlx::{
        self,
        sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    };
    use tokio::sync::oneshot;
    let fx = fixture(None).await;
    fx.db
        .execute_raw(Statement::from_string(
            DbBackend::Sqlite,
            "CREATE TABLE cancel_fixture (data BLOB)",
        ))
        .await
        .expect("local fixture table");
    fx.db.execute_raw(Statement::from_string(
        DbBackend::Sqlite,
        "INSERT INTO cancel_fixture WITH RECURSIVE n(x) AS          (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 512) SELECT zeroblob(8192) FROM n",
    )).await.expect("enough fixture rows to spill the vacuum pager");
    let opts = SqliteConnectOptions::new()
        .filename(fx.dir.join("panel.db"))
        .create_if_missing(false);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .test_before_acquire(false)
        .connect_with(opts)
        .await
        .expect("single SQLite worker for deterministic drain");
    let (reached, native_has_written) = oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    {
        let staging = fx.staging_dir.clone();
        let mut reached = Some(reached);
        let mut conn = pool.acquire().await.expect("acquire worker");
        let mut locked = conn
            .lock_handle()
            .await
            .expect("install SQLite progress probe");
        locked.set_progress_handler(1, move || {
            if reached.is_some() && vacuum_has_written_snapshot(&staging) {
                let Some(reached) = reached.take() else {
                    return true;
                };
                if reached.send(()).is_err() {
                    return false;
                }
                return gate.recv_timeout(Duration::from_secs(10)).is_ok();
            }
            true
        });
    }
    let svc = BackupService::new(
        SqlxSqliteConnector::from_sqlx_sqlite_pool(pool.clone()),
        fx.secret_dir.clone(),
        fx.staging_dir.clone(),
        Schema::new(Migrator),
    );
    let requester = tokio::spawn(async move { svc.export_bytes(PASS).await });
    tokio::time::timeout(Duration::from_secs(8), native_has_written)
        .await
        .expect("real VACUUM progress deadline")
        .expect("real worker wrote private scratch");
    let names = temp_leftovers(&fx.staging_dir);
    assert_eq!(names.len(), 1, "the test must stop an active export");
    let scratch = fx.staging_dir.join(&names[0]);
    assert!(scratch.is_dir());
    requester.abort();
    assert!(
        requester
            .await
            .expect_err("request cancelled")
            .is_cancelled()
    );
    assert!(
        !scratch.exists(),
        "the still-blocked native writer loses its old name"
    );
    assert!(
        temp_leftovers(&fx.staging_dir).is_empty(),
        "no named plaintext during drain"
    );
    release
        .send(())
        .expect("unblock SQLite native progress callback");
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(8),
            sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&pool)
        )
        .await
        .expect("worker drain deadline")
        .expect("same worker processes next query"),
        1
    );
    assert!(
        temp_leftovers(&fx.staging_dir).is_empty(),
        "no plaintext recreated after drain"
    );
    pool.close().await;
}

#[path = "backup/retired.rs"]
mod retired;

#[tokio::test]
async fn staged_backup_with_missing_constraint_is_rejected_before_activation() {
    let fx = fixture(None).await;
    let (bytes, _) = fx.svc.export_bytes(PASS).await.unwrap();
    let stage = fx.svc.stage_restore(&bytes, PASS).await.unwrap();
    let staged = open_db(&stage.staged_db_path).await;
    staged
        .execute_unprepared("DROP TABLE agent_control")
        .await
        .unwrap();
    staged.execute_unprepared(
        "CREATE TABLE agent_control (id int4 NOT NULL PRIMARY KEY, host varchar NOT NULL, port int4 NOT NULL)"
    ).await.unwrap();
    staged.close().await.unwrap();
    let marker = read_pending_restore(&fx.staging_dir).unwrap().unwrap();
    let error = marker
        .verify_staged_schema(&fx.staging_dir, &Schema::new(Migrator))
        .await
        .unwrap_err();
    assert!(error.message.contains("schema does not match"), "{error}");
    assert_eq!(system_epoch(&fx.db).await, EPOCH);
}
