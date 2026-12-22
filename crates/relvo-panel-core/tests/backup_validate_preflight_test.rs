//! Archive preflight through the Community HTTP router, without a listener.
//! Every source/target DB, CA, account and session is generated under a new
//! private fixture directory. Never calls stage, activation or a backup sink.
#![cfg(target_os = "linux")]

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use relvo_panel_core::backup::{BackupManifest, BackupService, PENDING_MARKER_FILENAME};
use relvo_panel_core::entity::user;
use relvo_panel_core::error::ApiError;
use relvo_panel_core::migration::{Migrator, Schema};
use relvo_panel_core::routes::{auth::csrf::SESSION_COOKIE_NAME, backup};
use relvo_panel_core::services::auth::{
    AUTH_METHOD_COOKIE, CommunityExternalAuthenticator, ROLE_SUPER_ADMIN, ROLE_USER, SessionStore,
    WebSessionAuthorizer,
};
use relvo_panel_core::services::ca::{CaService, storage::MASTER_KEY_FILENAME};
use relvo_panel_core::state::AppState;
use relvo_panel_core::traits::{AuthSubject, EventBus, PanelEvent};
use sea_orm::sqlx::sqlite::SqliteJournalMode;
use sea_orm::{ActiveModelTrait, ConnectOptions, Database, DatabaseConnection, Set};
use sea_orm_migration::MigratorTrait as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::broadcast;
use tower::ServiceExt as _;
use uuid::Uuid;

const PASSPHRASE: &str = "local single-root archive fixture";
const WRONG: &str = "different conforming fixture passphrase";

fn private_dir(path: &Path) {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .expect("fresh 0700 directory");
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("relvo-test-preflight-{}", Uuid::new_v4()));
        private_dir(&path);
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove only generated test files");
    }
}

// Use the native path even if the test runner's TMPDIR contains SQLite URI
// syntax. A single rollback-journal connection leaves a stable on-disk DB for
// byte comparison across each read-only authenticated request.
async fn fixture_db(root: &Path) -> DatabaseConnection {
    let path = root.join("panel.db");
    let mut opts = ConnectOptions::new("sqlite://preflight-test");
    opts.min_connections(1)
        .max_connections(1)
        .map_sqlx_sqlite_opts(move |opts| {
            opts.filename(&path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Delete)
        });
    let db = Database::connect(opts).await.expect("fresh test database");
    Migrator::up(&db, None).await.expect("current migrations");
    db
}

async fn single_root_export(dir: &Path) -> (Vec<u8>, BackupManifest) {
    private_dir(dir);
    let db = fixture_db(dir).await;
    let secret = dir.join("secret");
    let ca = CaService::load_or_create(db.clone(), &secret, "ephemeral-source")
        .await
        .expect("generate synthetic source CA");
    assert!(ca.retiring_root_pem().is_none());
    drop(ca);
    let svc = BackupService::new(db.clone(), secret, dir.join("stage"), Schema::new(Migrator));
    let archive = svc
        .export_bytes(PASSPHRASE.as_bytes())
        .await
        .expect("production v2 export");
    assert_eq!(archive.1.format, 2);
    drop(svc);
    db.close().await.expect("close source");
    archive
}

struct NoEvents;
#[async_trait]
impl EventBus for NoEvents {
    async fn publish(&self, _: PanelEvent) -> Result<(), ApiError> {
        Err(ApiError::internal("unexpected fixture event"))
    }

    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        broadcast::channel(1).1
    }
}

async fn session(db: &DatabaseConnection, store: &SessionStore, role: &str) -> String {
    let id = Uuid::new_v4();
    user::ActiveModel {
        id: Set(id),
        email: Set(format!("{role}@example.invalid")),
        password_hash: Set(String::new()),
        role: Set(role.to_owned()),
        tg_chat_id: Set(String::new()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(db)
    .await
    .expect("synthetic account");
    store
        .create(&AuthSubject {
            user_id: id,
            role: role.to_owned(),
            tenant_id: None,
            scopes: Vec::new(),
            auth_method: AUTH_METHOD_COOKIE.to_owned(),
        })
        .await
        .expect("synthetic live session")
        .session_token
}

async fn post(
    app: &Router,
    cookie: Option<&str>,
    archive: &[u8],
    pass: &str,
) -> (StatusCode, Value) {
    let mut req =
        Request::post("/api/v1/backup/restore/validate").header("content-type", "application/json");
    if let Some(token) = cookie {
        req = req.header("cookie", format!("{SESSION_COOKIE_NAME}={token}"));
    }
    let body = json!({"bundle_base64": STANDARD.encode(archive), "passphrase": pass});
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).expect("request"))
        .await
        .expect("in-memory response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024)
        .await
        .expect("bounded reply");
    (status, serde_json::from_slice(&bytes).expect("JSON reply"))
}

fn seed_existing_target(root: &Path, master: &[u8]) {
    let secret = root.join("secret");
    let stage = root.join("stage");
    private_dir(&secret);
    private_dir(&stage);
    // Deliberately distinct modes under the 0700 fixture root: a key read or
    // ensure_staging would tighten these even if it rewrote no file bytes.
    let key = secret.join(MASTER_KEY_FILENAME);
    fs::write(&key, master).expect("synthetic target key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).expect("fixture key mode");
    for dir in [&secret, &stage] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).expect("fixture dir mode");
    }
    // No actual restore: even the marker contains only a sentinel. The
    // verify-* name exactly matches the existing stale-plaintext sweeper.
    let stale_verify_dir = stage.join("verify-0123456789abcdef0123456789abcdef");
    private_dir(&stale_verify_dir);
    fs::write(stale_verify_dir.join("snapshot.db"), b"old fixture temp").expect("stale sentinel");
    fs::write(
        stage.join(PENDING_MARKER_FILENAME),
        b"opaque fixture marker",
    )
    .expect("marker sentinel");
    fs::write(stage.join("operator-note"), b"unrelated fixture file").expect("unrelated file");
}

#[derive(Eq, PartialEq)]
struct Entry {
    mode: u32,
    bytes: Option<Vec<u8>>,
}

fn capture(dir: &Path) -> BTreeMap<PathBuf, Entry> {
    fn walk(root: &Path, path: &Path, entries: &mut BTreeMap<PathBuf, Entry>) {
        let meta = fs::symlink_metadata(path).expect("fixture metadata");
        let bytes = if meta.is_dir() {
            for child in fs::read_dir(path).expect("fixture listing") {
                walk(root, &child.expect("fixture entry").path(), entries);
            }
            None
        } else {
            assert!(meta.is_file(), "unexpected fixture file type");
            Some(fs::read(path).expect("fixture bytes"))
        };
        entries.insert(
            path.strip_prefix(root).expect("below root").to_owned(),
            Entry {
                mode: meta.permissions().mode() & 0o7777,
                bytes,
            },
        );
    }
    let mut entries = BTreeMap::new();
    walk(dir, dir, &mut entries);
    entries
}

async fn check_target(
    root: &Path,
    master: Option<&[u8]>,
    archive: &[u8],
    manifest: &BackupManifest,
) {
    private_dir(root);
    let db = fixture_db(root).await;
    if let Some(key) = master {
        seed_existing_target(root, key);
    } else {
        assert!(!root.join("secret").exists() && !root.join("stage").exists());
    }

    // HTTP authentication really looks up the current session and user in
    // this target DB; the archive checker itself needs no target DB state.
    let sessions = SessionStore::new(db.clone());
    let admin = session(&db, &sessions, ROLE_SUPER_ADMIN).await;
    let user = session(&db, &sessions, ROLE_USER).await;
    let mut state = AppState::new(
        db.clone(),
        Arc::new(WebSessionAuthorizer),
        Arc::new(CommunityExternalAuthenticator),
        Arc::new(NoEvents),
        "",
    );
    state.session_store = Some(sessions);
    state.backup_service = Some(Arc::new(BackupService::new(
        db.clone(),
        root.join("secret"),
        root.join("stage"),
        Schema::new(Migrator),
    )));
    let app = backup::router().with_state(state);
    let before = capture(root);
    // Compare exactly, without printing fixture credentials or database bytes.
    let unchanged = || {
        assert!(
            capture(root) == before,
            "target paths, modes or bytes changed"
        );
    };

    for (cookie, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(user.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(post(&app, cookie, archive, PASSPHRASE).await.0, expected);
        unchanged();
    }
    let (status, result) = post(&app, Some(&admin), archive, PASSPHRASE).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        result["data"]
            == json!({
                "manifest": manifest,
                "ca_verified": true,
                "requires_offline_import": false
            }),
        "archive result differs"
    );
    unchanged();
    for (bytes, pass, message) in [
        (archive, WRONG, "backup decryption failed"),
        (
            &archive[..archive.len() - 1],
            PASSPHRASE,
            "backup decryption failed",
        ),
        (&archive[..2], PASSPHRASE, "truncated backup"),
    ] {
        let (status, err) = post(&app, Some(&admin), bytes, pass).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            err["code"] == "BAD_REQUEST" && err["message"] == message,
            "unexpected public error"
        );
        unchanged();
    }
    drop(app);
    db.close().await.expect("close target");
}

#[tokio::test]
async fn archive_check_preserves_absent_valid_and_damaged_target_state() {
    let tmp = Scratch::new();
    let (archive, manifest) = single_root_export(&tmp.0.join("source")).await;
    check_target(&tmp.0.join("absent"), None, &archive, &manifest).await;
    check_target(
        &tmp.0.join("present"),
        Some(&[0x53; 32]),
        &archive,
        &manifest,
    )
    .await;
    check_target(
        &tmp.0.join("damaged"),
        Some(b"not-a-master-key"),
        &archive,
        &manifest,
    )
    .await;
}
