//! Panel router integration tests with real `AppState`
//! (tempfile SQLite + full migrations + provisioned CA) behind
//! the panel-core routers via `oneshot` — backup config
//! redaction + super-admin gate, export→validate roundtrip,
//! import preview (success + unsupported-format code), public
//! status page, announcement admin-write gate, and sessions
//! auth. The panel binary's `build_router` adds the CSRF guard
//! and secret-base nesting on top of these same routers; the
//! subject-injection middleware below mirrors the binary's
//! session-subject layer for the `Extension`-based handlers.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use base64::{Engine, engine::general_purpose::STANDARD};
use relvo_panel_core::backup::BackupService;
use relvo_panel_core::entity::{system_meta, user};
use relvo_panel_core::error::ApiError;
use relvo_panel_core::migration::{Migrator, Schema};
use relvo_panel_core::routes::auth::csrf::{SESSION_COOKIE_NAME, cookie_value};
use relvo_panel_core::services::auth::{
    CommunityExternalAuthenticator, LoginLimiter, SessionStore, WebSessionAuthorizer,
};
use relvo_panel_core::services::ca::CaService;
use relvo_panel_core::state::{AppState, connect_sqlite};
use relvo_panel_core::traits::{AuthSubject, EventBus, PanelEvent};
use sea_orm::{ActiveModelTrait, Set};
use sea_orm_migration::MigratorTrait as _;
use tokio::sync::broadcast;
use tower::ServiceExt as _;
use uuid::Uuid;

const EPOCH: &str = "epoch-integrator-1";
const PASSPHRASE: &str = "correct horse battery staple";

struct NoopBus {
    sender: broadcast::Sender<PanelEvent>,
}

#[async_trait]
impl EventBus for NoopBus {
    async fn publish(&self, _event: PanelEvent) -> Result<(), ApiError> {
        let _ = self.sender.send(_event);
        Ok(())
    }

    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        self.sender.subscribe()
    }
}

/// Mirror of the binary's session-subject middleware: resolve
/// the session cookie into `Extension<AuthSubject>` when valid.
async fn inject_subject(
    State(state): State<AppState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if let Some(token) = cookie_value(request.headers(), SESSION_COOKIE_NAME)
        && let Some(store) = &state.session_store
        && let Ok(Some(subject)) = store.get_subject(&token).await
    {
        request.extensions_mut().insert(subject);
    }
    next.run(request).await
}

struct Fixture {
    router: Router,
    backup: Arc<BackupService>,
    bus: Arc<dyn EventBus>,
    dir: PathBuf,
    sessions: Arc<SessionStore>,
    db: sea_orm::DatabaseConnection,
}

async fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!("relvo-m3-integrator-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db = connect_sqlite(&format!("sqlite://{}", dir.join("panel.db").display()))
        .await
        .expect("connect");
    Migrator::up(&db, None).await.expect("migrate");
    system_meta::ActiveModel {
        id: Set(1),
        cluster_epoch: Set(EPOCH.to_owned()),
        updated_at: Set(chrono::Utc::now()),
    }
    .insert(&db)
    .await
    .expect("seed system_meta");
    let secret_dir = dir.join("secret");
    CaService::load_or_create(db.clone(), &secret_dir, EPOCH)
        .await
        .expect("ca load");
    let (tx, _rx) = broadcast::channel::<PanelEvent>(16);
    let mut state = AppState::new(
        db.clone(),
        Arc::new(WebSessionAuthorizer),
        Arc::new(CommunityExternalAuthenticator),
        Arc::new(NoopBus { sender: tx }),
        String::new(),
    );
    let sessions = SessionStore::new(db.clone());
    state.session_store = Some(sessions.clone());
    state.login_limiter = Some(LoginLimiter::new(db.clone()));
    state.backup_service = Some(Arc::new(BackupService::new(
        db.clone(),
        secret_dir.clone(),
        dir.join("staging"),
        Schema::new(Migrator),
    )));
    state.secret_dir = Some(secret_dir);
    EPOCH.clone_into(&mut state.cluster_epoch);

    let relative = Router::new()
        .merge(relvo_panel_core::routes::auth::router())
        .merge(relvo_panel_core::routes::sessions::router())
        .merge(relvo_panel_core::security::register_route::router());
    let full = Router::new()
        .merge(relvo_panel_core::routes::announcements::router())
        .merge(relvo_panel_core::routes::backup::router())
        .merge(relvo_panel_core::routes::import_routes::router())
        .merge(relvo_panel_core::routes::status_page::router())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            inject_subject,
        ));
    let backup = state.backup_service.clone().unwrap();
    let bus = state.event_bus.clone();
    let router = Router::new()
        .nest("/api/v1", relative)
        .merge(full)
        .with_state(state);
    Fixture {
        router,
        backup,
        bus,
        dir,
        sessions,
        db,
    }
}

async fn plant_session(fx: &Fixture, role: &str) -> String {
    let user_id = Uuid::new_v4();
    user::ActiveModel {
        id: Set(user_id),
        email: Set(format!("{role}-{user_id}@example.com")),
        password_hash: Set("x".to_owned()),
        role: Set(role.to_owned()),
        tg_chat_id: Set(String::new()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(&fx.db)
    .await
    .expect("plant user");
    let subject = AuthSubject {
        user_id,
        role: role.to_owned(),
        tenant_id: None,
        scopes: Vec::new(),
        auth_method: "cookie-session".to_owned(),
    };
    fx.sessions
        .create(&subject)
        .await
        .expect("create session")
        .session_token
}

async fn call(
    fx: &Fixture,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<String>,
) -> (StatusCode, HeaderMap, Bytes) {
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    if let Some(token) = cookie {
        builder = builder.header("cookie", format!("{SESSION_COOKIE_NAME}={token}"));
    }
    let request = match body {
        Some(text) => builder
            .header("content-type", "application/json")
            .body(Body::from(text))
            .expect("request"),
        None => builder.body(Body::empty()).expect("request"),
    };
    let response = fx.router.clone().oneshot(request).await.expect("oneshot");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024 * 1024)
        .await
        .expect("body bytes");
    (status, headers, bytes)
}

fn json_text(bytes: &Bytes) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn scheduled_backup_reports_per_destination_without_exposing_configuration() {
    use relvo_panel_core::{
        backup::{
            s3::S3Config,
            scheduler::{BackupScheduler, SchedulerConfig},
            tg::TgConfig,
            webdav::WebdavConfig,
        },
        security::notify::alert_event_from_panel,
    };
    let fx = fixture().await;
    let admin = plant_session(&fx, "super_admin").await;
    let mut alerts = fx.bus.subscribe();
    let run = |tg, s3, webdav| {
        BackupScheduler::new(
            fx.backup.clone(),
            SchedulerConfig::default(),
            fx.dir.join("scheduled"),
            tg,
            s3,
            webdav,
        )
        .with_alerts(fx.bus.clone())
    };

    // Invalid endpoints are rejected locally without making network requests.
    let mut telegram = TgConfig::new("fixture-private-token", "fixture-private-id");
    telegram.api_base = "invalid-private-url".into();
    let s3 = S3Config::new(
        "invalid-private-url",
        "private-bucket",
        "private-id",
        "private-key",
    );
    let webdav = WebdavConfig::new("invalid-private-url", "private-user", "private-pass");
    let report = run(Some(telegram), Some(s3), Some(webdav))
        .run_once(PASSPHRASE.as_bytes())
        .await
        .expect("local export");
    assert!(report.backup_path.exists());
    assert_eq!(report.failed_sinks, ["telegram", "s3", "webdav"]);
    for sink in ["telegram", "s3", "webdav"] {
        let mut event = alerts.try_recv().expect("one event per failed destination");
        assert_eq!(event.event_type, "scheduled_backup_failed");
        assert_eq!(
            event.payload,
            serde_json::json!({"stage":"delivery","sink":sink})
        );
        let alert = alert_event_from_panel(&event).unwrap();
        assert!(alert.message.contains(sink));
        assert!(!alert.message.contains("private"));
        event.payload["url"] = "private-url".into();
        assert!(alert_event_from_panel(&event).is_none());
    }
    assert!(alerts.try_recv().is_err());
    let (code, _, body) = call(&fx, "GET", "/api/v1/backup/config", Some(&admin), None).await;
    assert_eq!(code, StatusCode::OK);
    let data = serde_json::from_slice::<serde_json::Value>(&body).unwrap();
    let status = &data["data"]["last_run"];
    assert!(status["finished_at_unix"].as_i64().unwrap() > 0);
    assert_eq!(status["outcome"], "delivery_failed");
    assert_eq!(
        status["failed_sinks"],
        serde_json::json!(report.failed_sinks)
    );
    assert_eq!(status["pushed"], serde_json::json!([]));
    assert!(!status.to_string().contains("private"));
    assert!(!status.to_string().contains("rvbk"));

    assert!(run(None, None, None).run_once(b"short").await.is_err());
    assert_eq!(
        alerts.try_recv().unwrap().payload,
        serde_json::json!({"stage":"export"})
    );
    for _ in 0..2 {
        fx.backup.scheduler_config_failed(fx.bus.as_ref()).await;
    }
    assert_eq!(
        alerts.try_recv().unwrap().payload,
        serde_json::json!({"stage":"configuration"})
    );
    assert!(alerts.try_recv().is_err());
    fx.backup.scheduler_config_recovered();
    assert!(fx.backup.last_scheduled_backup().is_none());
    run(None, None, None)
        .run_once(PASSPHRASE.as_bytes())
        .await
        .unwrap();
    let last = serde_json::to_value(fx.backup.last_scheduled_backup()).unwrap();
    assert_eq!(last["outcome"], "completed");
    assert_eq!(last["failed_sinks"], serde_json::json!([]));
    assert!(alerts.try_recv().is_err());
}

#[tokio::test]
async fn backup_config_redaction_and_super_admin_gate() {
    let fx = fixture().await;
    let admin = plant_session(&fx, "super_admin").await;
    let plain = plant_session(&fx, "user").await;
    let put_body = serde_json::json!({
        "scheduler": {"interval_secs": 3600, "run_on_start": false, "keep_last": 7},
        "passphrase": "stored-passphrase-1",
        "telegram": {
            "enabled": true, "chat_id": "42",
            "bot_token": "tg-secret-token-123",
            "api_base": "https://api.telegram.org"
        },
        "s3": {
            "enabled": true, "endpoint": "https://s3.example.com",
            "bucket": "backups", "access_key_id": "AK1",
            "secret_access_key": "s3-secret-999"
        },
        "webdav": {
            "enabled": true, "base_url": "https://dav.example.com",
            "username": "operator", "password": "dav-secret-777"
        }
    })
    .to_string();

    let (status, _, _) = call(
        &fx,
        "PUT",
        "/api/v1/backup/config",
        None,
        Some(put_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "anon PUT must be 401");

    let (status, _, _) = call(
        &fx,
        "PUT",
        "/api/v1/backup/config",
        Some(&plain),
        Some(put_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "non-admin PUT must be 403");

    let (status, _, bytes) = call(
        &fx,
        "PUT",
        "/api/v1/backup/config",
        Some(&admin),
        Some(put_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin PUT: {}", json_text(&bytes));
    let text = json_text(&bytes);
    for secret in [
        "tg-secret-token-123",
        "s3-secret-999",
        "dav-secret-777",
        "stored-passphrase-1",
    ] {
        assert!(!text.contains(secret), "PUT response leaked {secret}");
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let data = &value["data"];
    assert_eq!(data["telegram"]["has_bot_token"], true);
    assert_eq!(data["s3"]["has_secret_access_key"], true);
    assert_eq!(data["webdav"]["has_password"], true);
    assert_eq!(data["has_backup_passphrase"], true);
    assert_eq!(data["scheduler"]["interval_secs"], 3600);

    let (status, _, bytes) = call(&fx, "GET", "/api/v1/backup/config", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let text = json_text(&bytes);
    for secret in [
        "tg-secret-token-123",
        "s3-secret-999",
        "dav-secret-777",
        "stored-passphrase-1",
    ] {
        assert!(!text.contains(secret), "GET response leaked {secret}");
    }

    let (status, _, _) = call(&fx, "GET", "/api/v1/backup/config", Some(&plain), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = call(&fx, "GET", "/api/v1/backup/config", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn backup_export_validate_roundtrip() {
    let fx = fixture().await;
    let admin = plant_session(&fx, "super_admin").await;
    let plain = plant_session(&fx, "user").await;
    let export_body = serde_json::json!({"passphrase": PASSPHRASE}).to_string();

    let (status, _, _) = call(
        &fx,
        "POST",
        "/api/v1/backup/export",
        Some(&plain),
        Some(export_body.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "non-admin export must be 403"
    );

    let (status, headers, bytes) = call(
        &fx,
        "POST",
        "/api/v1/backup/export",
        Some(&admin),
        Some(export_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "export: {}", json_text(&bytes));
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert!(!bytes.is_empty(), "export bytes must be non-empty");
    let encoded = STANDARD.encode(&bytes);

    let validate_body =
        serde_json::json!({"passphrase": PASSPHRASE, "bundle_base64": encoded}).to_string();
    let (status, _, bytes) = call(
        &fx,
        "POST",
        "/api/v1/backup/restore/validate",
        Some(&admin),
        Some(validate_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "validate: {}", json_text(&bytes));
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(value["data"]["manifest"]["format"], 2);
    assert_eq!(value["data"]["ca_verified"], true);

    let bad_body =
        serde_json::json!({"passphrase": PASSPHRASE, "bundle_base64": "!!!not-base64!!!"})
            .to_string();
    let (status, _, _) = call(
        &fx,
        "POST",
        "/api/v1/backup/restore/validate",
        Some(&admin),
        Some(bad_body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn backup_over_64_mib_exports_validates_and_stages_via_http() {
    use sea_orm::{ConnectionTrait, DbBackend, Statement};
    let fx = fixture().await;
    let admin = plant_session(&fx, "super_admin").await;
    // Same failure shape as the production regression: 80 valid audit
    // events each holding a 1 MiB JSON string. SQLite snapshots are not
    // compressed, so this must cross the old 64 MiB envelope ceiling.
    for _ in 0..80 {
        fx.db.execute_unprepared(&format!(
            r#"INSERT INTO security_event(id, action, outcome, detail_json, created_at)
             VALUES ('{}', 'large-backup-fixture', 'success', '"' || hex(zeroblob(524288)) || '"', datetime('now'))"#,
            Uuid::new_v4()
        )).await.expect("seed large fixture");
    }
    let export_body = serde_json::json!({"passphrase": PASSPHRASE}).to_string();
    let (status, _, bytes) = call(
        &fx,
        "POST",
        "/api/v1/backup/export",
        Some(&admin),
        Some(export_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "large backup export");
    assert!(bytes.len() > 80 * 1024 * 1024);
    let encoded = STANDARD.encode(&bytes);
    drop(bytes);
    let body = format!(r#"{{"passphrase":"{PASSPHRASE}","bundle_base64":"{encoded}"}}"#);
    drop(encoded);
    let (status, _, result) = call(
        &fx,
        "POST",
        "/api/v1/backup/restore/validate",
        Some(&admin),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "validate: {}", json_text(&result));
    let value: serde_json::Value = serde_json::from_slice(&result).expect("json");
    assert_eq!(value["data"]["ca_verified"], true);
    assert!(value["data"]["manifest"]["db_len"].as_u64().unwrap() > 80 * 1024 * 1024);
    let (status, _, result) = call(
        &fx,
        "POST",
        "/api/v1/backup/restore/stage",
        Some(&admin),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "stage: {}", json_text(&result));
    let marker = relvo_panel_core::backup::read_pending_restore(&fx.dir.join("staging"))
        .expect("marker")
        .expect("pending restore");
    let staged = connect_sqlite(&format!(
        "sqlite://{}",
        marker.staged_db_path(&fx.dir.join("staging")).display()
    ))
    .await
    .expect("staged db");
    let row = staged.query_one_raw(Statement::from_string(DbBackend::Sqlite,
        "SELECT count(*) AS n, min(length(detail_json)) AS bytes FROM security_event WHERE action='large-backup-fixture'"))
        .await.expect("query").expect("row");
    assert_eq!(row.try_get::<i64>("", "n").unwrap(), 80);
    assert_eq!(row.try_get::<i64>("", "bytes").unwrap(), 1024 * 1024 + 2);
    staged.close().await.expect("close staged db");
    let dir = fx.dir.clone();
    // The fixture is isolated; release its own database handles before cleanup.
    drop(fx);
    std::fs::remove_dir_all(dir).expect("remove generated fixture");
}

#[tokio::test]
async fn import_preview_success_and_unsupported_format_code() {
    let fx = fixture().await;
    let plain = plant_session(&fx, "user").await;
    let context = serde_json::json!({
        "workspace_id": Uuid::new_v4(),
        "default_protocol": "tcp",
        "allow_private_lan": false
    });

    let (status, _, _) = call(
        &fx,
        "POST",
        "/api/v1/import/preview",
        None,
        Some(
            serde_json::json!({"format": "generic_json", "content": "[]", "context": context})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "anon preview must be 401");

    let doc =
        r#"[{"name":"edge","listen_port":18080,"target_host":"example.com","target_port":443}]"#;
    let body = serde_json::json!({"format": "generic_json", "content": doc, "context": context})
        .to_string();
    let (status, _, bytes) = call(
        &fx,
        "POST",
        "/api/v1/import/preview",
        Some(&plain),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "preview: {}", json_text(&bytes));
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    let data = &value["data"];
    assert_eq!(data["format"], "generic_json");
    assert_eq!(data["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(data["rows"].as_array().map(Vec::len), Some(1));
    assert_eq!(data["rows"][0]["ok"], true);
    assert_eq!(data["report"]["accepted"], 1);

    let body = serde_json::json!({"format": "aurora", "content": "whatever", "context": context})
        .to_string();
    let (status, _, bytes) = call(
        &fx,
        "POST",
        "/api/v1/import/preview",
        Some(&plain),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        json_text(&bytes).contains("IMPORT_UNSUPPORTED_FORMAT"),
        "unsupported format code missing: {}",
        json_text(&bytes)
    );
}

#[tokio::test]
async fn explicit_template_preview_joins_only_valid_rows_and_discloses_lost_settings() {
    let fx = fixture().await;
    let user = plant_session(&fx, "user").await;
    let workspace = Uuid::new_v4();
    let group = Uuid::new_v4();
    let context = serde_json::json!({
        "workspace_id": workspace,
        "ingress_group_id": group,
        "default_protocol": "udp",
    });
    for (format, content) in [
        (
            "flux",
            "127.0.0.1:80|hidden|9010\nhidden.example:443|hidden|9011\n[2606:4700:4700::1111]:53|dns|9011",
        ),
        (
            "nyanpass_legacy",
            "hidden#9010#127.0.0.1#80\nhidden#9011#hidden.example#443\ndns#9011#2606:4700:4700::1111#53",
        ),
    ] {
        let body = serde_json::json!({ "format": format, "content": content, "context": context });
        let (status, _, bytes) = call(
            &fx,
            "POST",
            "/api/v1/import/preview",
            Some(&user),
            Some(body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", json_text(&bytes));
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        let data = &value["data"];
        assert_eq!(data["format"], format);
        assert_eq!(data["report"]["accepted"], 1);
        assert_eq!(data["report"]["rejected"], 2);
        assert_eq!(data["report"]["warnings"][0]["code"], "direct_template");
        assert_eq!(data["rows"][0]["ok"], false);
        assert_eq!(
            data["rows"][0]["error"]["details"]["reason_code"],
            "ssrf_blocked"
        );
        assert!(!json_text(&bytes).contains("hidden"));
        assert!(!json_text(&bytes).contains("127.0.0.1"));
        assert_eq!(
            data["rows"][1]["error"]["details"]["reason_code"],
            "udp_target_requires_ip"
        );
        let row = &data["rows"][2];
        assert_eq!(row["index"], 2);
        assert_eq!(row["ok"], true);
        assert_eq!(row["remark"], "dns");
        assert_eq!(row["listen"], "9011");
        assert_eq!(row["targets"][0], "[2606:4700:4700::1111]:53");
        assert_eq!(row["protocol"], "udp");
        assert_eq!(data["items"].as_array().map(Vec::len), Some(1));
        let route = &data["items"][0];
        assert_eq!(route["external_ref"], row["external_ref"]);
        assert_eq!(route["workspace_id"], workspace.to_string());
        assert_eq!(route["ingress_group_id"], group.to_string());
        assert_eq!(route["protocol"], "udp");
        assert_eq!(route["listen_port_start"], 9011);
        assert_eq!(route["targets"][0]["host"], "2606:4700:4700::1111");
        assert_eq!(route["targets"][0]["port"], 53);
    }
}

#[tokio::test]
async fn status_page_public_and_announcement_admin_write_and_sessions_auth() {
    let fx = fixture().await;
    let admin = plant_session(&fx, "super_admin").await;
    let plain = plant_session(&fx, "user").await;

    let (status, _, bytes) = call(&fx, "GET", "/api/v1/status-page", None, None).await;
    assert_eq!(status, StatusCode::OK, "status-page: {}", json_text(&bytes));

    let body = serde_json::json!({"title": "Maintenance", "body": "Sunday 03:00", "severity": "warning", "pinned": true})
        .to_string();
    let (status, _, _) = call(
        &fx,
        "POST",
        "/api/v1/announcements",
        Some(&plain),
        Some(body.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "non-admin announcement write must be 403"
    );
    let (status, _, bytes) = call(
        &fx,
        "POST",
        "/api/v1/announcements",
        Some(&admin),
        Some(body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "admin announcement: {}",
        json_text(&bytes)
    );

    let (status, _, _) = call(&fx, "GET", "/api/v1/auth/sessions", None, None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "sessions without auth must be 401"
    );
}

#[tokio::test]
async fn structured_preview_preserves_source_protocol_and_omits_backup_details() {
    let fx = fixture().await;
    let user = plant_session(&fx, "user").await;
    let context = serde_json::json!({
        "workspace_id": Uuid::new_v4(),
        "ingress_group_id": Uuid::new_v4(),
        "default_protocol": "tcp",
    });
    let flvx = include_str!("import_structured/flvx.json");
    for (format, content, protocol, count) in [
        ("flux", flvx, "tcp", 1),
        (
            "aurora",
            include_str!("import_structured/aurora.json"),
            "tcp_udp",
            1,
        ),
        (
            "nyanpass",
            include_str!("import_structured/nyanpass.jsonl"),
            "tcp",
            2,
        ),
    ] {
        let body = serde_json::json!({"format": format, "content": content,"context":context});
        let (status, _, bytes) = call(
            &fx,
            "POST",
            "/api/v1/import/preview",
            Some(&user),
            Some(body.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let text = json_text(&bytes);
        for hidden in [
            "source-owner",
            "source-entry",
            "entry.example.org",
            "inFlow",
            "outFlow",
        ] {
            assert!(!text.contains(hidden));
        }
        let response: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        let data = &response["data"];
        assert_eq!(data["format"], format);
        assert_eq!(data["report"]["accepted"], count);
        assert_eq!(data["report"]["rejected"], 0);
        assert_eq!(data["rows"][0]["listen"], "18080");
        let target = if format == "aurora" {
            "1.1.1.1:443"
        } else {
            "example.org:443"
        };
        assert_eq!(data["rows"][0]["targets"][0], target);
        assert_eq!(data["rows"][0]["protocol"], protocol);
        assert_eq!(data["items"][0]["protocol"], protocol);
        assert_eq!(
            data["items"][0]["ingress_group_id"],
            context["ingress_group_id"]
        );
    }
    let full = flvx.replacen('{', r#"{"nodes":[{"secret":"sensitive-test-value"}],"#, 1);
    let body = serde_json::json!({"format":"flux", "content":full,"context":context});
    let (status, _, bytes) = call(
        &fx,
        "POST",
        "/api/v1/import/preview",
        Some(&user),
        Some(body.to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let text = json_text(&bytes);
    assert!(text.contains("IMPORT_UNSUPPORTED_FORMAT"));
    assert!(!text.contains("sensitive-test-value"));
    assert!(!text.contains("source-owner"));
}
