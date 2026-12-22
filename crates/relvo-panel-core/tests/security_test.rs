//! Integration tests for persistent login lockouts,
//! session admin / force-kick, invite + registration modes,
//! security settings + audit hygiene, Telegram/webhook alerts
//! against a loopback fake server, SMTP validation failures.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{Duration, Utc};
use relvo_panel_core::entity::user as user_entity;
use relvo_panel_core::error::ErrorCode;
use relvo_panel_core::migration::Migrator;
use relvo_panel_core::routes::auth::csrf::{
    CSRF_COOKIE_NAME, CSRF_HEADER_NAME, SESSION_COOKIE_NAME,
};
use relvo_panel_core::security::audit::{
    ACTION_LOCKOUT_TRIGGERED, ACTION_SESSION_FORCE_KICKED, AuditService,
};
use relvo_panel_core::security::invites::InviteService;
use relvo_panel_core::security::lockout::{
    KIND_ACCOUNT, KIND_IP, LoginLockoutService, lockout_duration,
};
use relvo_panel_core::security::notify::{
    ALERT_EVENT_TYPES, AlertEvent, Notifier, alert_event_from_panel,
};
use relvo_panel_core::security::notify_config::{AlertConfig, SmtpConfig, validate_alert_url};
use relvo_panel_core::security::registration::RegistrationService;
use relvo_panel_core::security::settings::{
    RegistrationMode, SecuritySettings, SecuritySettingsPatch, SecuritySettingsService,
};
use relvo_panel_core::services::auth::policy::{
    ROLE_SUPER_ADMIN, ROLE_USER, WebSessionAuthorizer, scopes_for_role,
};
use relvo_panel_core::services::auth::{AuthService, BootstrapOutcome, LoginLimiter, SessionStore};
use relvo_panel_core::state::{AppState, connect_sqlite};
use relvo_panel_core::traits::*;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Statement};
use sea_orm_migration::MigratorTrait;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

#[path = "security/alert_channels.rs"]
mod alert_channels;
#[path = "security/alert_probe.rs"]
mod alert_probe;
#[path = "security/registration_atomic.rs"]
mod registration_atomic;

struct AllowAllAuthorizer;
#[async_trait::async_trait]
impl PolicyAuthorizer for AllowAllAuthorizer {
    async fn authorize(
        &self,
        _s: &AuthSubject,
        _a: AuthAction,
        _r: AuthResource,
        _o: Option<Uuid>,
    ) -> Result<(), relvo_panel_core::error::ApiError> {
        // Delegate to the production policy to exercise its checks.
        WebSessionAuthorizer.authorize(_s, _a, _r, _o).await
    }
}

struct NoExternal;
#[async_trait::async_trait]
impl ExternalAuthenticator for NoExternal {
    async fn authenticate(
        &self,
        _c: &ExternalCredential,
    ) -> Result<Option<AuthSubject>, relvo_panel_core::error::ApiError> {
        Ok(None)
    }
}

struct Bus;
#[async_trait::async_trait]
impl EventBus for Bus {
    async fn publish(&self, _e: PanelEvent) -> Result<(), relvo_panel_core::error::ApiError> {
        Ok(())
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<PanelEvent> {
        tokio::sync::broadcast::channel(1).0.subscribe()
    }
}

struct Fixture {
    state: AppState,
    db: sea_orm::DatabaseConnection,
    app: axum::Router,
    #[allow(dead_code)]
    dir: std::path::PathBuf,
}

async fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!("relvo-security-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("panel.db");
    let db = connect_sqlite(&format!("sqlite://{}", db_path.display()))
        .await
        .expect("connect");
    Migrator::up(&db, None).await.expect("migrate m0001..m0040");
    let sessions = SessionStore::new(db.clone());
    let limiter = LoginLimiter::new(db.clone());
    let mut state = AppState::new(
        db.clone(),
        Arc::new(AllowAllAuthorizer),
        Arc::new(NoExternal),
        Arc::new(Bus),
        String::new(),
    );
    state.session_store = Some(sessions);
    state.login_limiter = Some(limiter);
    let app = relvo_panel_core::routes::auth::router()
        .merge(relvo_panel_core::routes::sessions::router())
        .merge(relvo_panel_core::security::register_route::router())
        .with_state(state.clone());
    Fixture {
        state,
        db,
        app,
        dir,
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json body")
}

fn cookie_value(cookies: &[String], name: &str) -> String {
    cookies
        .iter()
        .find(|c| c.starts_with(&format!("{name}=")))
        .and_then(|c| c.split(';').next())
        .and_then(|pair| pair.split('=').nth(1))
        .expect("cookie present")
        .to_owned()
}

async fn send(
    app: axum::Router,
    method: &str,
    path: &str,
    session: Option<&str>,
    csrf: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(s) = session {
        builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE_NAME}={s}"));
    }
    if let Some(c) = csrf {
        builder = builder
            .header(header::ORIGIN, "http://localhost")
            .header(header::HOST, "localhost")
            .header(CSRF_HEADER_NAME, c);
    }
    let body_bytes = body.map(|b| b.to_string());
    if body_bytes.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let req = builder
        .body(Body::from(body_bytes.unwrap_or_default()))
        .expect("request");
    app.oneshot(req).await.expect("oneshot")
}

async fn login(
    app: axum::Router,
    email: &str,
    password: &str,
) -> (String, String, axum::response::Response) {
    let resp = send(
        app,
        "POST",
        "/auth/login",
        None,
        None,
        Some(serde_json::json!({"email": email, "password": password})),
    )
    .await;
    let cookies: Vec<String> = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    let session = cookie_value(&cookies, SESSION_COOKIE_NAME);
    let csrf = cookie_value(&cookies, CSRF_COOKIE_NAME);
    (session, csrf, resp)
}

async fn bootstrap_admin(fx: &Fixture, email: &str, token: &str) -> AuthSubject {
    let auth = AuthService::from_state(&fx.state).expect("auth service");
    let init = relvo_crypto::Zeroizing::new(token.to_owned());
    match auth.bootstrap_admin_if_empty(email, Some(&init)).await {
        Ok(BootstrapOutcome::CreatedFromInitToken) => {}
        other => panic!("bootstrap unexpected outcome (err={})", other.is_err()),
    }
    let row = user_entity::Entity::find()
        .filter(user_entity::Column::Email.eq(email.to_owned()))
        .one(&fx.db)
        .await
        .expect("admin row")
        .expect("admin exists");
    AuthSubject {
        user_id: row.id,
        role: ROLE_SUPER_ADMIN.to_owned(),
        tenant_id: None,
        scopes: scopes_for_role(ROLE_SUPER_ADMIN),
        auth_method: "cookie-session".to_owned(),
    }
}

fn ip(s: &str) -> std::net::IpAddr {
    s.parse().expect("ip literal")
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "single flat lockout lifecycle scenario"
)]
async fn lockout_lifecycle_escalation_expiry_and_admin_unlock() {
    let fx = fixture().await;
    let admin = bootstrap_admin(&fx, "admin@example.com", &"a".repeat(48)).await;
    let service = LoginLockoutService::new(fx.db.clone());
    let email = "victim@example.com";
    let peer = ip("198.51.100.7");
    let t0 = Utc::now();

    assert_eq!(lockout_duration(1), Duration::minutes(15));
    assert_eq!(lockout_duration(2), Duration::hours(1));
    assert_eq!(lockout_duration(3), Duration::hours(6));
    assert_eq!(lockout_duration(9), Duration::hours(24));

    // 4 failures: not yet locked.
    for _ in 0..4 {
        service
            .record_failure(email, peer, t0)
            .await
            .expect("record");
    }
    service
        .check_at(email, peer, t0)
        .await
        .expect("not locked yet");
    let st = service
        .state(KIND_ACCOUNT, email)
        .await
        .expect("state")
        .expect("row");
    assert_eq!(st.failure_count, 4);
    assert_eq!(st.locked_until, None);

    // Success resets the account tier.
    service.record_success(email, peer).await.expect("success");
    for _ in 0..4 {
        service
            .record_failure(email, peer, t0)
            .await
            .expect("record");
    }
    service
        .check_at(email, peer, t0)
        .await
        .expect("reset worked");

    // 5th consecutive failure locks for 15 minutes.
    service.record_failure(email, peer, t0).await.expect("5th");
    let err = service.check_at(email, peer, t0).await.expect_err("locked");
    assert_eq!(err.code, ErrorCode::RateLimited);
    let st = service
        .state(KIND_ACCOUNT, email)
        .await
        .expect("state")
        .expect("row");
    assert_eq!(st.lockout_count, 1);
    assert_eq!(st.locked_until, Some(t0 + Duration::minutes(15)));

    // Failures while locked do not extend the lock.
    service
        .record_failure(email, peer, t0 + Duration::minutes(1))
        .await
        .expect("during lock");
    let st2 = service
        .state(KIND_ACCOUNT, email)
        .await
        .expect("state")
        .expect("row");
    assert_eq!(st2.locked_until, Some(t0 + Duration::minutes(15)));

    // Window expiry: check passes after 15 minutes...
    let t1 = t0 + Duration::minutes(16);
    service
        .check_at(email, peer, t1)
        .await
        .expect("lock expired");

    // ...and the next lock escalates to 1 hour.
    for _ in 0..5 {
        service
            .record_failure(email, peer, t1)
            .await
            .expect("tier2");
    }
    let st = service
        .state(KIND_ACCOUNT, email)
        .await
        .expect("state")
        .expect("row");
    assert_eq!(st.lockout_count, 2);
    assert_eq!(st.locked_until, Some(t1 + Duration::hours(1)));

    // Admin unlock restores immediately and resets the tier.
    service
        .unlock_account(&admin, email, Some(peer))
        .await
        .expect("unlock");
    service.check_at(email, peer, t1).await.expect("unlocked");
    let st = service
        .state(KIND_ACCOUNT, email)
        .await
        .expect("state")
        .expect("row");
    assert_eq!(st.lockout_count, 0);
    assert_eq!(st.locked_until, None);

    // IP tier: 20 failures from one IP lock every account on it.
    let bad_ip = ip("203.0.113.99");
    for i in 0..20 {
        service
            .record_failure(&format!("spray{i}@example.com"), bad_ip, t0)
            .await
            .expect("spray");
    }
    assert!(
        service
            .check_at("anyone@example.com", bad_ip, t0)
            .await
            .is_err()
    );
    let ip_st = service
        .state(KIND_IP, &bad_ip.to_string())
        .await
        .expect("state")
        .expect("row");
    assert_eq!(ip_st.lockout_count, 1);
    service
        .unlock_ip(&admin, bad_ip, Some(peer))
        .await
        .expect("unlock ip");
    service
        .check_at("anyone@example.com", bad_ip, t0)
        .await
        .expect("ip unlocked");

    // Persistence: a fresh service instance on the same DB sees it.
    let fresh = LoginLockoutService::new(fx.db.clone());
    for _ in 0..5 {
        fresh
            .record_failure("persist@example.com", peer, t0)
            .await
            .expect("persist");
    }
    assert!(
        fresh
            .check_at("persist@example.com", peer, t0)
            .await
            .is_err()
    );

    // Audit rows exist for triggers.
    let audit = AuditService::new(fx.db.clone());
    let rows = audit
        .query(Some(ACTION_LOCKOUT_TRIGGERED), 50, 0)
        .await
        .expect("audit");
    assert!(!rows.is_empty(), "lockout triggers audited");
}

#[allow(clippy::too_many_lines, reason = "single flat force-kick scenario")]
#[tokio::test]
async fn force_kick_immediate_401_and_session_admin_routes() {
    let fx = fixture().await;
    let admin_token = "a".repeat(48);
    let admin = bootstrap_admin(&fx, "admin@example.com", &admin_token).await;
    let (admin_session, admin_csrf, resp) =
        login(fx.app.clone(), "admin@example.com", &admin_token).await;
    assert_eq!(resp.status(), StatusCode::OK, "{:?}", body_json(resp).await);

    // Open registration, then a victim account via the service.
    let settings = SecuritySettingsService::new(fx.db.clone());
    settings
        .update(
            &admin,
            Some(ip("127.0.0.1")),
            &SecuritySettingsPatch {
                registration_mode: Some(RegistrationMode::Open),
                ..Default::default()
            },
        )
        .await
        .expect("open mode");
    let victim_password = "victim-password-long-enough";
    let reg = RegistrationService::new(fx.db.clone());
    let victim = reg
        .register(
            "victim@example.com",
            &relvo_crypto::Zeroizing::new(victim_password.to_owned()),
            None,
            ip("127.0.0.1"),
            Utc::now(),
        )
        .await
        .expect("register victim");
    let (victim_session, victim_csrf, resp) =
        login(fx.app.clone(), "victim@example.com", victim_password).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Victim lists own sessions; body carries no token material.
    let resp = send(
        fx.app.clone(),
        "GET",
        "/auth/sessions",
        Some(&victim_session),
        None,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body_text = serde_json::to_string(&body_json(resp).await).expect("body text");
    assert!(body_text.contains("user_id"), "session listed: {body_text}");
    assert!(!body_text.contains(&victim_session), "raw token leaked");
    assert!(!body_text.contains("token_hash"), "token_hash leaked");
    assert!(!body_text.contains("csrf_hash"), "csrf_hash leaked");

    // Victim cannot list the admin's sessions.
    let path = format!("/auth/sessions?user_id={}", admin.user_id);
    let resp = send(
        fx.app.clone(),
        "GET",
        &path,
        Some(&victim_session),
        None,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Admin lists victim sessions.
    let path = format!("/auth/sessions?user_id={}", victim.user_id);
    let resp = send(
        fx.app.clone(),
        "GET",
        &path,
        Some(&admin_session),
        None,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let listed = body_json(resp).await;
    assert_eq!(listed["data"][0]["user_id"], victim.user_id.to_string());

    // Admin force-kicks the victim; next /me is immediately 401.
    let resp = send(
        fx.app.clone(),
        "POST",
        "/auth/sessions/revoke-all",
        Some(&admin_session),
        Some(&admin_csrf),
        Some(serde_json::json!({"user_id": victim.user_id})),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{:?}", body_json(resp).await);
    let resp = send(
        fx.app.clone(),
        "GET",
        "/auth/me",
        Some(&victim_session),
        None,
        None,
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "force-kick immediate"
    );
    // Kicker's own session survives.
    let resp = send(
        fx.app.clone(),
        "GET",
        "/auth/me",
        Some(&admin_session),
        None,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Audit records the force-kick against the victim.
    let audit = AuditService::new(fx.db.clone());
    let kicks = audit
        .query(Some(ACTION_SESSION_FORCE_KICKED), 10, 0)
        .await
        .expect("audit");
    assert_eq!(kicks.len(), 1);
    assert_eq!(kicks[0].target_user_id, Some(victim.user_id));
    assert_eq!(kicks[0].actor_user_id, Some(admin.user_id));

    // Single-session revoke (own) also takes effect at once.
    let (victim_session2, victim_csrf2, resp) =
        login(fx.app.clone(), "victim@example.com", victim_password).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = send(
        fx.app.clone(),
        "GET",
        "/auth/sessions",
        Some(&victim_session2),
        None,
        None,
    )
    .await;
    let listed = body_json(resp).await;
    let sid = listed["data"][0]["id"]
        .as_str()
        .expect("session id")
        .to_owned();
    let resp = send(
        fx.app.clone(),
        "DELETE",
        &format!("/auth/sessions/{sid}"),
        Some(&victim_session2),
        Some(&victim_csrf2),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "{:?}", body_json(resp).await);
    let resp = send(
        fx.app.clone(),
        "GET",
        "/auth/me",
        Some(&victim_session2),
        None,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let _ = victim_csrf;
    let _ = ROLE_USER;
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "single flat invite/registration scenario"
)]
async fn invite_consume_once_modes_and_expired_invite() {
    let fx = fixture().await;
    let admin = bootstrap_admin(&fx, "admin@example.com", &"b".repeat(48)).await;
    let settings = SecuritySettingsService::new(fx.db.clone());
    let invites =
        InviteService::with_authorizer(fx.db.clone(), Some(Arc::new(WebSessionAuthorizer)));
    let reg = RegistrationService::new(fx.db.clone());
    let password = relvo_crypto::Zeroizing::new("long-enough-password-1".to_owned());
    let peer = ip("127.0.0.1");
    let now = Utc::now();

    // Default mode is admin_only (closed): registration refused.
    assert_eq!(
        settings.registration_mode().await.expect("mode"),
        RegistrationMode::AdminOnly
    );
    let err = reg
        .register("early@example.com", &password, None, peer, now)
        .await
        .expect_err("closed mode");
    assert_eq!(err.code, ErrorCode::Forbidden);

    // Invite-only mode.
    settings
        .update(
            &admin,
            Some(peer),
            &SecuritySettingsPatch {
                registration_mode: Some(RegistrationMode::InviteOnly),
                ..Default::default()
            },
        )
        .await
        .expect("invite mode");

    // Ordinary user cannot mint invites.
    let plain = AuthSubject {
        user_id: Uuid::new_v4(),
        role: ROLE_USER.to_owned(),
        tenant_id: None,
        scopes: scopes_for_role(ROLE_USER),
        auth_method: "cookie-session".to_owned(),
    };
    assert!(invites.create(&plain, Some(peer)).await.is_err());

    let created = invites.create(&admin, Some(peer)).await.expect("invite");
    let code = (*created.code).clone();
    assert!(code.starts_with("relvo_invite_"));
    let rendered = format!("{created:?}");
    assert!(!rendered.contains(&code), "invite plaintext in Debug");

    // Wrong code and missing code are refused generically.
    assert!(
        reg.register(
            "new@example.com",
            &password,
            Some(&relvo_crypto::Zeroizing::new(
                "relvo_invite_deadbeef".to_owned()
            )),
            peer,
            now,
        )
        .await
        .is_err()
    );
    assert!(
        reg.register("new@example.com", &password, None, peer, now)
            .await
            .is_err()
    );

    // Correct code registers exactly once.
    let out = reg
        .register("new@example.com", &password, Some(&created.code), peer, now)
        .await
        .expect("register with invite");
    assert_eq!(out.email_norm, "new@example.com");
    assert!(
        reg.register(
            "second@example.com",
            &password,
            Some(&created.code),
            peer,
            now,
        )
        .await
        .is_err()
    );
    // Duplicate email also fails generically.
    assert!(
        reg.register("new@example.com", &password, None, peer, now)
            .await
            .is_err()
    );

    // Expired invite is refused.
    let expiring = invites.create(&admin, Some(peer)).await.expect("invite2");
    {
        use relvo_panel_core::security::entities::invite_code;
        use sea_orm::{ActiveModelTrait, Set};
        let mut am: invite_code::ActiveModel = invite_code::Entity::find_by_id(expiring.id)
            .one(&fx.db)
            .await
            .expect("find")
            .expect("row")
            .into();
        am.expires_at = Set(Some(now - Duration::hours(1)));
        am.update(&fx.db).await.expect("expire");
    }
    assert!(
        reg.register(
            "late@example.com",
            &password,
            Some(&expiring.code),
            peer,
            now,
        )
        .await
        .is_err()
    );

    // Open mode: HTTP registration route works and login follows.
    settings
        .update(
            &admin,
            Some(peer),
            &SecuritySettingsPatch {
                registration_mode: Some(RegistrationMode::Open),
                ..Default::default()
            },
        )
        .await
        .expect("open mode");
    let resp = send(
        fx.app.clone(),
        "POST",
        "/auth/register",
        None,
        None,
        Some(serde_json::json!({
            "email": "http-user@example.com",
            "password": (*password).clone(),
        })),
    )
    .await;
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "{:?}",
        body_json(resp).await
    );
    let (_s, _c, resp) = login(fx.app.clone(), "http-user@example.com", &password).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "single flat settings/audit scenario")]
async fn settings_persistence_roundtrip_and_audit_hygiene() {
    let fx = fixture().await;
    let admin_password = "c".repeat(48);
    let admin = bootstrap_admin(&fx, "admin@example.com", &admin_password).await;
    let peer = ip("127.0.0.1");

    // m0040 tables exist after the full migration chain.
    for table in [
        "login_lockout",
        "security_event",
        "invite_code",
        "security_setting",
    ] {
        let found = fx
            .db
            .query_one_raw(Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                format!("SELECT name FROM sqlite_master WHERE type='table' AND name='{table}'"),
            ))
            .await
            .expect("table probe");
        assert!(found.is_some(), "table {table} exists");
    }

    let settings = SecuritySettingsService::new(fx.db.clone());
    let updated = settings
        .update(
            &admin,
            Some(peer),
            &SecuritySettingsPatch {
                registration_mode: Some(RegistrationMode::InviteOnly),
                invite_ttl_hours: Some(48),
                alert_tg_enabled: Some(true),
                alert_tg_chat_id: Some(Some("424242".to_owned())),
                alert_webhook_enabled: Some(true),
                alert_webhook_url: Some(Some("https://hooks.example.com/alerts".to_owned())),
                alert_smtp_enabled: Some(true),
                alert_smtp_host: Some(Some("mail.example.com".to_owned())),
                alert_smtp_port: Some(2525),
                alert_smtp_from: Some(Some("relvo@example.com".to_owned())),
                alert_smtp_to: Some(Some("ops@example.com".to_owned())),
                ..Default::default()
            },
        )
        .await
        .expect("settings update");

    // Roundtrip through a fresh service instance (DB-persisted).
    let reread = SecuritySettingsService::new(fx.db.clone())
        .get()
        .await
        .expect("reread");
    assert_eq!(reread, updated);
    assert_eq!(reread.registration_mode, RegistrationMode::InviteOnly);
    assert_eq!(reread.invite_ttl_hours, 48);
    assert_eq!(reread.alert_smtp_port, 2525);

    // Validation rejects bad values.
    assert!(
        settings
            .update(
                &admin,
                Some(peer),
                &SecuritySettingsPatch {
                    invite_ttl_hours: Some(0),
                    ..Default::default()
                },
            )
            .await
            .is_err()
    );
    assert!(
        settings
            .update(
                &admin,
                Some(peer),
                &SecuritySettingsPatch {
                    alert_webhook_url: Some(Some("http://hooks.example.com/alerts".to_owned())),
                    ..Default::default()
                },
            )
            .await
            .is_err()
    );
    assert!(
        settings
            .update(
                &admin,
                Some(peer),
                &SecuritySettingsPatch {
                    alert_webhook_url: Some(Some(
                        "https://169.254.169.254/latest/meta-data".to_owned()
                    )),
                    ..Default::default()
                },
            )
            .await
            .is_err()
    );

    // Audit detail sanitizer refuses credential-shaped keys.
    let audit = AuditService::new(fx.db.clone());
    assert!(
        audit
            .record(
                Some(admin.user_id),
                "test.action",
                None,
                None,
                Some(peer.to_string()),
                "success",
                Some(serde_json::json!({"password": "hunter2-secret"})),
            )
            .await
            .is_err()
    );
    // Value scan: credential-shaped string values are rejected
    // even under benign keys.
    for detail in [
        serde_json::json!({"note": "password=hunter2"}),
        serde_json::json!({"code": "relvo_invite_deadbeefcafe"}),
        serde_json::json!({"note": "Authorization: Bearer abc123"}),
    ] {
        assert!(
            audit
                .record(
                    Some(admin.user_id),
                    "test.action",
                    None,
                    None,
                    Some(peer.to_string()),
                    "success",
                    Some(detail),
                )
                .await
                .is_err(),
            "value-shaped credential detail must be rejected"
        );
    }
    // SMTP port-only change now counts as an alert-config change.
    let alert_rows = |audit: std::sync::Arc<AuditService>| async move {
        audit
            .query(
                Some(relvo_panel_core::security::audit::ACTION_ALERT_CONFIG_UPDATED),
                50,
                0,
            )
            .await
            .expect("alert audit")
            .len()
    };
    let before = alert_rows(audit.clone()).await;
    settings
        .update(
            &admin,
            Some(peer),
            &SecuritySettingsPatch {
                alert_smtp_port: Some(2526),
                ..Default::default()
            },
        )
        .await
        .expect("smtp port patch");
    assert!(
        alert_rows(audit.clone()).await > before,
        "smtp port change audited as alert config"
    );

    // No audited row may contain the admin password (or other secrets).
    let rows = audit.query(None, 200, 0).await.expect("audit rows");
    let Some(_first_row) = rows.first() else {
        panic!("audit rows expected");
    };
    let dump: String = rows
        .iter()
        .map(|r| format!("{r:?} {}", r.detail.clone().unwrap_or(Value::Null)))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!dump.contains(&admin_password), "password in audit dump");
    assert!(
        !dump.contains("hunter2-secret"),
        "rejected detail persisted"
    );
    assert!(!dump.contains("token_hash"), "token hash in audit dump");
}

async fn fake_alert_server(expected: usize) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake");
    let addr = listener.local_addr().expect("addr");
    let captured: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = captured.clone();
    tokio::spawn(async move {
        for _ in 0..expected {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let text = String::from_utf8_lossy(&buf).into_owned();
                if let Some(pos) = text.find("\r\n\r\n") {
                    let want = text[pos + 4..]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if text.len() >= pos + 4 + want {
                        break;
                    }
                }
                if tokio::time::Instant::now() > deadline {
                    break;
                }
                match tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    stream.read(&mut chunk),
                )
                .await
                {
                    Ok(Ok(0) | Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n.min(chunk.len())]),
                }
            }
            sink.lock()
                .expect("sink")
                .push(String::from_utf8_lossy(&buf).into_owned());
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}")
                .await;
            let _ = stream.shutdown().await;
        }
    });
    (addr, captured)
}

#[expect(deprecated, reason = "panel binary installs ring the same way in main")]
fn install_alert_provider() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        rustls::crypto::ring::default_provider()
            .install_default()
            .expect("alert test provider");
    });
}

#[tokio::test]
async fn legacy_smtp_policy_error_does_not_suppress_valid_http_alerts() {
    install_alert_provider();
    let smtp = TcpListener::bind("127.0.0.1:0").await.expect("local relay");
    let relay = smtp.local_addr().expect("relay address");
    let event = AlertEvent {
        event_type: "quota_alert".into(),
        title: "Relvo alert".into(),
        message: "Quota reached".into(),
        occurred_at_unix: 123,
    };
    // Port 25 was accepted by legacy settings. Separately prove that
    // the HTTP loopback exception cannot let an SMTP connection through.
    for (host, port) in [
        ("relay.example.invalid".to_owned(), 25),
        (relay.ip().to_string(), i32::from(relay.port())),
    ] {
        let settings = SecuritySettings {
            alert_smtp_enabled: true,
            alert_smtp_host: Some(host),
            alert_smtp_port: port,
            alert_smtp_from: Some("panel@example.invalid".into()),
            alert_smtp_to: Some("ops@example.invalid".into()),
            alert_webhook_enabled: true,
            alert_webhook_url: Some("https://hooks.example.invalid/alert".into()),
            alert_tg_enabled: true,
            alert_tg_chat_id: Some("42".into()),
            ..SecuritySettings::default()
        };
        let invalid = relvo_panel_core::security::settings_patch::validate_settings(&settings)
            .expect_err("new settings reject blocked SMTP");
        assert_eq!(invalid.code, ErrorCode::SsrfBlocked);
        let token = relvo_crypto::Zeroizing::new("123456:TEST-BOT-TOKEN".to_owned());
        let mut config = AlertConfig::from_settings(&settings, Some(token), None);
        let (addr, captured) = fake_alert_server(2).await;
        config.allow_loopback_http = true;
        config.tg_api_base = format!("http://{addr}");
        config.webhook_url = Some(format!("http://{addr}/alert"));
        assert_eq!(
            config.validate().expect_err("strict validation").code,
            invalid.code
        );

        let notifier = if port == 25 {
            Notifier::new(config)
        } else {
            Notifier::with_client(
                config,
                reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .expect("client"),
            )
        }
        .expect("webhook remains usable");
        let report = notifier.dispatch(&event).await;
        assert!(report.webhook_attempted);
        assert!(report.telegram_attempted);
        assert!(report.smtp_attempted);
        assert_eq!(report.errors, ["smtp: Alert destination is not allowed"]);
        assert_eq!(
            notifier
                .send_smtp(&event)
                .await
                .expect_err("direct SMTP blocked")
                .code,
            invalid.code
        );
        let requests = captured.lock().expect("capture");
        assert_eq!(requests.len(), 2);
        assert!(requests[0].contains("/sendMessage "));
        assert!(requests[1].starts_with("POST /alert "));
        assert!(requests.iter().all(|r| r.contains("Quota reached")));
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), smtp.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "single flat alerts capture scenario")]
async fn alerts_webhook_telegram_loopback_capture_and_smtp_rejection() {
    install_alert_provider();
    // Production URL rules (no client needed).
    assert!(validate_alert_url("https://hooks.example.com/x", false).is_ok());
    let blocked = validate_alert_url("https://169.254.169.254/latest/meta-data", false)
        .expect_err("metadata blocked");
    assert_eq!(blocked.code, ErrorCode::SsrfBlocked);
    assert!(validate_alert_url("http://hooks.example.com/x", false).is_err());
    assert!(validate_alert_url("http://127.0.0.1:9000/x", false).is_err());
    assert!(validate_alert_url("https://metadata.google.internal/x", false).is_err());
    // Trailing-dot FQDN forms and *.localhost must not bypass.
    assert!(validate_alert_url("https://metadata.google.internal./x", false).is_err());
    assert!(validate_alert_url("https://localhost./x", false).is_err());
    assert!(validate_alert_url("https://foo.localhost/x", false).is_err());
    assert!(validate_alert_url("http://foo.localhost:8080/x", false).is_err());
    assert!(validate_alert_url("https://metadata./x", false).is_err());

    // Event types subscribed to by the notifier.
    assert!(ALERT_EVENT_TYPES.contains(&"quota_exceeded"));
    assert!(ALERT_EVENT_TYPES.contains(&"node_quota_fused"));
    assert!(ALERT_EVENT_TYPES.contains(&"route_reactivated"));
    assert!(!ALERT_EVENT_TYPES.contains(&"route.changed"));
    let panel = PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: "quota_exceeded".to_owned(),
        actor_id: None,
        payload: serde_json::json!({
            "route_id": Uuid::new_v4(), "traffic_used_bytes": 100,
            "traffic_limit_bytes": 100, "grant_exhausted": true,
        }),
        occurred_at_unix: 123,
    };
    assert!(alert_event_from_panel(&panel).is_some());
    let boring = PanelEvent {
        event_type: "route.changed".to_owned(),
        ..panel.clone()
    };
    assert!(alert_event_from_panel(&boring).is_none());

    let (addr, captured) = fake_alert_server(2).await;
    let bot_token = relvo_crypto::Zeroizing::new("123456:TEST-BOT-TOKEN".to_owned());
    let hook_secret = relvo_crypto::Zeroizing::new("hook-secret-value".to_owned());
    let config = AlertConfig {
        tg_enabled: true,
        tg_chat_id: Some("424242".to_owned()),
        tg_bot_token: Some(bot_token),
        tg_api_base: format!("http://{addr}"),
        webhook_enabled: true,
        webhook_url: Some(format!("http://{addr}/hook")),
        webhook_secret: Some(hook_secret),
        smtp_enabled: true,
        smtp: Some(SmtpConfig {
            host: "relay.example.invalid".to_owned(),
            port: 587,
            from: "relvo@example.com".to_owned(),
            to: "ops@example.com".to_owned(),
        }),
        allow_loopback_http: true,
    };
    let notifier = Notifier::new(config).expect("notifier build");
    let rendered = format!("{notifier:?}");
    assert!(!rendered.contains("TEST-BOT-TOKEN"), "bot token in Debug");
    assert!(
        !rendered.contains("hook-secret-value"),
        "hook secret in Debug"
    );

    let event = AlertEvent {
        event_type: "quota_exceeded".to_owned(),
        title: "Relvo alert: quota_exceeded\r\nBcc: injected@example.invalid".to_owned(),
        message: "route r-1 exceeded quota".to_owned(),
        occurred_at_unix: 456,
    };
    let report = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        notifier.dispatch(&event),
    )
    .await
    .expect("dispatch in time");
    assert!(report.telegram_attempted);
    assert!(report.webhook_attempted);
    // A malformed SMTP header is rejected before DNS without affecting
    // either HTTP delivery. Do not include the title in the report.
    assert!(report.smtp_attempted);
    assert_eq!(report.errors, ["smtp: invalid SMTP subject"]);

    let requests = captured.lock().expect("captured").clone();
    assert_eq!(
        requests.len(),
        2,
        "telegram + webhook captured: {requests:?}"
    );
    let tg = &requests[0];
    assert!(
        tg.contains("/bot123456:TEST-BOT-TOKEN/sendMessage"),
        "tg path: {tg}"
    );
    assert!(tg.contains("\"chat_id\":\"424242\""), "tg chat: {tg}");
    assert!(tg.contains("quota_exceeded"), "tg text: {tg}");
    let hook = &requests[1];
    let hook_lower = hook.to_ascii_lowercase();
    assert!(
        hook_lower.contains("authorization: bearer hook-secret-value"),
        "hook auth: {hook}"
    );
    assert!(
        hook.contains("\"event_type\":\"quota_exceeded\""),
        "hook payload: {hook}"
    );
    assert!(hook.contains("\"occurred_at_unix\":456"), "hook ts: {hook}");
    // The secrets appear ONLY on their own wire requests above;
    // the notifier Debug (asserted) and report errors stay clean.
    assert!(
        report
            .errors
            .iter()
            .all(|e| !e.contains("TEST-BOT-TOKEN") && !e.contains("hook-secret")),
        "secrets in report errors: {:?}",
        report.errors
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "single flat concurrency scenario")]
async fn lockout_concurrent_failures_are_atomic() {
    let fx = fixture().await;
    let service = LoginLockoutService::new(fx.db.clone());
    let email = "burst@example.com";
    let peer = ip("198.51.100.23");
    let t0 = Utc::now();

    // 4 parallel failures: each increment must land exactly once.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let svc = service.clone();
        handles.push(tokio::spawn(async move {
            svc.record_failure(email, peer, t0).await
        }));
    }
    for h in handles {
        h.await.expect("join").expect("record_failure ok");
    }
    let st = service
        .state(KIND_ACCOUNT, email)
        .await
        .expect("state")
        .expect("row");
    assert_eq!(st.failure_count, 4, "no lost increments under concurrency");
    assert_eq!(st.locked_until, None);

    // 16 more in parallel (20 total): zero errors, exactly one
    // tier-1 lock, and the IP tier (threshold 20) locks too.
    let mut handles = Vec::new();
    for _ in 0..16 {
        let svc = service.clone();
        handles.push(tokio::spawn(async move {
            svc.record_failure(email, peer, t0).await
        }));
    }
    for h in handles {
        h.await.expect("join").expect("record_failure ok");
    }
    let st = service
        .state(KIND_ACCOUNT, email)
        .await
        .expect("state")
        .expect("row");
    assert_eq!(st.lockout_count, 1);
    assert_eq!(st.locked_until, Some(t0 + Duration::minutes(15)));
    assert!(service.check_at(email, peer, t0).await.is_err());
    let ip_st = service
        .state(KIND_IP, &peer.to_string())
        .await
        .expect("ip state")
        .expect("ip row");
    assert_eq!(ip_st.lockout_count, 1, "ip tier locked at 20");
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "single flat HTTP bad-invite scenario"
)]
async fn bad_invite_http_bump_without_stall() {
    let fx = fixture().await;
    let admin = bootstrap_admin(&fx, "admin@example.com", &"d".repeat(48)).await;
    let peer = ip("127.0.0.1");
    SecuritySettingsService::new(fx.db.clone())
        .update(
            &admin,
            Some(peer),
            &SecuritySettingsPatch {
                registration_mode: Some(RegistrationMode::InviteOnly),
                ..Default::default()
            },
        )
        .await
        .expect("invite mode");

    let started = std::time::Instant::now();
    let resp = send(
        fx.app.clone(),
        "POST",
        "/auth/register",
        None,
        None,
        Some(serde_json::json!({
            "email": "attacker@example.com",
            "password": "long-enough-password-1",
            "invite_code": "relvo_invite_deadbeefdeadbeef",
        })),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "bad-invite path must not stall on txn-held lock: {elapsed:?}"
    );

    // Deferred post-rollback bump landed on a free connection:
    // exactly one account failure recorded, no user created.
    let lockout = LoginLockoutService::new(fx.db.clone());
    let st = lockout
        .state(KIND_ACCOUNT, "attacker@example.com")
        .await
        .expect("state")
        .expect("bump row");
    assert_eq!(st.failure_count, 1);
    let exists = user_entity::Entity::find()
        .filter(user_entity::Column::Email.eq("attacker@example.com".to_owned()))
        .one(&fx.db)
        .await
        .expect("user probe");
    assert!(exists.is_none(), "bad invite must not create a user");
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "single flat concurrent settings scenario"
)]
async fn settings_concurrent_disjoint_patches_both_survive() {
    let fx = fixture().await;
    let admin = bootstrap_admin(&fx, "admin@example.com", &"e".repeat(48)).await;
    let peer = ip("127.0.0.1");
    let svc_a = SecuritySettingsService::new(fx.db.clone());
    let svc_b = SecuritySettingsService::new(fx.db.clone());
    let patch_a = SecuritySettingsPatch {
        registration_mode: Some(RegistrationMode::InviteOnly),
        ..Default::default()
    };
    let patch_b = SecuritySettingsPatch {
        alert_webhook_enabled: Some(true),
        alert_webhook_url: Some(Some("https://hooks.example.com/alerts".to_owned())),
        alert_smtp_port: Some(2525),
        ..Default::default()
    };
    // Handler-level concurrency: two admins PUT disjoint fields at
    // once. Column-scoped persistence must merge, not lose either.
    let (res_a, res_b) = tokio::join!(
        svc_a.update(&admin, Some(peer), &patch_a),
        svc_b.update(&admin, Some(peer), &patch_b),
    );
    res_a.expect("patch A");
    res_b.expect("patch B");
    let final_settings = SecuritySettingsService::new(fx.db.clone())
        .get()
        .await
        .expect("final");
    assert_eq!(
        final_settings.registration_mode,
        RegistrationMode::InviteOnly
    );
    assert_eq!(
        final_settings.alert_webhook_url.as_deref(),
        Some("https://hooks.example.com/alerts")
    );
    assert!(final_settings.alert_webhook_enabled);
    assert_eq!(final_settings.alert_smtp_port, 2525);
}

#[tokio::test]
async fn unlock_clears_wired_limiter_tiers_and_clear_is_idempotent() {
    // An admin unlock must clear
    // the login limiter's tier too, or the login path's
    // `limiter.reserve` keeps refusing (429) the unlocked subject.
    let fx = fixture().await;
    let admin = bootstrap_admin(&fx, "admin@example.com", &"c".repeat(48)).await;
    let limiter = LoginLimiter::new(fx.db.clone());
    let service = LoginLockoutService::with_limiter(fx.db.clone(), Some(limiter.clone()));
    let peer = ip("198.51.100.23");
    let email = "unlock-victim@example.com";
    let now = Utc::now();

    // Five failures lock the account and exhaust the limiter's
    // per-email tier (record_failure feeds the wired limiter).
    for _ in 0..5 {
        service
            .record_failure(email, peer, now)
            .await
            .expect("record failure");
    }
    assert!(
        service.check_at(email, peer, now).await.is_err(),
        "account locked"
    );
    assert!(
        limiter.check(email, peer).await.is_err(),
        "per-email limiter tier exhausted"
    );
    assert!(
        limiter.reserve(email, peer).await.is_err(),
        "reserve refused while tier exhausted"
    );

    // Account unlock clears the per-email limiter tier: the next
    // check/reserve (the login path) passes immediately.
    service
        .unlock_account(&admin, email, Some(peer))
        .await
        .expect("unlock account");
    limiter
        .check(email, peer)
        .await
        .expect("per-email tier cleared by unlock");
    limiter
        .reserve(email, peer)
        .await
        .expect("reserve passes after unlock");

    // Per-IP tier: 20 failures from one peer exhaust it for every
    // account; an IP unlock clears it.
    let bad_ip = ip("203.0.113.7");
    for i in 0..20 {
        limiter
            .record(&format!("spray{i}@example.com"), bad_ip, false)
            .await
            .expect("record spray failure");
    }
    assert!(
        limiter.check("fresh@example.com", bad_ip).await.is_err(),
        "per-IP limiter tier exhausted"
    );
    service
        .unlock_ip(&admin, bad_ip, Some(peer))
        .await
        .expect("unlock ip");
    limiter
        .check("fresh@example.com", bad_ip)
        .await
        .expect("per-IP tier cleared by unlock");

    // Clearing unknown subjects is a no-op, and re-unlocking an
    // already-unlocked subject stays a success.
    limiter
        .clear_email("nobody@example.com")
        .await
        .expect("clear unknown email");
    limiter
        .clear_ip(ip("192.0.2.55"))
        .await
        .expect("clear unknown ip");
    service
        .unlock_account(&admin, "nobody@example.com", Some(peer))
        .await
        .expect("unlock unknown account");
    service
        .unlock_account(&admin, email, Some(peer))
        .await
        .expect("second unlock account");
    limiter
        .check(email, peer)
        .await
        .expect("still clear after repeated unlock");
}

#[tokio::test]
async fn unlock_clear_side_effects_are_tier_specific() {
    // Failure rows are shared by
    // the per-email/per-IP/global tallies, so deleting one tier's
    // rows necessarily moves the shared tallies. `clear_email(A)`
    // deletes only A's rows: a peer sharing the IP regains IP
    // headroom, but B's own per-email tier is untouched.
    // `clear_ip` deletes every row from the IP, which also drops
    // other accounts' per-email failures recorded from that IP.
    // Both operations are admin-only and audited at the lockout
    // service layer; neither clears the global backstop directly
    // (it only loses the deleted rows' contribution).
    let fx = fixture().await;
    let limiter = LoginLimiter::new(fx.db.clone());
    let shared = ip("203.0.113.21");
    let a = "tag-a@example.com";
    let b = "tag-b@example.com";
    for _ in 0..5 {
        limiter.record(a, shared, false).await.expect("record a");
    }
    for _ in 0..15 {
        limiter.record(b, shared, false).await.expect("record b");
    }
    // IP tier exhausted (5 + 15 = 20) for a fresh account.
    assert!(
        limiter.check("fresh@example.com", shared).await.is_err(),
        "per-IP tier exhausted"
    );
    assert!(
        limiter.check(b, shared).await.is_err(),
        "b per-email tier exhausted"
    );

    limiter.clear_email(a).await.expect("clear a");
    limiter
        .check("fresh@example.com", shared)
        .await
        .expect("ip headroom restored by a-unlock");
    assert!(
        limiter.check(b, shared).await.is_err(),
        "b per-email tier unchanged by a-unlock"
    );

    limiter.clear_ip(shared).await.expect("clear ip");
    limiter
        .check(b, shared)
        .await
        .expect("b per-email rows gone via ip clear");
}

#[test]
fn operational_alerts_only_forward_valid_failure_fields() {
    use relvo_proto::v1::SyncState;
    let node = Uuid::new_v4();
    let route = Uuid::new_v4();
    let mut event = PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: "route.status".to_owned(),
        actor_id: None,
        payload: serde_json::json!({
            "node_id":node, "route_id":route, "version": 42,
            "sync_state": SyncState::Applied as i32,
            "error_code":"SECRET", "url":"https://SECRET.invalid",
        }),
        occurred_at_unix: 123,
    };
    assert!(alert_event_from_panel(&event).is_none());
    event.payload["sync_state"] = serde_json::json!(SyncState::Failed as i32);
    let alert = alert_event_from_panel(&event).expect("report failure");
    assert!(alert.message.contains(&route.to_string()));
    assert!(alert.message.contains(&node.to_string()));
    assert!(!alert.message.contains("SECRET"));
    event.payload["node_id"] = serde_json::json!("SECRET");
    assert!(alert_event_from_panel(&event).is_none());
    event.event_type = "node_offline".to_owned();
    assert!(alert_event_from_panel(&event).is_none());
    event.payload["node_id"] = serde_json::json!(node);
    let alert = alert_event_from_panel(&event).expect("offline");
    assert!(!alert.message.contains("SECRET"));
    event.event_type = "routes_expired".to_owned();
    assert!(alert_event_from_panel(&event).is_none());
    event.payload["count"] = serde_json::json!(2);
    assert_eq!(
        alert_event_from_panel(&event).expect("expired").message,
        "routes_expired\ncount=2"
    );
}

#[test]
fn quota_alerts_only_forward_documented_identifiers_counts_and_actions() {
    let node = Uuid::new_v4();
    let route = Uuid::new_v4();
    let mut event = PanelEvent {
        event_id: Uuid::new_v4(),
        event_type: String::new(),
        actor_id: None,
        payload: serde_json::json!({
            "node_id": node, "action": "drain", "counted_quota_bytes": "18446744073709551616",
            "monthly_traffic_limit_bytes": 5000, "unrelated": "SECRET",
        }),
        occurred_at_unix: 123,
    };
    for kind in ["node_quota_alert", "node_quota_no_new", "node_quota_fused"] {
        event.event_type = kind.to_owned();
        let alert = alert_event_from_panel(&event).expect("monthly alert");
        assert!(alert.message.contains(&node.to_string()));
        assert!(alert.message.contains("18446744073709551616"));
        assert!(!alert.message.contains("SECRET"));
    }
    event.payload["counted_quota_bytes"] = serde_json::json!("SECRET");
    assert!(alert_event_from_panel(&event).is_none());
    event.payload = serde_json::json!({
        "route_id": route, "traffic_used_bytes": 1000, "traffic_limit_bytes": 999,
        "cutoff_mode": "graceful_drain", "overrun_bytes": 1, "grant_exhausted": true,
        "traffic_alert_pct": 80, "unrelated": "SECRET",
    });
    for kind in ["quota_alert", "quota_exceeded", "route_reactivated"] {
        event.event_type = kind.to_owned();
        let alert = alert_event_from_panel(&event).expect("rule alert");
        assert!(alert.message.contains(&route.to_string()));
        assert!(!alert.message.contains("SECRET"));
    }
    event.payload["route_id"] = serde_json::json!("SECRET");
    assert!(alert_event_from_panel(&event).is_none());
}

#[tokio::test]
async fn settings_roll_back_when_audit_append_fails() {
    let fx = fixture().await;
    let admin = bootstrap_admin(&fx, "admin@example.com", &"b".repeat(48)).await;
    let settings = SecuritySettingsService::new(fx.db.clone());
    let original = settings.get().await.expect("default settings");
    fx.db.execute_unprepared("CREATE TRIGGER deny_setting_event BEFORE INSERT ON security_event WHEN NEW.action = 'security.settings_updated' BEGIN SELECT RAISE(ABORT,'test'); END").await.expect("inject audit failure");
    let patch = SecuritySettingsPatch {
        registration_mode: Some(RegistrationMode::InviteOnly),
        invite_ttl_hours: Some(48),
        ..Default::default()
    };
    assert!(settings.update(&admin, None, &patch).await.is_err());
    assert_eq!(settings.get().await.expect("unchanged settings"), original);
    let row = fx
        .db
        .query_one_raw(Statement::from_string(
            sea_orm::DbBackend::Sqlite,
            "SELECT COUNT(*) AS n FROM security_event WHERE action='registration.mode_changed'",
        ))
        .await
        .expect("count mode changes")
        .expect("row");
    assert_eq!(row.try_get::<i64>("", "n").expect("event count"), 0);
}
