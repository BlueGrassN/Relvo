//! Integration tests for auth/session/CSRF/limiter/bootstrap,
//! CA issue → CRL revoke → verify, capabilities.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use relvo_panel_core::error::ErrorCode;
use relvo_panel_core::migration::Migrator;
use relvo_panel_core::routes::auth::csrf::{
    CSRF_COOKIE_NAME, CSRF_HEADER_NAME, SESSION_COOKIE_NAME,
};
use relvo_panel_core::services::auth::policy::{ROLE_SUPER_ADMIN, WebSessionAuthorizer};
use relvo_panel_core::services::auth::{AuthService, BootstrapOutcome, LoginLimiter, SessionStore};
use relvo_panel_core::services::ca::CaService;
use relvo_panel_core::services::ca::crl::verify_crl_update;
use relvo_panel_core::state::{AppState, connect_sqlite};
use relvo_panel_core::traits::*;
use sea_orm_migration::MigratorTrait;
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

#[path = "auth_ca/change_password.rs"]
mod change_password;

struct AllowAll;
#[async_trait::async_trait]
impl PolicyAuthorizer for AllowAll {
    async fn authorize(
        &self,
        _s: &AuthSubject,
        _a: AuthAction,
        _r: AuthResource,
        _o: Option<Uuid>,
    ) -> Result<(), relvo_panel_core::error::ApiError> {
        Ok(())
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
    dir: std::path::PathBuf,
    app: axum::Router,
}

async fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!("relvo-authca-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db_path = dir.join("panel.db");
    let db = connect_sqlite(&format!("sqlite://{}", db_path.display()))
        .await
        .expect("connect");
    Migrator::up(&db, None).await.expect("migrate");
    let sessions = SessionStore::new(db.clone());
    let limiter = LoginLimiter::new(db.clone());
    let mut state = AppState::new(
        db,
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(Bus),
        dir.join("secret").to_string_lossy().into_owned(),
    );
    state.session_store = Some(sessions);
    state.login_limiter = Some(limiter);
    let app = relvo_panel_core::routes::auth::router().with_state(state.clone());
    Fixture { state, dir, app }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json body")
}

fn set_cookies(resp: &axum::response::Response) -> Vec<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect()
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

async fn login_req(app: axum::Router, email: &str, password: &str) -> axum::response::Response {
    let req = Request::builder()
        .method("POST")
        .uri("/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"email": email, "password": password}).to_string(),
        ))
        .expect("request");
    app.oneshot(req).await.expect("oneshot")
}

#[tokio::test]
async fn sha256_known_vectors() {
    use relvo_panel_core::services::auth::sha256::sha256_hex;
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[tokio::test]
async fn bootstrap_once_only_random_password_login() {
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let outcome = auth
        .bootstrap_admin_if_empty("Admin@Example.com", None)
        .await
        .expect("bootstrap");
    let password = match outcome {
        BootstrapOutcome::CreatedWithRandomPassword(p) => p,
        BootstrapOutcome::CreatedFromInitToken => panic!("expected random password"),
    };
    assert!(password.len() >= 28);
    // Second bootstrap must fail closed.
    let second = auth
        .bootstrap_admin_if_empty("other@example.com", None)
        .await;
    assert!(second.is_err(), "second bootstrap must be rejected");
    // The generated password logs in.
    let resp = login_req(fx.app.clone(), "admin@example.com", &password).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    assert_eq!(json["data"]["role"], ROLE_SUPER_ADMIN);
    assert!(
        json["data"]["scopes"]
            .as_array()
            .expect("scopes")
            .iter()
            .any(|s| s == "speedtest:run")
    );
    assert!(
        json["data"]["scopes"]
            .as_array()
            .expect("scopes")
            .iter()
            .any(|s| s == "diag:run")
    );
    assert!(json.to_string().find(&*password).is_none());
}

#[tokio::test]
async fn bootstrap_init_token_path_and_short_token_rejected() {
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let short = relvo_crypto::Zeroizing::new("too-short".to_owned());
    assert!(
        auth.bootstrap_admin_if_empty("a@example.com", Some(&short))
            .await
            .is_err()
    );
    let token = relvo_crypto::Zeroizing::new("x".repeat(48));
    let outcome = auth
        .bootstrap_admin_if_empty("a@example.com", Some(&token))
        .await
        .expect("bootstrap token");
    assert!(matches!(outcome, BootstrapOutcome::CreatedFromInitToken));
    let resp = login_req(fx.app.clone(), "a@example.com", &"x".repeat(48)).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn bootstrap_rolls_back_account_and_workspace_on_membership_storage_failure() {
    use relvo_panel_core::entity::{user, workspace, workspace_member};
    use sea_orm::{ConnectionTrait, DbBackend, EntityTrait, PaginatorTrait, Statement};

    let fx = fixture().await;
    let db = &fx.state.db;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let token = relvo_crypto::Zeroizing::new(Uuid::new_v4().to_string());
    let old_workspaces = workspace::Entity::find()
        .count(db)
        .await
        .expect("workspace baseline");
    // Simulate a database failure on the *last* bootstrap write, in this
    // private SQLite fixture only. There must not be a half-created user.
    db.execute_raw(Statement::from_string(
        DbBackend::Sqlite,
        "CREATE TRIGGER fixture_membership_write_unavailable BEFORE INSERT ON workspace_member \
         BEGIN SELECT RAISE(ABORT, 'fixture membership storage failure'); END",
    ))
    .await
    .expect("install fixture");
    assert!(
        auth.bootstrap_admin_if_empty("admin@example.test", Some(&token))
            .await
            .is_err()
    );
    assert_eq!(user::Entity::find().count(db).await.expect("users"), 0);
    assert_eq!(
        workspace::Entity::find()
            .count(db)
            .await
            .expect("workspaces"),
        old_workspaces
    );
    assert_eq!(
        workspace_member::Entity::find()
            .count(db)
            .await
            .expect("memberships"),
        0
    );
    db.execute_raw(Statement::from_string(
        DbBackend::Sqlite,
        "DROP TRIGGER fixture_membership_write_unavailable",
    ))
    .await
    .expect("clear fixture");
    auth.bootstrap_admin_if_empty("admin@example.test", Some(&token))
        .await
        .expect("clean retry");
    let resp = login_req(fx.app, "admin@example.test", &token).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert!(body["data"]["tenant_id"].as_str().is_some());
}

#[tokio::test]
async fn login_failures_are_indistinguishable_and_lockout() {
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let token = relvo_crypto::Zeroizing::new("y".repeat(40));
    auth.bootstrap_admin_if_empty("victim@example.com", Some(&token))
        .await
        .expect("bootstrap");
    let wrong = login_req(fx.app.clone(), "victim@example.com", "wrong-password").await;
    let unknown = login_req(fx.app.clone(), "ghost@example.com", "wrong-password").await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    let wrong_json = body_json(wrong).await;
    let unknown_json = body_json(unknown).await;
    // Identical envelope fields (request_id is the only variable and
    // must be absent/short for these non-internal errors).
    assert_eq!(wrong_json["code"], unknown_json["code"]);
    assert_eq!(wrong_json["code"], ErrorCode::Unauthorized.as_str());
    assert_eq!(wrong_json["message"], unknown_json["message"]);
    assert_eq!(wrong_json["details"], unknown_json["details"]);

    // Exhaust the per-email budget (5 failures in window).
    for _ in 0..5 {
        let r = login_req(fx.app.clone(), "victim@example.com", "wrong-password").await;
        assert!(
            r.status() == StatusCode::UNAUTHORIZED || r.status() == StatusCode::TOO_MANY_REQUESTS
        );
    }
    let locked = login_req(fx.app.clone(), "victim@example.com", &"y".repeat(40)).await;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    let locked_json = body_json(locked).await;
    assert_eq!(locked_json["code"], ErrorCode::RateLimited.as_str());
}

#[tokio::test]
async fn session_me_logout_expiry_and_revoke() {
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let token = relvo_crypto::Zeroizing::new("z".repeat(44));
    auth.bootstrap_admin_if_empty("s@example.com", Some(&token))
        .await
        .expect("bootstrap");
    let resp = login_req(fx.app.clone(), "s@example.com", &"z".repeat(44)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookies = set_cookies(&resp);
    let session = cookie_value(&cookies, SESSION_COOKIE_NAME);
    let csrf = cookie_value(&cookies, CSRF_COOKIE_NAME);
    // Cookie flags: session HttpOnly, both SameSite=Lax.
    let session_cookie = cookies
        .iter()
        .find(|c| c.starts_with("relvo_session="))
        .expect("session cookie");
    assert!(session_cookie.contains("HttpOnly"), "{session_cookie}");
    assert!(session_cookie.contains("SameSite=Lax"), "{session_cookie}");
    let csrf_cookie = cookies
        .iter()
        .find(|c| c.starts_with("relvo_csrf="))
        .expect("csrf cookie");
    assert!(!csrf_cookie.contains("HttpOnly"), "{csrf_cookie}");

    let me_req = Request::builder()
        .uri("/auth/me")
        .header(header::COOKIE, format!("relvo_session={session}"))
        .body(Body::empty())
        .expect("req");
    let me_resp = fx.app.clone().oneshot(me_req).await.expect("oneshot");
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json = body_json(me_resp).await;
    assert_eq!(me_json["data"]["email"], Value::Null);
    assert!(me_json["data"].get("password_hash").is_none());

    // Logout without CSRF header -> 403.
    let logout_req = Request::builder()
        .method("POST")
        .uri("/auth/logout")
        .header(header::COOKIE, format!("relvo_session={session}"))
        .header(header::ORIGIN, "http://localhost")
        .header(header::HOST, "localhost")
        .body(Body::empty())
        .expect("req");
    let logout_resp = fx.app.clone().oneshot(logout_req).await.expect("oneshot");
    assert_eq!(logout_resp.status(), StatusCode::FORBIDDEN);

    // Logout with matching Origin (Host must equal origin host) + CSRF.
    let logout_req = Request::builder()
        .method("POST")
        .uri("/auth/logout")
        .header(header::COOKIE, format!("relvo_session={session}"))
        .header(header::ORIGIN, "http://localhost:8080")
        .header(header::HOST, "localhost:8080")
        .header(CSRF_HEADER_NAME, &csrf)
        .body(Body::empty())
        .expect("req");
    let logout_resp = fx.app.clone().oneshot(logout_req).await.expect("oneshot");
    assert_eq!(logout_resp.status(), StatusCode::OK);
    let cleared = set_cookies(&logout_resp);
    assert!(cleared.iter().any(|c| c.starts_with("relvo_session=")));

    // Session destroyed server-side.
    let me_req = Request::builder()
        .uri("/auth/me")
        .header(header::COOKIE, format!("relvo_session={session}"))
        .body(Body::empty())
        .expect("req");
    let me_resp = fx.app.clone().oneshot(me_req).await.expect("oneshot");
    assert_eq!(me_resp.status(), StatusCode::UNAUTHORIZED);

    // Revoke-all + expiry via short-TTL store.
    let outcome = auth
        .login(
            "s@example.com",
            "z".repeat(44).as_bytes(),
            "127.0.0.1".parse().expect("ip"),
            None,
        )
        .await
        .expect("login again");
    let uid = outcome.subject.user_id;
    let revoked = auth.revoke_all_for_user(uid).await.expect("revoke all");
    assert_eq!(revoked, 1);
    assert!(
        auth.sessions()
            .get_subject(&outcome.session.session_token)
            .await
            .expect("get")
            .is_none()
    );

    let short = SessionStore::with_ttl(fx.state.db.clone(), chrono::Duration::seconds(-1));
    let expired = short
        .create(&outcome.subject)
        .await
        .expect("create expired");
    assert!(
        short
            .get_subject(&expired.session_token)
            .await
            .expect("get expired")
            .is_none()
    );
}

#[tokio::test]
async fn csrf_origin_mismatch_rejected_login_origin_ok() {
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let token = relvo_crypto::Zeroizing::new("w".repeat(40));
    auth.bootstrap_admin_if_empty("c@example.com", Some(&token))
        .await
        .expect("bootstrap");
    // Foreign Origin on login -> 403.
    let req = Request::builder()
        .method("POST")
        .uri("/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::HOST, "panel.example")
        .body(Body::from(
            serde_json::json!({"email":"c@example.com","password":"w".repeat(40)}).to_string(),
        ))
        .expect("req");
    let resp = fx.app.clone().oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    // Matching origin passes origin check (login succeeds).
    let req = Request::builder()
        .method("POST")
        .uri("/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "https://panel.example")
        .header(header::HOST, "panel.example")
        .body(Body::from(
            serde_json::json!({"email":"c@example.com","password":"w".repeat(40)}).to_string(),
        ))
        .expect("req");
    let resp = fx.app.clone().oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    // Wrong CSRF token on logout -> 403 (via handler guard).
    let cookies = set_cookies(&resp);
    let session = cookie_value(&cookies, SESSION_COOKIE_NAME);
    let req = Request::builder()
        .method("POST")
        .uri("/auth/logout")
        .header(header::COOKIE, format!("relvo_session={session}"))
        .header(header::ORIGIN, "https://panel.example")
        .header(header::HOST, "panel.example")
        .header(CSRF_HEADER_NAME, "not-the-token")
        .body(Body::empty())
        .expect("req");
    let resp2 = fx.app.clone().oneshot(req).await.expect("oneshot");
    assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn capabilities_filtered_for_user_and_anonymous() {
    let fx = fixture().await;
    let req = Request::builder()
        .uri("/capabilities")
        .body(Body::empty())
        .expect("req");
    let resp = fx.app.clone().oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    let caps = json["data"]["capabilities"].as_array().expect("caps");
    assert!(caps.iter().any(|c| c == "ca.mtls"));
    assert!(!caps.iter().any(|c| c == "speedtest.run"));

    // Admin session sees speedtest.
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let token = relvo_crypto::Zeroizing::new("v".repeat(40));
    auth.bootstrap_admin_if_empty("cap@example.com", Some(&token))
        .await
        .expect("bootstrap");
    let login = login_req(fx.app.clone(), "cap@example.com", &"v".repeat(40)).await;
    let cookies = set_cookies(&login);
    let session = cookie_value(&cookies, SESSION_COOKIE_NAME);
    let req = Request::builder()
        .uri("/capabilities")
        .header(header::COOKIE, format!("relvo_session={session}"))
        .body(Body::empty())
        .expect("req");
    let resp = fx.app.clone().oneshot(req).await.expect("oneshot");
    let json = body_json(resp).await;
    let caps = json["data"]["capabilities"].as_array().expect("caps");
    assert!(caps.iter().any(|c| c == "speedtest.run"));
}

#[tokio::test]
async fn policy_authorizer_rules() {
    let authz = WebSessionAuthorizer;
    let user_id = Uuid::new_v4();
    let tenant = Uuid::new_v4();
    let user = AuthSubject {
        user_id,
        role: "user".to_owned(),
        tenant_id: Some(tenant),
        scopes: relvo_panel_core::services::auth::scopes_for_role("user"),
        auth_method: "cookie-session".to_owned(),
    };
    // Own resource allowed; foreign workspace denied; admin denied.
    assert!(
        authz
            .authorize(&user, AuthAction::Read, AuthResource::Node, Some(user_id))
            .await
            .is_ok()
    );
    assert!(
        authz
            .authorize(&user, AuthAction::Read, AuthResource::Node, Some(tenant))
            .await
            .is_ok()
    );
    assert!(
        authz
            .authorize(
                &user,
                AuthAction::Read,
                AuthResource::Node,
                Some(Uuid::new_v4())
            )
            .await
            .is_err()
    );
    assert!(
        authz
            .authorize(&user, AuthAction::Admin, AuthResource::System, None)
            .await
            .is_err()
    );
    assert!(
        authz
            .authorize(
                &user,
                AuthAction::Read,
                AuthResource::Billing,
                Some(user_id)
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn ca_issue_revoke_crl_verify_and_persistence() {
    let fx = fixture().await;
    let secret_dir = fx.dir.join("secret");
    let ca = CaService::load_or_create(fx.state.db.clone(), &secret_dir, "epoch-test-1")
        .await
        .expect("ca load");
    assert_ne!(ca.cluster_epoch(), "");
    assert_eq!(ca.panel_public_key_hex().len(), 64);
    // Master key file exists with restrictive perms.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(secret_dir.join("ca_master.key")).expect("meta");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    // Node keypair for enrollment.
    let node_key = relvo_crypto::ed25519::generate_keypair().expect("node key");
    let pub_hex = relvo_crypto::ed25519::public_key_to_hex(&node_key.verifying_key());
    let node_id = Uuid::new_v4();
    let issued = ca
        .issue_node_cert(node_id, &[], &[], &pub_hex)
        .await
        .expect("issue");
    assert!(issued.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(issued.ca_bundle_pem.contains("BEGIN CERTIFICATE"));
    assert_ne!(issued.serial_hex, "");
    assert!(issued.expires_at_unix > chrono::Utc::now().timestamp());

    // Fresh cert is not due for renewal (remaining ~30d > 29d threshold).
    let der = issued.cert_der.clone();
    let not_due = ca
        .renew_if_due(node_id, &issued.serial_hex, &der, &[], &[], &pub_hex)
        .await
        .expect("renew check");
    assert!(not_due.is_none());

    // Revoke -> epoch-bound CRL verifies; tampered epoch fails.
    let outcome = ca.revoke_serial(&issued.serial_hex).await.expect("revoke");
    assert_eq!(outcome.crl_update.cluster_epoch, ca.cluster_epoch());
    assert_eq!(outcome.crl_update.crl_version, 1);
    assert!(
        outcome
            .crl_update
            .revoked_serial_hex
            .contains(&issued.serial_hex)
    );
    let panel_pub =
        relvo_crypto::ed25519::public_key_from_hex(&ca.panel_public_key_hex()).expect("panel pub");
    verify_crl_update(&panel_pub, &outcome.crl_update, ca.cluster_epoch())
        .expect("epoch-bound verify");
    let mut tampered = outcome.crl_update.clone();
    tampered.cluster_epoch = "epoch-other".to_owned();
    assert!(verify_crl_update(&panel_pub, &tampered, ca.cluster_epoch()).is_err());
    let mut legacy = outcome.crl_update.clone();
    legacy.cluster_epoch = String::new();
    assert!(verify_crl_update(&panel_pub, &legacy, ca.cluster_epoch()).is_err());
    // Wrong trusted epoch (cross-epoch replay) rejected.
    assert!(verify_crl_update(&panel_pub, &outcome.crl_update, "epoch-other").is_err());
    // Non-canonical serials rejected: uppercase, duplicate, empty.
    let mut upper = outcome.crl_update.clone();
    upper.revoked_serial_hex = vec![issued.serial_hex.to_uppercase()];
    assert!(verify_crl_update(&panel_pub, &upper, ca.cluster_epoch()).is_err());
    let mut dup = outcome.crl_update.clone();
    dup.revoked_serial_hex.push(issued.serial_hex.clone());
    assert!(verify_crl_update(&panel_pub, &dup, ca.cluster_epoch()).is_err());
    let mut empty_serial = outcome.crl_update.clone();
    empty_serial.revoked_serial_hex = vec![String::new()];
    assert!(verify_crl_update(&panel_pub, &empty_serial, ca.cluster_epoch()).is_err());

    // Crypto verifier rejects the revoked cert, accepts pre-revoke state.
    let snapshot = ca.current_snapshot().expect("snapshot");
    let verifier = relvo_crypto::crl::CrlVerifier::new(panel_pub);
    verifier.update(&snapshot).expect("install snapshot");
    assert!(
        verifier
            .check_certificate_at(&der, chrono::Utc::now().timestamp())
            .is_err()
    );

    // Reload from DB + master key: same epoch/pubkey, revocation retained.
    let ca2 = CaService::load_or_create(fx.state.db.clone(), &secret_dir, "epoch-test-1")
        .await
        .expect("ca reload");
    assert_eq!(ca2.panel_public_key_hex(), ca.panel_public_key_hex());
    assert!(ca2.is_revoked(&issued.serial_hex));
    assert_eq!(ca2.crl_version(), 1);
    let renewed_after_revoke = ca2
        .renew_if_due(node_id, &issued.serial_hex, &der, &[], &[], &pub_hex)
        .await;
    assert!(renewed_after_revoke.is_err());
}

#[tokio::test]
async fn loopback_server_cookie_roundtrip() {
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let token = relvo_crypto::Zeroizing::new("u".repeat(40));
    auth.bootstrap_admin_if_empty("live@example.com", Some(&token))
        .await
        .expect("bootstrap");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let app = fx.app.clone();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    let client = reqwest_like_post(
        addr,
        "/auth/login",
        &serde_json::json!({"email":"live@example.com","password":"u".repeat(40)}).to_string(),
        &[],
    )
    .await;
    assert_eq!(client.0, 200);
    let session = cookie_value(&client.1, SESSION_COOKIE_NAME);
    let (status, _) = reqwest_like_get(addr, "/auth/me", &session).await;
    assert_eq!(status, 200);
    server.abort();
}

async fn reqwest_like_post(
    addr: SocketAddr,
    path: &str,
    body: &str,
    extra: &[(String, String)],
) -> (u16, Vec<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        use std::fmt::Write as _;
        let _ = write!(req, "{k}: {v}\r\n");
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    parse_http(&raw)
}

async fn reqwest_like_get(addr: SocketAddr, path: &str, session: &str) -> (u16, Vec<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nCookie: relvo_session={session}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    parse_http(&raw)
}

fn parse_http(raw: &[u8]) -> (u16, Vec<String>) {
    let text = String::from_utf8_lossy(raw);
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    let cookies = text
        .lines()
        .filter_map(|l| {
            let lower = l.to_lowercase();
            if lower.starts_with("set-cookie:") {
                Some(l["set-cookie:".len()..].trim().to_owned())
            } else {
                None
            }
        })
        .collect();
    (status, cookies)
}

// ---- Login, session, and certificate regression tests ----

#[tokio::test]
async fn concurrent_login_burst_respects_email_budget() {
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let token = relvo_crypto::Zeroizing::new("b".repeat(40));
    auth.bootstrap_admin_if_empty("burst@example.com", Some(&token))
        .await
        .expect("bootstrap");
    let barrier = Arc::new(tokio::sync::Barrier::new(10));
    let mut handles = Vec::new();
    for _ in 0..10 {
        let app = fx.app.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let resp = login_req(app, "burst@example.com", "wrong-password").await;
            resp.status()
        }));
    }
    let mut unauthorized = 0;
    let mut rate_limited = 0;
    for h in handles {
        match h.await.expect("task") {
            StatusCode::UNAUTHORIZED => unauthorized += 1,
            StatusCode::TOO_MANY_REQUESTS => rate_limited += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(
        unauthorized, 5,
        "per-email budget of 5 must hold under burst"
    );
    assert_eq!(rate_limited, 5);
}

#[tokio::test]
async fn login_flow_prunes_old_attempt_rows() {
    use sea_orm::{
        ActiveModelTrait as _, ColumnTrait as _, EntityTrait as _, PaginatorTrait as _,
        QueryFilter as _,
    };
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let token = relvo_crypto::Zeroizing::new("p".repeat(40));
    auth.bootstrap_admin_if_empty("prune@example.com", Some(&token))
        .await
        .expect("bootstrap");
    // Backdated spray residue (older than window + 1d).
    relvo_panel_core::entity::login_attempt::ActiveModel {
        id: sea_orm::Set(Uuid::new_v4()),
        email_norm: sea_orm::Set("prune@example.com".to_owned()),
        client_ip: sea_orm::Set("127.0.0.1".to_owned()),
        succeeded: sea_orm::Set(false),
        attempted_at: sea_orm::Set(chrono::Utc::now() - chrono::Duration::days(20)),
    }
    .insert(&fx.state.db)
    .await
    .expect("insert old row");
    let resp = login_req(fx.app.clone(), "prune@example.com", &"p".repeat(40)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cutoff = chrono::Utc::now() - chrono::Duration::days(16);
    let stale = relvo_panel_core::entity::login_attempt::Entity::find()
        .filter(relvo_panel_core::entity::login_attempt::Column::AttemptedAt.lt(cutoff))
        .count(&fx.state.db)
        .await
        .expect("count stale");
    assert_eq!(stale, 0, "login flow must prune rows older than window+1d");
}

#[tokio::test]
async fn concurrent_bootstrap_creates_exactly_one_super_admin() {
    use sea_orm::{ColumnTrait as _, EntityTrait as _, PaginatorTrait as _, QueryFilter as _};
    let fx = fixture().await;
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for email in ["one@example.com", "two@example.com"] {
        let auth = auth.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            let token = relvo_crypto::Zeroizing::new("t".repeat(40));
            barrier.wait().await;
            auth.bootstrap_admin_if_empty(email, Some(&token)).await
        }));
    }
    let mut oks = 0;
    let mut conflicts = 0;
    for h in handles {
        match h.await.expect("task") {
            Ok(_) => oks += 1,
            Err(e) if e.code == ErrorCode::Conflict => conflicts += 1,
            Err(e) => panic!("unexpected bootstrap error {e:?}"),
        }
    }
    assert_eq!(oks, 1);
    assert_eq!(conflicts, 1);
    let admins = relvo_panel_core::entity::user::Entity::find()
        .filter(relvo_panel_core::entity::user::Column::Role.eq("super_admin"))
        .count(&fx.state.db)
        .await
        .expect("count admins");
    assert_eq!(admins, 1);
}

#[tokio::test]
async fn csrf_session_cookie_without_store_fails_closed() {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::COOKIE,
        "relvo_session=some-token".parse().expect("cookie"),
    );
    let err = relvo_panel_core::routes::auth::csrf::validate_mutating_request(
        &axum::http::Method::POST,
        &headers,
        None,
        Some("some-token"),
    )
    .await;
    assert!(err.is_err(), "session cookie + no store must fail closed");
    assert_eq!(err.expect_err("err").code, ErrorCode::Forbidden);
}

#[tokio::test]
async fn concurrent_ca_revoke_and_issue_survive_reload() {
    let fx = fixture().await;
    let secret_dir = fx.dir.join("secret");
    let ca = CaService::load_or_create(fx.state.db.clone(), &secret_dir, "epoch-race-1")
        .await
        .expect("ca load");
    let node_key = relvo_crypto::ed25519::generate_keypair().expect("node key");
    let pub_hex = relvo_crypto::ed25519::public_key_to_hex(&node_key.verifying_key());
    let victim = ca
        .issue_node_cert(Uuid::new_v4(), &[], &[], &pub_hex)
        .await
        .expect("issue victim");
    let victim_serial = victim.serial_hex.clone();
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let revoke_handle = {
        let ca = ca.clone();
        let barrier = barrier.clone();
        let serial = victim_serial.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            let _ = ca.revoke_serial(&serial).await.expect("revoke");
        })
    };
    let mut issue_handles = Vec::new();
    for _ in 0..2 {
        let ca = ca.clone();
        let barrier = barrier.clone();
        let pub_hex = pub_hex.clone();
        issue_handles.push(tokio::spawn(async move {
            barrier.wait().await;
            ca.issue_node_cert(Uuid::new_v4(), &[], &[], &pub_hex)
                .await
                .expect("issue")
        }));
    }
    revoke_handle.await.expect("revoke task");
    let mut issued = Vec::new();
    for h in issue_handles {
        issued.push(h.await.expect("issue task"));
    }
    // Reload from disk: revocation + version + ledger must be durable.
    let ca2 = CaService::load_or_create(fx.state.db.clone(), &secret_dir, "epoch-race-1")
        .await
        .expect("ca reload");
    assert!(
        ca2.is_revoked(&victim_serial),
        "revoked serial must stay revoked after reload"
    );
    assert_eq!(
        ca2.crl_version(),
        1,
        "crl_version must be monotonic (single revoke)"
    );
    assert_eq!(ca2.current_crl_update().expect("crl").crl_version, 1);
    // Issued ledger entries from the race are durable (not revoked).
    for cert in &issued {
        assert!(!ca2.is_revoked(&cert.serial_hex));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn master_key_permissions_tightened_on_load() {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let fx = fixture().await;
    let secret_dir = fx.dir.join("secret-tighten");
    std::fs::create_dir_all(&secret_dir).expect("mkdir");
    let key_path = secret_dir.join("ca_master.key");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&key_path)
            .expect("write key");
        f.write_all(b"abababababababababababababababababababababababababababababababab\n")
            .expect("write");
    }
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let _ca = CaService::load_or_create(fx.state.db.clone(), &secret_dir, "epoch-tighten-1")
        .await
        .expect("ca load tightens");
    let mode = std::fs::metadata(&key_path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "existing master key must be tightened to 0600 on read"
    );
}

// ---- CA dual-sign rotation and certificate revocation ----

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "linear rotation scenario")]
#[allow(deprecated, reason = "Relvo selects the ring provider for musl builds")]
async fn ca_rotation_dual_bundle_verifies_old_and_new_certs() {
    use relvo_crypto::ca::{MtlsPeerPolicy, NodeCertificate, RootCa};
    use rustls::server::ServerConnection;
    use rustls::{ClientConnection, pki_types::ServerName};
    use std::io::Cursor;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fx = fixture().await;
    let secret_dir = fx.dir.join("secret");
    let ca = CaService::load_or_create(fx.state.db.clone(), &secret_dir, "epoch-rotate-1")
        .await
        .expect("ca load");
    let old_pem = ca.root_cert_pem();
    assert_eq!(ca.retiring_root_pem(), None);
    assert_eq!(ca.ca_bundle_pem(), old_pem);
    // Cert issued under the OLD root before rotation.
    let node_key = relvo_crypto::ed25519::generate_keypair().expect("node key");
    let pub_hex = relvo_crypto::ed25519::public_key_to_hex(&node_key.verifying_key());
    let node_id = Uuid::new_v4();
    let node_pkcs8 =
        relvo_panel_core::services::ca::storage::pkcs8_der_from_seed(node_key.as_bytes());
    let old_issued = ca
        .issue_node_cert(node_id, &["old.example".to_owned()], &[], &pub_hex)
        .await
        .expect("issue under old root");
    let old_server_cert =
        NodeCertificate::from_pem(&old_issued.cert_pem, &node_pkcs8).expect("old server cert");
    // Rotate: a fresh root becomes active, old becomes retiring.
    let new_root =
        Arc::new(RootCa::generate("Relvo Panel Root CA", chrono::Utc::now()).expect("new root"));
    let new_pem = new_root.certificate_pem();
    ca.rotate_to(new_root.clone()).await.expect("rotate");
    assert_eq!(ca.root_cert_pem(), new_pem);
    assert_eq!(ca.retiring_root_pem().as_deref(), Some(old_pem.as_str()));
    let bundle = ca.ca_bundle_pem();
    assert!(bundle.contains(&new_pem), "bundle carries new root");
    assert!(bundle.contains(&old_pem), "bundle carries retiring root");
    assert_eq!(
        relvo_crypto::provisioned::ca_roots(&bundle)
            .expect("strict roots parse")
            .roots
            .len(),
        2
    );
    // Certs issued under the NEW root after rotation.
    let new_issued = ca
        .issue_node_cert(node_id, &["new.example".to_owned()], &[], &pub_hex)
        .await
        .expect("issue under new root");
    assert_eq!(new_issued.ca_bundle_pem, bundle);
    // mTLS handshake both ways against the dual bundle: the
    // old-root server cert and a new-root client cert verify.
    let verifier = relvo_crypto::crl::CrlVerifier::new(ca.panel_verifying_key());
    verifier
        .update(&ca.current_snapshot().expect("snapshot"))
        .expect("install snapshot");
    let policy = MtlsPeerPolicy::new(Arc::new(verifier));
    let client_cert = new_root
        .issue_node_for_key(
            *Uuid::new_v4().as_bytes(),
            &[],
            &[],
            chrono::Utc::now(),
            &node_key.verifying_key(),
        )
        .expect("client cert under new root");
    let client_identity =
        NodeCertificate::from_pem(&client_cert.pem(), &node_pkcs8).expect("client identity");
    let mut server = ServerConnection::new(Arc::new(
        policy
            .server_config(&bundle, &old_server_cert)
            .expect("server config"),
    ))
    .expect("server conn");
    let mut client = ClientConnection::new(
        Arc::new(
            policy
                .client_config(&bundle, &client_identity)
                .expect("client config"),
        ),
        ServerName::try_from("old.example").expect("server name"),
    )
    .expect("client conn");
    for _ in 0..8 {
        let mut outbound = Vec::new();
        client.write_tls(&mut outbound).expect("client write");
        if !outbound.is_empty() {
            server
                .read_tls(&mut Cursor::new(outbound))
                .expect("server read");
            server.process_new_packets().expect("server process");
        }
        let mut outbound = Vec::new();
        server.write_tls(&mut outbound).expect("server write");
        if !outbound.is_empty() {
            client
                .read_tls(&mut Cursor::new(outbound))
                .expect("client read");
            client.process_new_packets().expect("client process");
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(
        !client.is_handshaking() && !server.is_handshaking(),
        "dual-bundle handshake completes"
    );
    // Persistence: reload keeps the rotation (new active + retiring).
    let ca2 = CaService::load_or_create(fx.state.db.clone(), &secret_dir, "epoch-rotate-1")
        .await
        .expect("ca reload");
    assert_eq!(ca2.root_cert_pem(), new_pem);
    assert_eq!(ca2.retiring_root_pem().as_deref(), Some(old_pem.as_str()));
    assert_eq!(ca2.ca_bundle_pem(), bundle);
    // Rotating to the already-active root is rejected.
    let again = RootCa::from_pem(&new_pem, &new_root.private_key_der()).expect("reload new root");
    assert!(ca2.rotate_to(Arc::new(again)).await.is_err());
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "linear cert-revoke route scenario")]
async fn cert_revoke_route_persists_and_reports_push_flag() {
    use axum::Extension;
    use relvo_panel_core::entity::node;
    use relvo_panel_core::hub::seams::{
        CertRenewer, CrlSource, HintSource, NodeKeySource, NodeSnapshot, RouteStatusSink,
        RouteStatusUpsert, SnapshotSource, TrafficSink,
    };
    use relvo_panel_core::hub::signer::Ed25519Signer;
    use relvo_panel_core::hub::{Hub, HubDeps, HubLimits};
    use relvo_proto::v1::{
        CertRenewRequest, CertRenewResponse, TrafficBatchAck, TrafficBatchReport,
    };
    use sea_orm::{ActiveModelTrait, Set as OrmSet};
    struct NoKeys;
    #[async_trait::async_trait]
    impl NodeKeySource for NoKeys {
        async fn node_key(
            &self,
            _n: Uuid,
        ) -> Result<Option<relvo_crypto::ed25519::VerifyingKey>, relvo_panel_core::error::ApiError>
        {
            Ok(None)
        }
    }
    struct NoSnap;
    #[async_trait::async_trait]
    impl SnapshotSource for NoSnap {
        async fn preview(
            &self,
            _n: Uuid,
        ) -> Result<NodeSnapshot, relvo_panel_core::error::ApiError> {
            Err(relvo_panel_core::error::ApiError::internal("unused"))
        }
        async fn nodes_for_route(
            &self,
            _r: Uuid,
        ) -> Result<Vec<Uuid>, relvo_panel_core::error::ApiError> {
            Ok(Vec::new())
        }
    }
    struct NoStatus;
    #[async_trait::async_trait]
    impl RouteStatusSink for NoStatus {
        async fn upsert(
            &self,
            _u: &RouteStatusUpsert,
        ) -> Result<(), relvo_panel_core::error::ApiError> {
            Ok(())
        }
    }
    struct NoTraffic;
    #[async_trait::async_trait]
    impl TrafficSink for NoTraffic {
        async fn ingest(
            &self,
            _n: Uuid,
            _r: &TrafficBatchReport,
        ) -> Result<TrafficBatchAck, relvo_panel_core::error::ApiError> {
            Ok(TrafficBatchAck::default())
        }
    }
    struct CaCrl(Arc<CaService>);
    impl CrlSource for CaCrl {
        fn current(
            &self,
        ) -> Result<(u64, relvo_proto::v1::CrlUpdate), relvo_panel_core::error::ApiError> {
            let update = self.0.current_crl_update()?;
            Ok((update.crl_version, update))
        }
    }
    struct NoCerts;
    #[async_trait::async_trait]
    impl CertRenewer for NoCerts {
        async fn renew(
            &self,
            _n: Uuid,
            _r: &CertRenewRequest,
        ) -> Result<CertRenewResponse, relvo_panel_core::error::ApiError> {
            Err(relvo_panel_core::error::ApiError::internal("unused"))
        }
    }
    struct NoHints;
    #[async_trait::async_trait]
    impl HintSource for NoHints {
        async fn user_for_route(
            &self,
            _r: Uuid,
        ) -> Result<Option<String>, relvo_panel_core::error::ApiError> {
            Ok(None)
        }
    }
    let fx = fixture().await;
    let secret_dir = fx.dir.join("secret");
    let ca = CaService::load_or_create(fx.state.db.clone(), &secret_dir, "epoch-revoke-1")
        .await
        .expect("ca load");
    let node_id = Uuid::new_v4();
    node::ActiveModel {
        id: OrmSet(node_id),
        origin: OrmSet("local".to_owned()),
        peer_grant_id: OrmSet(None),
        name: OrmSet("revoke-node".to_owned()),
        status: OrmSet("online".to_owned()),
        port_pool_spec: OrmSet("18000-18999".to_owned()),
        reserved_ports: OrmSet("18080".to_owned()),
        nat_port_map: OrmSet(None),
        listen_ips: OrmSet(serde_json::json!(["0.0.0.0"])),
        public_addrs: OrmSet(serde_json::json!([])),
        tunnel_endpoint: OrmSet(serde_json::json!({"addr":"ingress.example","port":9000})),
        ed25519_pubkey: OrmSet("aa".repeat(32)),
        monthly_traffic_limit_bytes: OrmSet(None),
        billing_reset_day: OrmSet(1),
        billing_timezone: OrmSet("UTC".to_owned()),
        node_billing_direction: OrmSet("nic_bidir_rx_plus_tx".to_owned()),
        over_limit_action: OrmSet("alert".to_owned()),
        provider: OrmSet(None),
        expires_at: OrmSet(None),
        max_offline_secs: OrmSet(None),
        min_retained_seq_id: OrmSet(0),
        config_version: OrmSet(0),
    }
    .insert(&fx.state.db)
    .await
    .expect("seed node");
    let mut state = fx.state.clone();
    state.ca_service = Some(ca.clone());
    let subject = AuthSubject {
        user_id: Uuid::new_v4(),
        role: "super_admin".to_owned(),
        tenant_id: None,
        scopes: vec![],
        auth_method: "test".to_owned(),
    };
    let post_revoke = |app: axum::Router, serial: String| async move {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/nodes/{node_id}/cert-revoke"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({"serial_hex": serial}).to_string(),
            ))
            .expect("request");
        let resp = app.oneshot(req).await.expect("oneshot");
        let status = resp.status();
        (status, body_json(resp).await)
    };
    // No hub extension: revoke persists, pushed=false.
    let app_no_hub = relvo_panel_core::routes::nodes::router()
        .layer(Extension(subject.clone()))
        .with_state(state.clone());
    let (status, body) = post_revoke(app_no_hub, "DEADbeef".to_owned()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["version"], 1);
    assert_eq!(body["data"]["serial_hex"], "deadbeef");
    assert_eq!(body["data"]["pushed"], false);
    assert!(ca.is_revoked("deadbeef"));
    assert_eq!(ca.crl_version(), 1);
    // Bad serial shape: 400, no bump.
    let app_no_hub = relvo_panel_core::routes::nodes::router()
        .layer(Extension(subject.clone()))
        .with_state(state.clone());
    let (status, _body) = post_revoke(app_no_hub, "xyz".to_owned()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(ca.crl_version(), 1);
    // Hub extension wired but ZERO agents connected: broadcast is
    // empty (delivered=0, connected=0), so `pushed` must be false
    // — claiming delivery when nobody received the CRL would lie.
    let hub = Hub::new(HubDeps {
        cluster_epoch: ca.cluster_epoch().to_owned(),
        event_bus: state.event_bus.clone(),
        keys: Arc::new(NoKeys),
        snapshots: Arc::new(NoSnap),
        statuses: Arc::new(NoStatus),
        traffic: Arc::new(NoTraffic),
        crl: Arc::new(CaCrl(ca.clone())),
        certs: Arc::new(NoCerts),
        hints: Arc::new(NoHints),
        signer: Arc::new(Ed25519Signer::new(
            relvo_crypto::ed25519::generate_keypair().expect("signer key"),
        )),
        nonce_cache: Arc::new(relvo_crypto::ed25519::NonceCache::new(16)),
        limits: HubLimits::default(),
        hub_registry: None,
    });
    let app_hub = relvo_panel_core::routes::nodes::router()
        .layer(Extension(subject.clone()))
        .layer(Extension(hub))
        .with_state(state.clone());
    let (status, body) = post_revoke(app_hub, "cafebabe".to_owned()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["version"], 2);
    assert_eq!(body["data"]["pushed"], false);
    assert_eq!(ca.crl_version(), 2);
    // Unknown node: 404 (sibling behaviour), no bump.
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/nodes/{}/cert-revoke", Uuid::new_v4()))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"serial_hex": "abcd"}).to_string(),
        ))
        .expect("request");
    let app_no_hub = relvo_panel_core::routes::nodes::router()
        .layer(Extension(subject))
        .with_state(state);
    let resp = app_no_hub.oneshot(req).await.expect("oneshot");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(ca.crl_version(), 2);
}

#[tokio::test]
async fn reauthentication_uses_live_email_and_current_hash_without_changing_sessions() {
    use relvo_panel_core::dto::SecretString;
    use relvo_panel_core::entity::{login_attempt, session, user};
    use relvo_panel_core::security::lockout::{KIND_ACCOUNT, KIND_IP, LoginLockoutService};
    use sea_orm::{ActiveModelTrait, EntityTrait, Set};

    let fx = fixture().await;
    let db = &fx.state.db;
    let ip = "127.0.0.2".parse().expect("peer");
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let initial = relvo_crypto::Zeroizing::new(Uuid::new_v4().to_string());
    let original = "before@example.test";
    let current = "now@example.test";
    auth.bootstrap_admin_if_empty(original, Some(&initial))
        .await
        .expect("bootstrap");
    let signed_in = auth
        .login(original, initial.as_bytes(), ip, None)
        .await
        .expect("login");
    let subject = &signed_in.subject;
    let before = session::Entity::find().all(db).await.expect("sessions");
    let password = SecretString::new(Uuid::new_v4().to_string());
    user::ActiveModel {
        id: Set(subject.user_id),
        email: Set(current.to_owned()),
        password_hash: Set(
            relvo_crypto::password::hash_password(password.as_bytes()).expect("hash")
        ),
        ..Default::default()
    }
    .update(db)
    .await
    .expect("change credentials");

    let lockout = LoginLockoutService::new(db.clone());
    let err = auth
        .reauthenticate(subject, &SecretString::from(initial), ip)
        .await
        .expect_err("previous password");
    assert_eq!(err.code, ErrorCode::Unauthorized);
    assert_eq!(
        lockout
            .state(KIND_ACCOUNT, current)
            .await
            .unwrap()
            .unwrap()
            .failure_count,
        1
    );
    auth.reauthenticate(subject, &password, ip)
        .await
        .expect("current password");
    assert_eq!(
        lockout
            .state(KIND_ACCOUNT, current)
            .await
            .unwrap()
            .unwrap()
            .failure_count,
        0
    );
    assert_eq!(
        lockout
            .state(KIND_IP, &ip.to_string())
            .await
            .unwrap()
            .unwrap()
            .failure_count,
        1
    );
    let attempts = login_attempt::Entity::find()
        .all(db)
        .await
        .expect("attempts");
    assert_eq!(attempts.len(), 3);
    assert_eq!(
        attempts.iter().filter(|a| a.email_norm == current).count(),
        2
    );
    assert_eq!(attempts.iter().filter(|a| a.succeeded).count(), 2);
    assert_eq!(
        session::Entity::find().all(db).await.expect("sessions"),
        before
    );
}

#[tokio::test]
async fn reauthentication_rejects_a_different_account_with_the_same_normalized_email() {
    use relvo_panel_core::dto::SecretString;
    use relvo_panel_core::entity::user;
    use sea_orm::{ActiveModelTrait, Set};

    let fx = fixture().await;
    let ip = "127.0.0.2".parse().unwrap();
    let auth = AuthService::from_state(&fx.state).expect("auth");
    let password = relvo_crypto::Zeroizing::new(Uuid::new_v4().to_string());
    auth.bootstrap_admin_if_empty("owner@example.test", Some(&password))
        .await
        .expect("bootstrap");
    // A legacy, noncanonical spelling must not authorize the canonical
    // account's password on a different ID, even when both roles match.
    let id = Uuid::new_v4();
    user::ActiveModel {
        id: Set(id),
        email: Set(" Owner@Example.test ".to_owned()),
        password_hash: Set(
            relvo_crypto::password::hash_password(Uuid::new_v4().as_bytes()).unwrap(),
        ),
        role: Set(ROLE_SUPER_ADMIN.to_owned()),
        tg_chat_id: Set(String::new()),
        ..Default::default()
    }
    .insert(&fx.state.db)
    .await
    .expect("separate account");
    let subject = AuthSubject {
        user_id: id,
        role: ROLE_SUPER_ADMIN.to_owned(),
        tenant_id: None,
        scopes: Vec::new(),
        auth_method: "cookie".to_owned(),
    };
    let error = auth
        .reauthenticate(&subject, &SecretString::from(password), ip)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unauthorized);
}
