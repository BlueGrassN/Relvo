//! E2E-24 panel hardening (M3): brute-force lockout + admin
//! unlock, Secret Base Path disguise (everything outside the
//! secret — including `/`, `/assets/*` and `/health` — is the
//! same disguised 404 as an unknown path, while the SPA shell
//! and hashed assets serve normally inside it), and immediate
//! session force-kick (401 on the very next request).
//!
//! Lockout / force-kick run against the real `relvo-panel`
//! binary (see `common`). The SPA-inside-secret assertions run
//! against the binary's real `build_router` assembly
//! (`src/router.rs` + its `crate::` module tree, included here
//! the same way `restore_activation.rs` includes `assemble.rs`)
//! served on a leased loopback port with filesystem-injected
//! SPA assets — the pre-web-build embed tree carries no
//! `index.html` by design, so the binary alone cannot prove
//! the inside-secret 200s.
#![allow(dead_code, clippy::too_many_lines)]

mod common;

#[path = "../src/acme.rs"]
mod acme;
#[path = "../src/assemble.rs"]
mod assemble;
#[path = "../src/assets.rs"]
mod assets;
#[path = "../src/config.rs"]
mod config;
#[path = "../src/pkg_cache.rs"]
mod pkg_cache;
#[path = "../src/router.rs"]
mod router;
#[path = "../src/server.rs"]
mod server;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use relvo_panel_core::hub::signer::{Ed25519Signer, PanelSigner};
use relvo_panel_core::hub::{Hub, HubLimits};
use relvo_panel_core::migration::Migrator;
use relvo_panel_core::services::auth::{
    CommunityExternalAuthenticator, LoginLimiter, SessionStore, WebSessionAuthorizer,
};
use relvo_panel_core::state::{AppState, connect_sqlite};
use sea_orm::{ActiveModelTrait, Set};
use sea_orm_migration::MigratorTrait as _;
use uuid::Uuid;

use common::{ADMIN_EMAIL, ADMIN_PASSWORD, Auth, Panel};
use pkg_cache::PkgCacheConfig;

const SECOND_ADMIN_EMAIL: &str = "second-admin@relvo.local";
const SECOND_ADMIN_PASSWORD: &str = "second-admin-password-0123456789abcdef";
const SPA_SECRET: &str = "/e2e-hardening-secret";
const DISGUISED_BODY: &str = "<!doctype html><html><head><title>404 Not Found</title></head>\
     <body><h1>404 Not Found</h1></body></html>";

/// Raw login attempt returning `(status, body)` without cookie
/// assertions (negative paths).
async fn login_attempt(
    panel: &Panel,
    email: &str,
    password: &str,
) -> (reqwest::StatusCode, String) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("login client");
    let resp = client
        .post(panel.url("/api/v1/auth/login"))
        .json(&serde_json::json!({"email": email, "password": password}))
        .send()
        .await
        .expect("login request");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    (status, body)
}

/// Login expecting success, returning the manual-cookie session.
async fn login_ok(panel: &Panel, email: &str, password: &str) -> Auth {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("login client");
    let resp = client
        .post(panel.url("/api/v1/auth/login"))
        .json(&serde_json::json!({"email": email, "password": password}))
        .send()
        .await
        .expect("login request");
    let status = resp.status();
    let (mut csrf, mut session) = (String::new(), String::new());
    for v in resp.headers().get_all(reqwest::header::SET_COOKIE) {
        let text = v.to_str().unwrap_or_default();
        if let Some(rest) = text.strip_prefix("relvo_csrf=") {
            csrf = rest.split(';').next().unwrap_or_default().to_owned();
        }
        if let Some(rest) = text.strip_prefix("relvo_session=") {
            session = rest.split(';').next().unwrap_or_default().to_owned();
        }
    }
    let body = resp.text().await.unwrap_or_default();
    assert!(status.is_success(), "login {email} failed {status}: {body}");
    assert!(!csrf.is_empty() && !session.is_empty(), "login cookies");
    Auth {
        client,
        csrf,
        session,
    }
}

/// Plant a second super-admin directly in the live DB (the
/// lockout runbook needs a peer admin: the locked account
/// cannot unlock itself).
async fn seed_second_admin(panel: &Panel) {
    let db = common::open_db(&panel.dir.path).await;
    let hash = relvo_crypto::password::hash_password(SECOND_ADMIN_PASSWORD.as_bytes())
        .expect("hash second admin password");
    relvo_panel_core::entity::user::ActiveModel {
        id: Set(Uuid::new_v4()),
        email: Set(SECOND_ADMIN_EMAIL.to_owned()),
        password_hash: Set(hash),
        role: Set("super_admin".to_owned()),
        tg_chat_id: Set(String::new()),
        external_ref: Set(None),
        metadata: Set(None),
    }
    .insert(&db)
    .await
    .expect("seed second admin");
    db.close().await.expect("close seed db");
}

#[tokio::test]
async fn e2e24_login_bruteforce_locks_then_admin_unlock_restores() {
    let mut panel = Panel::spawn(common::temp_dir("hardening-lockout"), common::SECRET, "").await;
    seed_second_admin(&panel).await;

    // ACCOUNT_MAX_FAILURES (=5) wrong passwords lock the account.
    for attempt in 1..=5 {
        let (status, body) = login_attempt(&panel, ADMIN_EMAIL, "definitely-wrong-password").await;
        assert_eq!(
            status,
            reqwest::StatusCode::UNAUTHORIZED,
            "wrong-password attempt {attempt}: {body}"
        );
    }
    // Locked: even the correct password is refused with 429.
    let (status, body) = login_attempt(&panel, ADMIN_EMAIL, ADMIN_PASSWORD).await;
    assert_eq!(status, reqwest::StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(body.contains("RATE_LIMITED"), "lockout envelope: {body}");

    // A peer security admin unlocks through the real admin route.
    let second = login_ok(&panel, SECOND_ADMIN_EMAIL, SECOND_ADMIN_PASSWORD).await;
    let (status, value) = common::rest_post_authed(
        &panel,
        &second,
        "/api/v1/auth/login-lockouts/unlock",
        serde_json::json!({"email": ADMIN_EMAIL}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{value}");

    // ...and the original admin can log in again immediately.
    let _admin = login_ok(&panel, ADMIN_EMAIL, ADMIN_PASSWORD).await;
    panel.stop().await;
}

#[tokio::test]
async fn e2e24_force_kicked_session_is_401_immediately() {
    let mut panel = Panel::spawn(common::temp_dir("hardening-kick"), common::SECRET, "").await;

    let victim = panel.login().await;
    let (status, _) = common::rest_get_authed(&panel, &victim, "/api/v1/auth/me").await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // The victim's own session list names its row id.
    let (status, value) = common::rest_get_authed(&panel, &victim, "/api/v1/auth/sessions").await;
    assert_eq!(status, reqwest::StatusCode::OK, "{value}");
    let sessions = common::envelope_data(&value);
    let rows = sessions.as_array().expect("session list");
    assert_eq!(rows.len(), 1, "exactly the victim session exists: {value}");
    let victim_session_id = rows[0]["id"].as_str().expect("session id");

    // A second session of the same admin force-kicks the first
    // through the real revoke endpoint.
    let kicker = panel.login().await;
    let resp = common::authed(
        kicker
            .client
            .delete(panel.url(&format!("/api/v1/auth/sessions/{victim_session_id}"))),
        &panel,
        &kicker,
    )
    .send()
    .await
    .expect("revoke request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK, "revoke");

    // Immediate effect: victim cookie 401, kicker still valid.
    let (status, _) = common::rest_get_authed(&panel, &victim, "/api/v1/auth/me").await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    let (status, _) = common::rest_get_authed(&panel, &kicker, "/api/v1/auth/me").await;
    assert_eq!(status, reqwest::StatusCode::OK);
    panel.stop().await;
}

#[tokio::test]
async fn e2e24_outside_secret_paths_are_disguised_404_on_binary() {
    let mut panel = Panel::spawn(common::temp_dir("hardening-outside"), common::SECRET, "").await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let mut bodies = Vec::new();
    for path in [
        "/",
        "/assets/app-abc123.js",
        "/health",
        "/definitely-unknown-xyz",
    ] {
        let resp = client
            .get(format!("{}{path}", panel.base()))
            .send()
            .await
            .expect("outside request");
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap_or_default().to_owned())
            .unwrap_or_default();
        assert!(content_type.contains("text/html"), "{path}: {content_type}");
        let body = resp.text().await.unwrap_or_default();
        assert!(
            !body.to_lowercase().contains("relvo"),
            "{path} leaks product string: {body}"
        );
        bodies.push(body);
    }
    assert!(
        bodies.windows(2).all(|w| w[0] == w[1]),
        "outside-secret bodies must be identical: {bodies:?}"
    );
    panel.stop().await;
}

// ---------- real-router SPA assembly (inside-secret 200s) ----------

struct SpaFixture {
    base: String,
    dir: PathBuf,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl SpaFixture {
    async fn serve(secret: &str) -> SpaFixture {
        let dir = std::env::temp_dir().join(format!("relvo-hardening-spa-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("dist/assets")).expect("mkdir assets");
        std::fs::write(
            dir.join("dist/index.html"),
            "<!doctype html><html><head><script id=\"relvo-boot\" \
             type=\"application/json\">__RELVO_BOOT__</script></head>\
             <body>SPA-SHELL-MARKER</body></html>",
        )
        .expect("write index");
        std::fs::write(dir.join("dist/assets/app-abc123.js"), "console.log(1)\n")
            .expect("write asset");
        let pkg_dir = dir.join("pkg");
        std::fs::create_dir_all(&pkg_dir).expect("mkdir pkg");
        std::fs::write(pkg_dir.join("install.sh"), "#!/bin/sh\necho install\n")
            .expect("install.sh");
        std::fs::write(pkg_dir.join("relvo-agent"), b"FAKEBIN").expect("binary");

        let db = connect_sqlite(&format!("sqlite://{}", dir.join("panel.db").display()))
            .await
            .expect("connect");
        Migrator::up(&db, None).await.expect("migrate");
        let mut state = AppState::new(
            db.clone(),
            Arc::new(WebSessionAuthorizer),
            Arc::new(CommunityExternalAuthenticator),
            Arc::new(assemble::LocalBus::with_capacity(16)),
            secret.to_owned(),
        );
        let sessions = SessionStore::new(db.clone());
        state.session_store = Some(sessions);
        state.login_limiter = Some(LoginLimiter::new(db));

        let panel_key = relvo_crypto::ed25519::generate_keypair().expect("panel key");
        let signer: Arc<dyn PanelSigner> = Arc::new(Ed25519Signer::new(panel_key));
        let hub = Hub::from_state(&state, signer, HubLimits::default()).expect("hub");
        let (shutdown_tx, shutdown_rx) = server::shutdown_channel();
        let app = router::build_router(
            state,
            hub,
            &Arc::new(assets::AssetSource::Dir(dir.join("dist"))),
            &Arc::new(PkgCacheConfig {
                dir: pkg_dir,
                upstream_url: None,
                upstream_pins: std::collections::HashMap::new(),
                public_base: None,
            }),
            Arc::new(acme::ChallengeStore::new()),
            shutdown_rx,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let serve_tx = shutdown_tx.clone();
        let handle =
            tokio::spawn(async move { server::serve_http(listener, app, None, serve_tx).await });
        SpaFixture {
            base: format!("http://{addr}"),
            dir,
            handle,
            shutdown_tx,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.handle).await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn e2e24_secret_base_disguises_outside_and_serves_spa_inside() {
    let fx = SpaFixture::serve(SPA_SECRET).await;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");

    // Outside the secret: root, assets and /health are the same
    // disguised 404 as a never-real path.
    let mut outside_bodies = Vec::new();
    for path in ["/", "/assets/app-abc123.js", "/health", "/never-real-xyz"] {
        let resp = client
            .get(format!("{}{path}", fx.base))
            .send()
            .await
            .expect("outside request");
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
        outside_bodies.push(resp.text().await.unwrap_or_default());
    }
    assert!(outside_bodies.iter().all(|b| b == DISGUISED_BODY));

    // Inside: bare secret and trailing slash serve the shell
    // with boot injection; hashed asset serves immutable; an
    // extensionless client route falls back to the shell.
    for path in [SPA_SECRET, &format!("{SPA_SECRET}/")] {
        let resp = client
            .get(format!("{}{path}", fx.base))
            .send()
            .await
            .expect("index request");
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "{path}");
        let body = resp.text().await.unwrap_or_default();
        assert!(body.contains("SPA-SHELL-MARKER"), "{path}: {body}");
        assert!(
            body.contains(&format!("\"secretBasePath\":\"{SPA_SECRET}\"")),
            "{path} boot injection: {body}"
        );
        assert!(!body.contains("__RELVO_BOOT__"), "{path}: {body}");
    }

    let resp = client
        .get(format!(
            "{}/{}/assets/app-abc123.js",
            fx.base,
            SPA_SECRET.trim_start_matches('/')
        ))
        .send()
        .await
        .expect("asset request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache = resp
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .map(|v| v.to_str().unwrap_or_default().to_owned())
        .unwrap_or_default();
    assert!(cache.contains("immutable"), "asset cache: {cache}");
    assert_eq!(resp.text().await.unwrap_or_default(), "console.log(1)\n");

    let resp = client
        .get(format!(
            "{}/{}/nodes/123",
            fx.base,
            SPA_SECRET.trim_start_matches('/')
        ))
        .send()
        .await
        .expect("spa route request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert!(
        resp.text()
            .await
            .unwrap_or_default()
            .contains("SPA-SHELL-MARKER")
    );

    // Inside health works; a missing hashed asset disguises.
    let resp = client
        .get(format!(
            "{}/{}/api/v1/health",
            fx.base,
            SPA_SECRET.trim_start_matches('/')
        ))
        .send()
        .await
        .expect("health request");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert!(resp.text().await.unwrap_or_default().contains("status"));
    let resp = client
        .get(format!(
            "{}/{}/assets/missing.js",
            fx.base,
            SPA_SECRET.trim_start_matches('/')
        ))
        .send()
        .await
        .expect("missing asset request");
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    assert_eq!(resp.text().await.unwrap_or_default(), DISGUISED_BODY);

    fx.stop().await;
}
