// Loopback integration tests send raw HTTP/1.1 requests to a real
// `TcpListener` on `127.0.0.1:0`.
#[cfg(test)]
mod tests {

    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use sea_orm::{ActiveModelTrait, Set};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use uuid::Uuid;

    use relvo_panel_core::entity::enroll_token;
    use relvo_panel_core::hub::Hub;
    use relvo_panel_core::hub::HubLimits;
    use relvo_panel_core::hub::signer::{Ed25519Signer, PanelSigner};
    use relvo_panel_core::services::auth::{
        CommunityExternalAuthenticator, LoginLimiter, SessionStore, WebSessionAuthorizer,
    };
    use relvo_panel_core::services::node::hash_enroll_token;
    use relvo_panel_core::state::{AppState, connect_sqlite};
    use relvo_panel_core::traits::AuthSubject;

    use crate::acme::ChallengeStore;
    use crate::assemble::LocalBus;
    use crate::assets::AssetSource;
    use crate::pkg_cache::PkgCacheConfig;
    use crate::router::build_router;

    struct Fixture {
        addr: SocketAddr,
        handle: tokio::task::JoinHandle<anyhow::Result<()>>,
        dir: PathBuf,
        db: sea_orm::DatabaseConnection,
        sessions: Arc<SessionStore>,
        state: AppState,
        shutdown_tx: tokio::sync::watch::Sender<bool>,
    }

    impl Fixture {
        async fn serve(secret: &str) -> Self {
            Self::serve_with_policy(secret, Arc::new(WebSessionAuthorizer)).await
        }

        async fn serve_with_policy(
            secret: &str,
            policy: Arc<dyn relvo_panel_core::traits::PolicyAuthorizer>,
        ) -> Self {
            use sea_orm_migration::MigratorTrait as _;

            let dir = std::env::temp_dir().join(format!("relvo-panel-router-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("mkdir");
            let assets_dir = dir.join("dist");
            std::fs::create_dir_all(assets_dir.join("assets")).expect("mkdir assets");
            std::fs::write(
                assets_dir.join("index.html"),
                "<!doctype html><html><head><script id=\"relvo-boot\" \
             type=\"application/json\">__RELVO_BOOT__</script></head>\
             <body>shell</body></html>",
            )
            .expect("write index");
            std::fs::write(assets_dir.join("assets/app-abc123.js"), "console.log(1)\n")
                .expect("write asset");
            let pkg_dir = dir.join("pkg");
            std::fs::create_dir_all(&pkg_dir).expect("mkdir pkg");
            std::fs::write(pkg_dir.join("install.sh"), "#!/bin/sh\necho install\n")
                .expect("install.sh");
            std::fs::write(pkg_dir.join("relvo-agent"), b"FAKEBIN").expect("binary");

            let db_url = format!("sqlite://{}", dir.join("panel.db").display());
            let db = connect_sqlite(&db_url).await.expect("connect");
            relvo_panel_core::migration::Migrator::up(&db, None)
                .await
                .expect("migrate");

            let mut state = AppState::new(
                db.clone(),
                policy,
                Arc::new(CommunityExternalAuthenticator),
                Arc::new(LocalBus::with_capacity(16)),
                secret.to_owned(),
            );
            let sessions = SessionStore::new(db.clone());
            state.session_store = Some(sessions.clone());
            state.login_limiter = Some(LoginLimiter::new(db.clone()));

            let panel_key = relvo_crypto::ed25519::generate_keypair().expect("panel key");
            let signer: Arc<dyn PanelSigner> = Arc::new(Ed25519Signer::new(panel_key));
            let hub = Hub::from_state(&state, signer, HubLimits::default()).expect("hub");

            let (shutdown_tx, shutdown_rx) = crate::server::shutdown_channel();
            let router = build_router(
                state.clone(),
                hub,
                &Arc::new(AssetSource::Dir(assets_dir)),
                &Arc::new(PkgCacheConfig {
                    dir: pkg_dir,
                    upstream_url: None,
                    upstream_pins: std::collections::HashMap::new(),
                    public_base: None,
                }),
                Arc::new(ChallengeStore::new()),
                shutdown_rx,
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let addr = listener.local_addr().expect("local addr");
            let serve_tx = shutdown_tx.clone();
            let handle = tokio::spawn(async move {
                crate::server::serve_http(listener, router, None, serve_tx).await
            });

            Self {
                addr,
                handle,
                dir,
                db,
                sessions,
                state,
                shutdown_tx,
            }
        }

        async fn request(
            &self,
            method: &str,
            path: &str,
            headers: &[(&str, &str)],
        ) -> HttpResponse {
            let mut stream = TcpStream::connect(self.addr).await.expect("connect");
            let mut request =
                format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
            for (name, value) in headers {
                use std::fmt::Write as _;
                let _ = write!(request, "{name}: {value}\r\n");
            }
            request.push_str("\r\n");
            stream
                .write_all(request.as_bytes())
                .await
                .expect("write request");
            let mut raw = Vec::new();
            let read = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
                .await
                .expect("read timeout");
            read.expect("read response");
            HttpResponse::parse(&raw)
        }

        async fn request_with_body(
            &self,
            method: &str,
            path: &str,
            headers: &[(&str, &str)],
            body: &str,
        ) -> HttpResponse {
            use std::fmt::Write as _;
            let mut stream = TcpStream::connect(self.addr).await.expect("connect");
            let mut request =
                format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
            for (name, value) in headers {
                let _ = write!(request, "{name}: {value}\r\n");
            }
            let _ = write!(
                request,
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(request.as_bytes())
                .await
                .expect("write request");
            let mut raw = Vec::new();
            let read = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
                .await
                .expect("read timeout");
            read.expect("read response");
            HttpResponse::parse(&raw)
        }

        /// Plant the `user` row a session FKs to and return its
        /// super-admin session subject (mirrors the SSE test).
        async fn plant_subject(&self) -> AuthSubject {
            let user_id = Uuid::new_v4();
            relvo_panel_core::entity::user::ActiveModel {
                id: Set(user_id),
                email: Set(format!("mw-{user_id}@example.com")),
                password_hash: Set("x".to_owned()),
                role: Set("super_admin".to_owned()),
                tg_chat_id: Set(String::new()),
                external_ref: Set(None),
                metadata: Set(None),
            }
            .insert(&self.db)
            .await
            .expect("plant user");
            AuthSubject {
                user_id,
                role: "super_admin".to_owned(),
                tenant_id: None,
                scopes: vec!["diag:run".to_owned()],
                auth_method: "cookie-session".to_owned(),
            }
        }

        /// Plant a live session for a fresh user; returns the raw
        /// session token (the cookie value).
        async fn plant_session_token(&self) -> String {
            let subject = self.plant_subject().await;
            self.sessions
                .create(&subject)
                .await
                .expect("create session")
                .session_token
        }

        /// Insert one valid (unconsumed, unexpired) install token,
        /// plus the parent node row its FK requires.
        async fn plant_install_token(&self, token: &str) {
            let node_id = Uuid::new_v4();
            relvo_panel_core::entity::node::ActiveModel {
                id: Set(node_id),
                origin: Set("test".to_owned()),
                peer_grant_id: Set(None),
                name: Set("test-node".to_owned()),
                status: Set("pending".to_owned()),
                port_pool_spec: Set(String::new()),
                reserved_ports: Set(String::new()),
                nat_port_map: Set(None),
                listen_ips: Set(serde_json::json!([])),
                public_addrs: Set(serde_json::json!([])),
                tunnel_endpoint: Set(serde_json::json!({})),
                ed25519_pubkey: Set("0".repeat(64)),
                monthly_traffic_limit_bytes: Set(None),
                billing_reset_day: Set(1),
                billing_timezone: Set("UTC".to_owned()),
                node_billing_direction: Set("ingress_only".to_owned()),
                over_limit_action: Set("graceful_drain".to_owned()),
                provider: Set(None),
                expires_at: Set(None),
                max_offline_secs: Set(None),
                min_retained_seq_id: Set(0),
                config_version: Set(0),
            }
            .insert(&self.db)
            .await
            .expect("plant node");
            enroll_token::ActiveModel {
                id: Set(Uuid::new_v4()),
                node_id: Set(node_id),
                token_hash: Set(hash_enroll_token(token)),
                expires_at: Set(chrono::Utc::now() + chrono::Duration::minutes(15)),
                consumed_at: Set(None),
                created_at: Set(chrono::Utc::now()),
            }
            .insert(&self.db)
            .await
            .expect("plant token");
        }

        fn cleanup(self) {
            self.handle.abort();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    struct HttpResponse {
        status: u16,
        headers: String,
        body: String,
    }

    impl HttpResponse {
        fn parse(raw: &[u8]) -> Self {
            let text = String::from_utf8_lossy(raw).into_owned();
            let mut parts = text.splitn(2, "\r\n\r\n");
            let head = parts.next().unwrap_or_default();
            let body = parts.next().unwrap_or_default().to_owned();
            let status = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok())
                .unwrap_or(0);
            Self {
                status,
                headers: head.to_lowercase(),
                body,
            }
        }
    }

    #[tokio::test]
    async fn loopback_health_smoke_and_secret_health() {
        let fx = Fixture::serve("/hidden-x").await;
        // The site-root /health path returns a disguised 404 to prevent
        // fingerprinting. Only {secret}/api/v1/health returns the bare body.
        let root = fx.request("GET", "/health", &[]).await;
        assert_eq!(root.status, 404, "body: {}", root.body);
        assert!(!root.body.contains("status"), "body: {}", root.body);
        assert!(!root.body.to_lowercase().contains("relvo"), "{}", root.body);

        let inside = fx.request("GET", "/hidden-x/api/v1/health", &[]).await;
        assert_eq!(inside.status, 200, "body: {}", inside.body);
        assert!(inside.body.contains("\"status\":\"ok\""));
        assert!(
            !inside.body.contains("\"data\""),
            "bare shape: {}",
            inside.body
        );
        fx.cleanup();
    }

    #[tokio::test]
    async fn outside_secret_is_disguised_404_without_product_strings() {
        let fx = Fixture::serve("/hidden-x").await;
        for path in [
            "/",
            "/health",
            "/index.html",
            "/assets/app-abc123.js",
            "/api/v1/capabilities",
        ] {
            let resp = fx.request("GET", path, &[]).await;
            assert_eq!(resp.status, 404, "{path}");
            assert!(
                !resp.body.to_lowercase().contains("relvo"),
                "{path} must not leak product strings: {}",
                resp.body
            );
            assert!(
                !resp.body.contains("NOT_FOUND"),
                "{path} must not be envelope"
            );
        }
        fx.cleanup();
    }

    #[tokio::test]
    async fn inside_secret_serves_index_injection_assets_and_capabilities() {
        let fx = Fixture::serve("/hidden-x").await;

        let index = fx.request("GET", "/hidden-x/", &[]).await;
        assert_eq!(index.status, 200, "body: {}", index.body);
        assert!(
            index.body.contains("\"secretBasePath\":\"/hidden-x\""),
            "{}",
            index.body
        );
        assert!(!index.body.contains("__RELVO_BOOT__"));
        assert!(
            index.headers.contains("cache-control: no-cache"),
            "{}",
            index.headers
        );

        let bare = fx.request("GET", "/hidden-x", &[]).await;
        assert_eq!(bare.status, 200, "bare secret index: {}", bare.body);

        let asset = fx
            .request("GET", "/hidden-x/assets/app-abc123.js", &[])
            .await;
        assert_eq!(asset.status, 200);
        assert!(asset.headers.contains("immutable"), "{}", asset.headers);
        assert!(asset.body.contains("console.log(1)"));

        let caps = fx
            .request("GET", "/hidden-x/api/v1/capabilities", &[])
            .await;
        assert_eq!(caps.status, 200, "body: {}", caps.body);
        assert!(caps.body.contains("auth.session"), "{}", caps.body);

        let spa = fx.request("GET", "/hidden-x/some/client/route", &[]).await;
        assert_eq!(spa.status, 200, "SPA fallback: {}", spa.body);

        let unknown_api = fx.request("GET", "/hidden-x/api/v1/nope", &[]).await;
        assert_eq!(unknown_api.status, 404);
        assert!(
            unknown_api.body.contains("NOT_FOUND"),
            "{}",
            unknown_api.body
        );

        fx.cleanup();
    }

    #[tokio::test]
    async fn unknown_nested_route_api_never_falls_back_to_the_web_shell() {
        for base in ["", "/hidden-x"] {
            let fx = Fixture::serve(base).await;
            let path = format!(
                "{base}/api/v1/routes/unsupported/lookup?workspace_id={}",
                Uuid::new_v4()
            );
            let missing = fx.request("GET", &path, &[("Accept", "text/html")]).await;
            assert_eq!(missing.status, 404);
            assert!(missing.headers.contains("content-type: application/json"));
            let body: serde_json::Value = serde_json::from_str(&missing.body).expect("JSON error");
            assert_eq!(body["code"], "NOT_FOUND");
            fx.cleanup();
        }
    }

    #[tokio::test]
    async fn stream_events_requires_session() {
        let fx = Fixture::serve("/hidden-x").await;
        let resp = fx
            .request("GET", "/hidden-x/api/v1/stream/events", &[])
            .await;
        assert_eq!(resp.status, 401, "body: {}", resp.body);
        fx.cleanup();
    }

    /// Graceful-shutdown drain with a live authenticated SSE
    /// attached: firing the shutdown watch must end the stream
    /// and let the serve task finish within the bound (no hang).
    #[tokio::test]
    async fn authenticated_sse_drains_on_shutdown_signal() {
        use relvo_panel_core::routes::auth::SESSION_COOKIE_NAME;
        use relvo_panel_core::traits::AuthSubject;

        let mut fx = Fixture::serve("/hidden-x").await;
        let user_id = Uuid::new_v4();
        // Session rows FK to `user`; plant the parent row first.
        relvo_panel_core::entity::user::ActiveModel {
            id: Set(user_id),
            email: Set(format!("sse-{user_id}@example.com")),
            password_hash: Set("x".to_owned()),
            role: Set("super_admin".to_owned()),
            tg_chat_id: Set(String::new()),
            external_ref: Set(None),
            metadata: Set(None),
        }
        .insert(&fx.db)
        .await
        .expect("plant user");
        let subject = AuthSubject {
            user_id,
            role: "super_admin".to_owned(),
            tenant_id: None,
            scopes: vec!["diag:run".to_owned()],
            auth_method: "cookie-session".to_owned(),
        };
        let created = fx.sessions.create(&subject).await.expect("create session");
        let mut stream = TcpStream::connect(fx.addr).await.expect("connect sse");
        let request = format!(
            "GET /hidden-x/api/v1/stream/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Cookie: {SESSION_COOKIE_NAME}={}\r\nConnection: close\r\n\r\n",
            created.session_token
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        // Read response headers (stream stays open afterwards).
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        let header_deadline = tokio::time::timeout(Duration::from_secs(5), async {
            while !head.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut byte).await.expect("read head");
                assert!(n > 0, "stream closed before headers");
                head.extend_from_slice(&byte[..n]);
            }
        })
        .await;
        header_deadline.expect("sse headers within bound");
        let head_text = String::from_utf8_lossy(&head).to_lowercase();
        assert!(head_text.contains("200"), "head: {head_text}");
        assert!(head_text.contains("text/event-stream"), "head: {head_text}");

        // Fire the shutdown signal (SIGTERM-equivalent).
        let _ = fx.shutdown_tx.send(true);
        let mut rest = Vec::new();
        let drained = tokio::time::timeout(Duration::from_secs(5), async {
            stream.read_to_end(&mut rest).await.expect("read to end")
        })
        .await;
        assert!(drained.is_ok(), "sse stream must end within bound");

        let finished = tokio::time::timeout(Duration::from_secs(5), &mut fx.handle).await;
        assert!(finished.is_ok(), "serve task must finish within bound");
        fx.cleanup();
    }

    /// The drain timeout starts when the shutdown signal fires. Until
    /// then the server must answer requests even after the shortened
    /// test timeout has elapsed.
    #[tokio::test]
    async fn serve_bounded_stays_alive_without_signal_then_drains_on_signal() {
        let (shutdown_tx, _rx) = crate::server::shutdown_channel();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let router =
            axum::Router::new().route("/health", axum::routing::get(crate::router::health_handler));
        let mut handle = tokio::spawn(crate::serve_bounded(
            listener,
            router,
            None,
            shutdown_tx.clone(),
            Duration::from_millis(300),
        ));

        // Past the 300ms drain bound with NO signal: still alive.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(
            !handle.is_finished(),
            "serve must not self-terminate without a shutdown signal"
        );
        // …and still answering.
        let mut stream = TcpStream::connect(addr).await.expect("connect health");
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .expect("write health");
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
            .await
            .expect("health read within bound")
            .expect("health read");
        let resp = HttpResponse::parse(&raw);
        assert_eq!(resp.status, 200, "body: {}", resp.body);
        assert!(resp.body.contains("\"status\":\"ok\""));

        // Fire the signal: drain completes within bound.
        let _ = shutdown_tx.send(true);
        let finished = tokio::time::timeout(Duration::from_secs(5), &mut handle).await;
        assert!(finished.is_ok(), "serve must drain after signal");
    }

    #[tokio::test]
    async fn install_cache_gate_denies_then_admits_token() {
        let fx = Fixture::serve("/hidden-x").await;

        let denied = fx.request("GET", "/hidden-x/install.sh", &[]).await;
        assert_eq!(denied.status, 404);
        assert!(
            !denied.body.to_lowercase().contains("relvo"),
            "{}",
            denied.body
        );

        fx.plant_install_token("install-token-for-test-0123456789")
            .await;

        let script = fx
            .request(
                "GET",
                "/hidden-x/install.sh",
                &[("Authorization", "Bearer install-token-for-test-0123456789")],
            )
            .await;
        assert_eq!(script.status, 200, "body: {}", script.body);
        assert!(script.body.contains("echo install"));

        // The successor to the generated shell fallback is the verbatim
        // repository installer. It must be behind the same auth gate and
        // cannot interpolate an origin or token into returned bytes.
        std::fs::remove_file(fx.dir.join("pkg/install.sh")).expect("remove local installer");
        assert_eq!(
            fx.request("GET", "/hidden-x/install.sh", &[]).await.status,
            404
        );
        let built_in = fx
            .request(
                "GET",
                "/hidden-x/install.sh",
                &[("Authorization", "Bearer install-token-for-test-0123456789")],
            )
            .await;
        assert_eq!(built_in.status, 200);
        assert_eq!(built_in.body, include_str!("../../../deploy/install.sh"));

        let binary = fx
            .request(
                "GET",
                "/hidden-x/install/relvo-agent",
                &[("X-Relvo-Install-Token", "install-token-for-test-0123456789")],
            )
            .await;
        assert_eq!(binary.status, 200, "body: {}", binary.body);
        assert_eq!(binary.body, "FAKEBIN");

        // Token still valid for a second download (consumption happens
        // at agent enrollment, not at the package gate).
        let again = fx
            .request(
                "GET",
                "/hidden-x/install/relvo-agent",
                &[("Authorization", "Bearer install-token-for-test-0123456789")],
            )
            .await;
        assert_eq!(again.status, 200);

        fx.cleanup();
    }

    #[tokio::test]
    async fn empty_secret_mounts_at_root() {
        let fx = Fixture::serve("").await;
        let caps = fx.request("GET", "/api/v1/capabilities", &[]).await;
        assert_eq!(caps.status, 200, "body: {}", caps.body);
        let index = fx.request("GET", "/", &[]).await;
        assert_eq!(index.status, 200, "body: {}", index.body);
        assert!(
            index.body.contains("\"secretBasePath\":\"\""),
            "{}",
            index.body
        );
        fx.cleanup();
    }

    /// Session middleware: nodes list (full-path API group) is
    /// 401 without/with a bogus cookie, 200 with a valid session
    /// cookie, and 401 again once the session is revoked or
    /// expired. Extractor-based `/auth/me` and bare health are
    /// unaffected.
    #[tokio::test]
    async fn session_middleware_admits_then_revokes_nodes_access() {
        use relvo_panel_core::routes::auth::SESSION_COOKIE_NAME;

        let fx = Fixture::serve("/hidden-x").await;
        let nodes = "/hidden-x/api/v1/nodes";

        assert_eq!(fx.request("GET", nodes, &[]).await.status, 401);
        let bogus = format!("{SESSION_COOKIE_NAME}=not-a-real-token");
        assert_eq!(
            fx.request("GET", nodes, &[("Cookie", &bogus)]).await.status,
            401
        );

        let token = fx.plant_session_token().await;
        let cookie = format!("{SESSION_COOKIE_NAME}={token}");
        let ok = fx.request("GET", nodes, &[("Cookie", &cookie)]).await;
        assert_eq!(ok.status, 200, "body: {}", ok.body);

        let me = fx
            .request("GET", "/hidden-x/api/v1/auth/me", &[("Cookie", &cookie)])
            .await;
        assert_eq!(me.status, 200, "body: {}", me.body);

        fx.sessions.revoke(&token).await.expect("revoke session");
        assert_eq!(
            fx.request("GET", nodes, &[("Cookie", &cookie)])
                .await
                .status,
            401
        );

        // Expired: mint through a negative-TTL store so the row is
        // already past `expires_at` when presented.
        let subject = fx.plant_subject().await;
        let expired_store = SessionStore::with_ttl(fx.db.clone(), chrono::Duration::hours(-1));
        let expired = expired_store
            .create(&subject)
            .await
            .expect("create expired session");
        let expired_cookie = format!("{SESSION_COOKIE_NAME}={}", expired.session_token);
        assert_eq!(
            fx.request("GET", nodes, &[("Cookie", &expired_cookie)])
                .await
                .status,
            401
        );

        // Health stays reachable unauthenticated.
        assert_eq!(
            fx.request("GET", "/hidden-x/api/v1/health", &[])
                .await
                .status,
            200
        );

        fx.cleanup();
    }

    /// Login stays reachable unauthenticated: the session
    /// middleware never short-circuits, so bad credentials get
    /// the handler's own 401 envelope.
    #[tokio::test]
    async fn login_reachable_unauthenticated_bad_credentials_get_handler_401() {
        let fx = Fixture::serve("/hidden-x").await;
        let resp = fx
            .request_with_body(
                "POST",
                "/hidden-x/api/v1/auth/login",
                &[],
                r#"{"email":"nobody@example.com","password":"wrong-password"}"#,
            )
            .await;
        assert_eq!(resp.status, 401, "body: {}", resp.body);
        assert!(resp.body.contains("UNAUTHORIZED"), "{}", resp.body);
        fx.cleanup();
    }
    include!("router_stream_contract_tests.rs");
    include!("router_rest_claims_tests.rs");
}
