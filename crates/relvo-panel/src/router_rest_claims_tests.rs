// Native HTTP contracts for account and workspace changes during a browser
// session. All accounts, cookie material and mutations are test-local.
#[cfg(test)]
mod rest_claim_contracts {
    use super::*;
    use relvo_panel_core::entity::{session, user, workspace, workspace_member};
    use relvo_panel_core::routes::auth::{CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
    use relvo_panel_core::services::auth::{ROLE_SUPER_ADMIN, ROLE_USER};
    use reqwest::StatusCode;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
    use serde_json::Value;

    struct Browser {
        http: reqwest::Client,
        base: String,
        origin: String,
        user_id: Uuid,
        workspace_id: Uuid,
        token: String,
        csrf: String,
    }

    impl Browser {
        async fn login(fx: &Fixture, role: &str) -> Self {
            let user_id = Uuid::new_v4();
            let workspace_id = Uuid::new_v4();
            let email = format!("{user_id}@example.test");
            let password = Uuid::new_v4().to_string();
            user::ActiveModel {
                id: Set(user_id),
                email: Set(email.clone()),
                password_hash: Set(
                    relvo_crypto::password::hash_password(password.as_bytes()).expect("test hash")
                ),
                role: Set(role.into()),
                tg_chat_id: Set(String::new()),
                ..Default::default()
            }
            .insert(&fx.db)
            .await
            .expect("insert member");
            workspace::ActiveModel {
                id: Set(workspace_id),
                kind: Set("personal".into()),
                name: Set("test workspace".into()),
                status: Set("active".into()),
                ..Default::default()
            }
            .insert(&fx.db)
            .await
            .expect("insert workspace");
            workspace_member::ActiveModel {
                user_id: Set(user_id),
                workspace_id: Set(workspace_id),
            }
            .insert(&fx.db)
            .await
            .expect("insert membership");
            #[expect(deprecated, reason = "Relvo selects the ring provider")]
            let _ = rustls::crypto::ring::default_provider().install_default();
            let http = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("test transport");
            let origin = format!("http://{}", fx.addr);
            let base = format!("{origin}/s/api/v1");
            let login = http
                .post(format!("{base}/auth/login"))
                .json(&serde_json::json!({"email":email,"password":password}))
                .send()
                .await
                .expect("password login");
            assert_eq!(login.status(), StatusCode::OK);
            let cookie_value = |name| {
                login
                    .headers()
                    .get_all("set-cookie")
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .filter_map(|v| v.split(';').next())
                    .find_map(|v| {
                        v.split_once('=')
                            .filter(|(k, _)| *k == name)
                            .map(|(_, v)| v.to_string())
                    })
                    .expect("login cookie")
            };
            let token = cookie_value(SESSION_COOKIE_NAME);
            let csrf = cookie_value(relvo_panel_core::routes::auth::CSRF_COOKIE_NAME);
            Self {
                http,
                base,
                origin,
                user_id,
                workspace_id,
                token,
                csrf,
            }
        }

        fn cookie(&self) -> String {
            format!("{SESSION_COOKIE_NAME}={}", self.token)
        }

        async fn get(&self, path: &str) -> reqwest::Response {
            self.http
                .get(format!("{}{path}", self.base))
                .header("cookie", self.cookie())
                .send()
                .await
                .expect("get panel page")
        }

        async fn logout(&self) -> reqwest::Response {
            self.http
                .post(format!("{}/auth/logout", self.base))
                .header("cookie", self.cookie())
                .header("origin", &self.origin)
                .header(CSRF_HEADER_NAME, &self.csrf)
                .send()
                .await
                .expect("log out")
        }

        async fn replace_scopes(&self, fx: &Fixture, scopes: &str) {
            let updated = session::Entity::update_many()
                .set(session::ActiveModel {
                    scopes_json: Set(scopes.into()),
                    ..Default::default()
                })
                .filter(session::Column::UserId.eq(self.user_id))
                .exec(&fx.db)
                .await
                .expect("update session grants");
            assert_eq!(updated.rows_affected, 1);
        }
    }

    #[tokio::test]
    async fn valid_browser_then_demotion_invalidates_required_and_extension_identity() {
        let fx = Fixture::serve("/s").await;
        let browser = Browser::login(&fx, ROLE_SUPER_ADMIN).await;
        assert_eq!(browser.get("/auth/me").await.status(), StatusCode::OK);
        assert_eq!(browser.get("/nodes").await.status(), StatusCode::OK);
        assert_eq!(
            browser.get("/auth/security-settings").await.status(),
            StatusCode::OK
        );
        let account = user::Entity::update_many()
            .set(user::ActiveModel {
                role: Set(ROLE_USER.into()),
                ..Default::default()
            })
            .filter(user::Column::Id.eq(browser.user_id))
            .exec(&fx.db)
            .await
            .expect("commit role change");
        assert_eq!(account.rows_affected, 1);
        for path in ["/auth/me", "/nodes", "/auth/security-settings"] {
            assert_eq!(browser.get(path).await.status(), StatusCode::UNAUTHORIZED);
        }
        let public = browser.get("/capabilities").await;
        assert_eq!(public.status(), StatusCode::OK);
        let caps: Value = public.json().await.expect("public capabilities");
        assert!(!caps.to_string().contains("speedtest.run"));
        let logout = browser.logout().await;
        assert_eq!(logout.status(), StatusCode::OK);
        assert!(logout.headers().get_all("set-cookie").iter().filter_map(|v|v.to_str().ok())
                .any(|cookie|cookie.starts_with("relvo_session=;") && cookie.contains("Max-Age=0")));
        assert!(
            session::Entity::find()
                .filter(session::Column::UserId.eq(browser.user_id))
                .one(&fx.db)
                .await
                .expect("query revoked session")
                .is_none()
        );
        fx.cleanup();
    }

    #[tokio::test]
    async fn workspace_and_account_removal_expiry_and_invalid_claims_end_authentication() {
        let fx = Fixture::serve("/s").await;
        let member = Browser::login(&fx, ROLE_USER).await;
        let member_routes = format!("/routes?workspace_id={}", member.workspace_id);
        assert_eq!(member.get(&member_routes).await.status(), StatusCode::OK);
        member.replace_scopes(&fx, r#"["routes.read"]"#).await;
        let me: Value = member
            .get("/auth/me")
            .await
            .json()
            .await
            .expect("current profile");
        assert_eq!(me["data"]["scopes"], serde_json::json!(["routes.read"]));
        let removed = workspace::Entity::delete_by_id(member.workspace_id)
            .exec(&fx.db)
            .await
            .expect("commit workspace removal");
        assert_eq!(removed.rows_affected, 1);
        assert_eq!(
            member.get(&member_routes).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let expiring = Browser::login(&fx, ROLE_USER).await;
        let changed = session::Entity::update_many()
            .set(session::ActiveModel {
                expires_at: Set(chrono::Utc::now() - chrono::Duration::seconds(1)),
                ..Default::default()
            })
            .filter(session::Column::UserId.eq(expiring.user_id))
            .exec(&fx.db)
            .await
            .expect("set past expiry");
        assert_eq!(changed.rows_affected, 1);
        assert_eq!(
            expiring.get("/auth/me").await.status(),
            StatusCode::UNAUTHORIZED
        );
        let removed_account = Browser::login(&fx, ROLE_USER).await;
        let deleted = user::Entity::delete_by_id(removed_account.user_id)
            .exec(&fx.db)
            .await
            .expect("commit account removal");
        assert_eq!(deleted.rows_affected, 1);
        assert_eq!(
            removed_account.get("/auth/me").await.status(),
            StatusCode::UNAUTHORIZED
        );
        let malformed = Browser::login(&fx, ROLE_SUPER_ADMIN).await;
        malformed.replace_scopes(&fx, "null").await;
        assert_eq!(
            malformed.get("/nodes").await.status(),
            StatusCode::UNAUTHORIZED
        );
        fx.cleanup();
    }

    #[tokio::test]
    async fn browser_lookup_failure_does_not_grant_admin_or_break_public_health() {
        let fx = Fixture::serve("/s").await;
        let browser = Browser::login(&fx, ROLE_SUPER_ADMIN).await;
        assert_eq!(browser.get("/auth/me").await.status(), StatusCode::OK);
        fx.db.clone().close().await.expect("test database outage");
        let result = browser.get("/auth/me").await;
        assert_eq!(result.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let error: Value = result.json().await.expect("redacted error");
        assert!(error.to_string().contains("INTERNAL_ERROR"));
        assert!(!error.to_string().contains(&browser.token));
        assert_eq!(
            browser.get("/nodes").await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(browser.get("/health").await.status(), StatusCode::OK);
        fx.cleanup();
    }
}
