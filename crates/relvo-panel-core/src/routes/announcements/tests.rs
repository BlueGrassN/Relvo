#[cfg(test)]
mod suite {
    //! Announcement tests: CRUD authz, window filtering, tenant scope.

    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::Router;
    use axum::body::to_bytes;
    use axum::http::{Request, StatusCode as HttpStatus};
    use chrono::{Duration, Utc};
    use sea_orm::{ActiveModelTrait, DatabaseConnection, Set};
    use serde_json::{Value, json};
    use tokio::sync::broadcast;
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use super::super::router;
    use crate::entity::{user, workspace};
    use crate::error::ApiError;
    use crate::migration::Migrator;
    use crate::services::auth::{WebSessionAuthorizer, scopes_for_role};
    use crate::state::{AppState, connect_sqlite};
    use crate::traits::{
        AuthSubject, EventBus, ExternalAuthenticator, ExternalCredential, PanelEvent,
    };
    use sea_orm_migration::MigratorTrait;

    struct NoExternal;
    #[async_trait]
    impl ExternalAuthenticator for NoExternal {
        async fn authenticate(
            &self,
            _c: &ExternalCredential,
        ) -> Result<Option<AuthSubject>, ApiError> {
            Ok(None)
        }
    }

    struct CaptureBus {
        tx: broadcast::Sender<PanelEvent>,
    }
    #[async_trait]
    impl EventBus for CaptureBus {
        async fn publish(&self, event: PanelEvent) -> Result<(), ApiError> {
            let _ = self.tx.send(event);
            Ok(())
        }
        fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
            self.tx.subscribe()
        }
    }

    struct World {
        db: DatabaseConnection,
        path: std::path::PathBuf,
        state: AppState,
        ws: Uuid,
        ws2: Uuid,
        admin: AuthSubject,
        member: AuthSubject,
    }

    impl World {
        async fn close(self) {
            let _ = self.db.close().await;
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
            }
        }
        fn app(&self, subject: AuthSubject) -> Router {
            router()
                .with_state(self.state.clone())
                .layer(axum::Extension(subject))
        }
    }

    async fn seed_user(db: &DatabaseConnection, subject: &AuthSubject, email: &str) {
        user::ActiveModel {
            id: Set(subject.user_id),
            email: Set(email.to_owned()),
            password_hash: Set("hash".to_owned()),
            role: Set(subject.role.clone()),
            tg_chat_id: Set(String::new()),
            external_ref: Set(None),
            metadata: Set(None),
        }
        .insert(db)
        .await
        .expect("user");
    }

    async fn setup() -> World {
        let path =
            std::env::temp_dir().join(format!("relvo-announcements-test-{}.db", Uuid::new_v4()));
        let url = format!("sqlite://{}", path.display());
        let db = connect_sqlite(&url).await.expect("connect");
        Migrator::up(&db, None).await.expect("migrate");
        let ws = Uuid::new_v4();
        let ws2 = Uuid::new_v4();
        for (id, name) in [(ws, "ws"), (ws2, "ws2")] {
            workspace::ActiveModel {
                id: Set(id),
                kind: Set("team".to_owned()),
                name: Set(name.to_owned()),
                status: Set("active".to_owned()),
                external_ref: Set(None),
                metadata: Set(None),
            }
            .insert(&db)
            .await
            .expect("workspace");
        }
        let admin = AuthSubject {
            user_id: Uuid::new_v4(),
            role: "super_admin".to_owned(),
            tenant_id: None,
            scopes: scopes_for_role("super_admin"),
            auth_method: "test".to_owned(),
        };
        let member = AuthSubject {
            user_id: Uuid::new_v4(),
            role: "user".to_owned(),
            tenant_id: Some(ws),
            scopes: scopes_for_role("user"),
            auth_method: "test".to_owned(),
        };
        seed_user(&db, &admin, "admin@example.com").await;
        seed_user(&db, &member, "member@example.com").await;
        let (tx, _rx) = broadcast::channel::<PanelEvent>(64);
        let state = AppState::new(
            db.clone(),
            Arc::new(WebSessionAuthorizer),
            Arc::new(NoExternal),
            Arc::new(CaptureBus { tx }),
            "/tmp/relvo-secret-test",
        );
        World {
            db,
            path,
            state,
            ws,
            ws2,
            admin,
            member,
        }
    }

    async fn send(
        app: Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (HttpStatus, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        let payload = match body {
            Some(v) => {
                builder = builder.header("content-type", "application/json");
                axum::body::Body::from(v.to_string())
            }
            None => axum::body::Body::empty(),
        };
        let resp = app
            .oneshot(builder.body(payload).expect("request"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let v: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json body")
        };
        (status, v)
    }

    async fn create(w: &World, body: Value) -> (HttpStatus, Value) {
        send(
            w.app(w.admin.clone()),
            "POST",
            "/api/v1/announcements",
            Some(body),
        )
        .await
    }

    #[tokio::test]
    async fn announcements_crud_authz_and_tenant_scope() {
        let w = setup().await;
        // Ordinary user cannot create (Admin/System denied by authorizer).
        let (status, v) = send(
            w.app(w.member.clone()),
            "POST",
            "/api/v1/announcements",
            Some(json!({"title": "t", "body": "b"})),
        )
        .await;
        assert_eq!(status, HttpStatus::FORBIDDEN, "{v}");

        // Admin creates a global announcement.
        let (status, v) = create(
            &w,
            json!({"title": "Hello", "body": "World", "pinned": true}),
        )
        .await;
        assert_eq!(status, HttpStatus::CREATED, "{v}");
        let global_id = v["data"]["id"].as_str().expect("id").to_owned();
        assert_eq!(v["data"]["created_by"], json!(w.admin.user_id.to_string()));

        // Member sees the global one.
        let (status, v) = send(
            w.app(w.member.clone()),
            "GET",
            "/api/v1/announcements",
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(v["data"]["total"], 1);

        // Other-workspace announcement is invisible (404) to the member.
        let (status, v) = create(
            &w,
            json!({"title": "Other", "body": "b", "workspace_id": w.ws2}),
        )
        .await;
        assert_eq!(status, HttpStatus::CREATED, "{v}");
        let other_id = v["data"]["id"].as_str().expect("id").to_owned();
        let (status, _v) = send(
            w.app(w.member.clone()),
            "GET",
            &format!("/api/v1/announcements/{other_id}"),
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::NOT_FOUND);
        // Admin preview by id works.
        let (status, _v) = send(
            w.app(w.admin.clone()),
            "GET",
            &format!("/api/v1/announcements/{other_id}"),
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::OK);

        // Admin update + delete.
        let (status, v) = send(
            w.app(w.admin.clone()),
            "PUT",
            &format!("/api/v1/announcements/{global_id}"),
            Some(json!({"title": "Updated"})),
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(v["data"]["title"], "Updated");
        let (status, _v) = send(
            w.app(w.admin.clone()),
            "DELETE",
            &format!("/api/v1/announcements/{global_id}"),
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::NO_CONTENT);
        let (status, _v) = send(
            w.app(w.admin.clone()),
            "GET",
            &format!("/api/v1/announcements/{global_id}"),
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::NOT_FOUND);
        let _ = w.ws;
        w.close().await;
    }

    #[tokio::test]
    async fn announcements_window_filtering_pinned_order_and_admin_preview() {
        let w = setup().await;
        let now = Utc::now();
        let past = now - Duration::days(1);
        let future = now + Duration::days(1);
        let (status, _v) = create(
            &w,
            json!({"title": "active-old", "body": "b", "publish_at": past}),
        )
        .await;
        assert_eq!(status, HttpStatus::CREATED);
        let (status, _v) = create(
            &w,
            json!({"title": "pinned", "body": "b", "publish_at": past, "pinned": true}),
        )
        .await;
        assert_eq!(status, HttpStatus::CREATED);
        let (status, _v) = create(
            &w,
            json!({"title": "future", "body": "b", "publish_at": future}),
        )
        .await;
        assert_eq!(status, HttpStatus::CREATED);
        let (status, _v) = create(
        &w,
        json!({"title": "expired", "body": "b", "publish_at": past - Duration::days(2), "expires_at": past}),
    )
    .await;
        assert_eq!(status, HttpStatus::CREATED);

        let (status, v) = send(
            w.app(w.member.clone()),
            "GET",
            "/api/v1/announcements",
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        let items = v["data"]["items"].as_array().expect("items");
        assert_eq!(items.len(), 2, "{v}");
        assert_eq!(items[0]["title"], "pinned");
        assert_eq!(items[1]["title"], "active-old");

        // Admin preview lists everything; ordinary user is denied there.
        let (status, v) = send(
            w.app(w.admin.clone()),
            "GET",
            "/api/v1/announcements?include_inactive=true",
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(v["data"]["total"], 4);
        let (status, _v) = send(
            w.app(w.member.clone()),
            "GET",
            "/api/v1/announcements?include_inactive=true",
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::FORBIDDEN);
        w.close().await;
    }

    #[tokio::test]
    async fn announcements_portal_pagination_keeps_visibility_and_search() {
        let w = setup().await;
        let future = Utc::now() + Duration::days(1);
        for body in [
            json!({"title":"global notice","body":"global","pinned":true}),
            json!({"title":"local","body":"notice","workspace_id":w.ws}),
            json!({"title":"other","body":"text"}),
            json!({"title":"outside","body":"notice","workspace_id":w.ws2}),
            json!({"title":"later","body":"notice","publish_at":future}),
        ] {
            let (status, v) = create(&w, body).await;
            assert_eq!(status, HttpStatus::CREATED, "{v}");
        }

        let member = w.app(w.member.clone());
        let (status, v) = send(
            member.clone(),
            "GET",
            "/api/v1/announcements?page=1&per_page=50",
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(v["data"]["page"], 1);
        assert_eq!(v["data"]["per_page"], 50);
        assert_eq!(v["data"]["total"], 3);
        assert_eq!(v["data"]["items"][0]["title"], "global notice");

        let (status, v) = send(
            member.clone(),
            "GET",
            "/api/v1/announcements?page=2&per_page=1&q=notice&sort=title&include_inactive=false",
            None,
        )
        .await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(v["data"]["page"], 2);
        assert_eq!(v["data"]["per_page"], 1);
        assert_eq!(v["data"]["total"], 2);
        assert_eq!(v["data"]["items"].as_array().expect("items").len(), 1);
        assert_eq!(v["data"]["items"][0]["title"], "local");

        let preview = "/api/v1/announcements?include_inactive=true&page=1&per_page=500";
        let (status, v) = send(w.app(w.admin.clone()), "GET", preview, None).await;
        assert_eq!(status, HttpStatus::OK, "{v}");
        assert_eq!(v["data"]["total"], 5);
        assert_eq!(v["data"]["per_page"], 200);
        assert_eq!(
            send(member, "GET", preview, None).await.0,
            HttpStatus::FORBIDDEN
        );
        w.close().await;
    }

    #[tokio::test]
    async fn announcements_pagination_keeps_defaults_and_query_rejections() {
        let w = setup().await;
        let member = w.app(w.member.clone());
        for suffix in ["", "?cursor=x", "?page=0&per_page=0"] {
            let uri = format!("/api/v1/announcements{suffix}");
            let (status, v) = send(member.clone(), "GET", &uri, None).await;
            assert_eq!(status, HttpStatus::OK, "{uri}: {v}");
            assert_eq!(v["data"]["page"], 1);
            assert_eq!(v["data"]["per_page"], 20);
        }
        // Axum's query extractor returns plain text rather than the JSON envelope.
        for query in [
            "page=bad",
            "per_page=-1",
            "page=1&page=2",
            "include_inactive=bad",
        ] {
            let req = Request::get(format!("/api/v1/announcements?{query}"))
                .body(axum::body::Body::empty())
                .expect("request");
            let resp = member.clone().oneshot(req).await.expect("oneshot");
            assert_eq!(resp.status(), HttpStatus::BAD_REQUEST, "{query}");
        }
        w.close().await;
    }

    #[tokio::test]
    async fn announcements_validation_errors() {
        let w = setup().await;
        let (status, v) = create(&w, json!({"title": "", "body": "b"})).await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{v}");
        let now = Utc::now();
        let (status, v) = create(
        &w,
        json!({"title": "t", "body": "b", "publish_at": now, "expires_at": now - Duration::days(1)}),
    )
    .await;
        assert_eq!(status, HttpStatus::BAD_REQUEST, "{v}");
        let (status, v) = create(
            &w,
            json!({"title": "t", "body": "b", "workspace_id": Uuid::new_v4()}),
        )
        .await;
        assert_eq!(status, HttpStatus::NOT_FOUND, "{v}");
        w.close().await;
    }
}
