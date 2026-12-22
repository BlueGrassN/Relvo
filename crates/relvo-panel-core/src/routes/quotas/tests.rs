#[cfg(test)]
mod suite {
    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use axum::response::Response;
    use sea_orm::{ActiveModelTrait, Set};
    use sea_orm_migration::MigratorTrait;
    use serde_json::json;
    use tokio::sync::broadcast;
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use super::super::router;
    use crate::dto::envelope::{ApiResponse, PageResponse};
    use crate::dto::quota::{QuotaGrantCreateRequest, QuotaGrantResponse};
    use crate::entity::workspace;
    use crate::error::ApiError;
    use crate::migration::Migrator;
    use crate::services::auth::{
        CommunityExternalAuthenticator, WebSessionAuthorizer, scopes_for_role,
    };
    use crate::services::quota::QuotaService;
    use crate::state::{AppState, connect_sqlite};
    use crate::traits::{AuthSubject, EventBus, PanelEvent};

    struct ReadOnlyBus;
    #[async_trait]
    impl EventBus for ReadOnlyBus {
        async fn publish(&self, _event: PanelEvent) -> Result<(), ApiError> {
            panic!("listing grants must not publish events")
        }
        fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
            broadcast::channel(1).1
        }
    }

    async fn setup() -> (AppState, Uuid) {
        let db = connect_sqlite("sqlite::memory:").await.expect("connect");
        Migrator::up(&db, None).await.expect("migrate");
        let service = QuotaService::new(db.clone());
        let policy = serde_json::from_value(json!({
            "name": "portal", "traffic_limit_bytes": 0,
            "max_rules": 0, "max_ports": 0
        }))
        .expect("policy request");
        let policy_id = service
            .create_policy(&policy, None)
            .await
            .expect("policy")
            .id;
        let ws = Uuid::new_v4();
        for (id, name, count) in [(ws, "own", 2), (Uuid::new_v4(), "other", 1)] {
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
            for _ in 0..count {
                let grant = QuotaGrantCreateRequest {
                    workspace_id: id,
                    policy_id,
                    total_bytes: 1024,
                    expires_at: None,
                    external_ref: None,
                    metadata: None,
                };
                service.create_grant(&grant, None).await.expect("grant");
            }
        }
        let state = AppState::new(
            db,
            Arc::new(WebSessionAuthorizer),
            Arc::new(CommunityExternalAuthenticator),
            Arc::new(ReadOnlyBus),
            "",
        );
        (state, ws)
    }

    fn app(state: &AppState, role: &str, tenant_id: Option<Uuid>) -> Router {
        let subject = AuthSubject {
            user_id: Uuid::new_v4(),
            role: role.to_owned(),
            tenant_id,
            scopes: scopes_for_role(role),
            auth_method: "test".to_owned(),
        };
        router()
            .with_state(state.clone())
            .layer(axum::Extension(subject))
    }

    async fn get(app: &Router, suffix: &str) -> Response {
        read(app, &format!("grants{suffix}")).await
    }

    async fn read(app: &Router, path: &str) -> Response {
        let req = Request::get(format!("/api/v1/quota-{path}"))
            .body(Body::empty())
            .expect("request");
        app.clone().oneshot(req).await.expect("oneshot")
    }

    #[tokio::test]
    async fn removed_policy_bandwidth_is_rejected_before_dispatch() {
        let (state, _) = setup().await;
        let admin = app(&state, "super_admin", None);
        let body = json!({
            "name": "limited", "traffic_limit_bytes": 10_000,
            "bandwidth_up_bps": 0, "bandwidth_down_bps": 1_000_000,
            "max_rules": 1, "max_ports": 1
        });
        let request = Request::post("/api/v1/quota-policies")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = admin.oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        state.db.close().await.expect("close");
    }

    #[tokio::test]
    async fn a_workspace_grant_only_exposes_the_shared_policy_for_reading() {
        let (state, ws) = setup().await;
        let member = app(&state, "user", Some(ws));
        let id = list(&member, &format!("?workspace_id={ws}")).await.items[0].policy_id;
        assert_eq!(
            read(&member, &format!("policies/{id}")).await.status(),
            StatusCode::OK
        );
        let uri = format!("/api/v1/quota-policies/{id}");
        for request in [
            Request::put(&uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({"name":"changed"}).to_string()))
                .unwrap(),
            Request::delete(&uri).body(Body::empty()).unwrap(),
        ] {
            let response = member.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        state.db.close().await.unwrap();
    }

    #[tokio::test]
    async fn policy_reads_follow_workspace_grants_before_count_search_and_pagination() {
        let (state, ws) = setup().await;
        let member = app(&state, "user", Some(ws));
        let admin = app(&state, "super_admin", None);
        let service = QuotaService::new(state.db.clone());
        let private = service
            .create_policy(
                &serde_json::from_value(json!({
                    "name": "private", "traffic_limit_bytes": 0,
                    "max_rules": 1, "max_ports": 1
                }))
                .expect("policy request"),
                None,
            )
            .await
            .expect("private policy")
            .id;
        let grants = list(&admin, "").await;
        let other = grants
            .items
            .iter()
            .find(|g| g.workspace_id != ws)
            .expect("other workspace");
        service
            .create_grant(
                &QuotaGrantCreateRequest {
                    workspace_id: other.workspace_id,
                    policy_id: private,
                    total_bytes: 1024,
                    expires_at: None,
                    external_ref: None,
                    metadata: None,
                },
                None,
            )
            .await
            .expect("other grant");

        for (viewer, query, total, count) in [
            (&admin, "", 2, 2),
            (&member, "", 1, 1),
            (&member, "?per_page=1&page=2", 1, 0),
            (&member, "?q=private", 0, 0),
        ] {
            let response = read(viewer, &format!("policies{query}")).await;
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body");
            let data = serde_json::from_slice::<serde_json::Value>(&bytes).expect("json");
            assert_eq!(data["data"]["total"], total);
            assert_eq!(
                data["data"]["items"].as_array().expect("items").len(),
                count
            );
        }
        let hidden = format!("policies/{private}");
        let shared = format!("policies/{}", other.policy_id);
        assert_eq!(read(&member, &shared).await.status(), StatusCode::OK);
        assert_eq!(read(&member, &hidden).await.status(), StatusCode::NOT_FOUND);
        assert_eq!(read(&admin, &hidden).await.status(), StatusCode::OK);
        let missing = app(&state, "user", None);
        assert_eq!(
            read(&missing, "policies").await.status(),
            StatusCode::FORBIDDEN
        );
        state.db.close().await.expect("close");
    }

    async fn list(app: &Router, suffix: &str) -> PageResponse<QuotaGrantResponse> {
        let resp = get(app, suffix).await;
        assert_eq!(resp.status(), StatusCode::OK, "{suffix}");
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("body");
        serde_json::from_slice::<ApiResponse<PageResponse<QuotaGrantResponse>>>(&bytes)
            .expect("page")
            .data
    }

    #[tokio::test]
    async fn grants_portal_pagination_stays_workspace_scoped() {
        let (state, ws) = setup().await;
        let member = app(&state, "user", Some(ws));
        let scope = format!("?workspace_id={ws}");
        let all = list(&member, &format!("{scope}&per_page=200")).await;
        assert_eq!((all.page, all.per_page, all.total), (1, 200, 2));
        assert_eq!(all.items.len(), 2);
        assert!(all.items.iter().all(|grant| grant.workspace_id == ws));

        let first = list(&member, &format!("{scope}&page=1&per_page=1")).await;
        let second = list(&member, &format!("{scope}&page=2&per_page=1")).await;
        assert_eq!((first.page, first.per_page, first.total), (1, 1, 2));
        assert_eq!((second.page, second.per_page, second.total), (2, 1, 2));
        assert_eq!((first.items.len(), second.items.len()), (1, 1));
        assert_ne!(first.items[0].id, second.items[0].id);
        assert_eq!(second.items[0].workspace_id, ws);

        let admin = app(&state, "super_admin", None);
        let unscoped = list(&admin, "?page=1&per_page=500").await;
        assert_eq!((unscoped.per_page, unscoped.total), (200, 3));
        assert_eq!(
            get(&member, "?per_page=200").await.status(),
            StatusCode::FORBIDDEN
        );
        state.db.close().await.expect("close");
    }

    #[tokio::test]
    async fn workspace_members_can_read_but_never_issue_or_change_their_grants() {
        let (state, ws) = setup().await;
        let member = app(&state, "user", Some(ws));
        let query = format!("?workspace_id={ws}");
        let before = list(&member, &query).await;
        let grant = &before.items[0];
        let path = format!("/{}", grant.id);
        assert_eq!(get(&member, &path).await.status(), StatusCode::OK);
        let body = json!({"workspace_id":ws,"policy_id":grant.policy_id,"total_bytes":100});
        for (suffix, payload) in [
            (String::new(), body),
            (format!("{path}/adjust"), json!({"delta_bytes":1})),
            (format!("{path}/extend"), json!({"extend_days":1})),
            (format!("{path}/reset"), json!({})),
        ] {
            let req = Request::post(format!("/api/v1/quota-grants{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap();
            assert_eq!(
                member.clone().oneshot(req).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
        let req = Request::delete(format!("/api/v1/quota-grants{path}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            member.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let after = list(&member, &query).await;
        assert_eq!(
            serde_json::to_value(before).unwrap(),
            serde_json::to_value(after).unwrap()
        );
        state.db.close().await.unwrap();
    }

    #[tokio::test]
    async fn grants_pagination_keeps_defaults_and_query_rejections() {
        let (state, _) = setup().await;
        let admin = app(&state, "super_admin", None);
        for suffix in ["", "?cursor=x", "?page=0&per_page=0&q=x&sort=id"] {
            let page = list(&admin, suffix).await;
            assert_eq!((page.page, page.per_page, page.total), (1, 20, 3));
        }
        for suffix in [
            "?page=bad",
            "?per_page=-1",
            "?per_page=2&per_page=3",
            "?workspace_id=bad",
        ] {
            assert_eq!(
                get(&admin, suffix).await.status(),
                StatusCode::BAD_REQUEST,
                "{suffix}"
            );
        }
        state.db.close().await.expect("close");
    }
}
