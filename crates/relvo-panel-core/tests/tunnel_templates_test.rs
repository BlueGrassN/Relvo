//! Public router against a real migrated SQLite database.
#[path = "fixtures/generation_db.rs"]
mod fixture;
#[path = "tunnel_templates/inventory.rs"]
mod inventory;

use async_trait::async_trait;
use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use fixture::{assert_versions, database_through, exec, group, node, route};
use relvo_panel_core::{
    entity::{route as stored_route, tunnel_template},
    error::ApiError,
    migration::Migrator,
    routes::tunnel_templates,
    services::auth::{
        AUTH_METHOD_COOKIE, CommunityExternalAuthenticator, ROLE_SUPER_ADMIN, ROLE_USER,
        WebSessionAuthorizer,
    },
    state::{AppState, AssignedStreams},
    traits::{AuthSubject, EventBus, PanelEvent},
};
use sea_orm::{DatabaseConnection, EntityTrait};
use sea_orm_migration::{Migration, MigratorTrait};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::broadcast;
use tower::ServiceExt;
use uuid::Uuid;

struct NoEvents;
#[async_trait]
impl EventBus for NoEvents {
    async fn publish(&self, _: PanelEvent) -> Result<(), ApiError> {
        panic!("templates must not publish route changes");
    }
    fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
        broadcast::channel(1).1
    }
}

struct World {
    state: AppState,
    actor: AuthSubject,
    workspace: Uuid,
    ingress: Uuid,
    entry: Uuid,
    exit: Uuid,
}

async fn membership(db: &DatabaseConnection, workspace: Uuid, user: Uuid) {
    exec(
        db,
        "INSERT INTO workspace_member (workspace_id,user_id) VALUES (?,?)",
        vec![workspace.into(), user.into()],
    )
    .await;
}

async fn account(db: &DatabaseConnection, workspace: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    exec(db,r#"INSERT INTO "user" (id,email,password_hash,role,tg_chat_id) VALUES (?,?,'','super_admin','')"#,
        vec![id.into(),format!("{id}@example.test").into()]).await;
    membership(db, workspace, id).await;
    id
}

async fn team(db: &DatabaseConnection) -> Uuid {
    let id = Uuid::new_v4();
    exec(
        db,
        "INSERT INTO workspace (id,kind,name,status) VALUES (?,'team','Team','active')",
        vec![id.into()],
    )
    .await;
    id
}

impl World {
    async fn new() -> Self {
        let db = database_through(16).await;
        let workspace = team(&db).await;
        let user_id = account(&db, workspace).await;
        let entry = node(&db, "entry", 9).await;
        let exit = node(&db, "exit", 12).await;
        let ingress = group(&db, "ingress", &[entry]).await;
        let egress = group(&db, "exit", &[exit]).await;
        exec(
            &db,
            "UPDATE node_group SET role='egress' WHERE id=?",
            vec![egress.into()],
        )
        .await;
        for (id, host) in [(entry, "entry.example"), (exit, "exit.example")] {
            exec(
                &db,
                "UPDATE node SET ed25519_pubkey=?,tunnel_endpoint=? WHERE id=?",
                vec![
                    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".into(),
                    json!({"addr":host,"port":8443}).into(),
                    id.into(),
                ],
            )
            .await;
        }
        route(
            &db,
            workspace,
            ingress,
            Some(entry),
            "many_to_one",
            "18100",
            &[exit],
        )
        .await;
        let old = stored_route::Entity::find().all(&db).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        assert_eq!(stored_route::Entity::find().all(&db).await.unwrap(), old);
        let state = AppState::new(
            db,
            Arc::new(WebSessionAuthorizer),
            Arc::new(CommunityExternalAuthenticator),
            Arc::new(NoEvents),
            "/root",
        );
        let actor = AuthSubject {
            user_id,
            role: ROLE_SUPER_ADMIN.into(),
            tenant_id: Some(workspace),
            scopes: vec![],
            auth_method: AUTH_METHOD_COOKIE.into(),
        };
        Self {
            state,
            actor,
            workspace,
            ingress,
            entry,
            exit,
        }
    }
    fn path(&self) -> Value {
        json!({"name":"远端", "group":self.ingress, "pin":self.entry,"legs":[
            {"nodeId":self.exit,"endpoint":"exit.example:8443","transport":"tls","automatic":true}
        ]})
    }
    fn body(&self) -> Value {
        json!({"expected_user_id":self.actor.user_id,"revision":Uuid::nil(),"paths":[self.path()]})
    }
    fn router(&self) -> Router {
        tunnel_templates::router().with_state(self.state.clone())
    }
    async fn request(&self, body: Option<Value>, status: StatusCode) -> Value {
        let router = self.router().layer(Extension(self.actor.clone()));
        let url = format!("/api/v1/workspaces/{}/tunnel-templates", self.workspace);
        let req = Request::builder()
            .uri(url)
            .method(if body.is_some() { "PUT" } else { "GET" })
            .header("content-type", "application/json")
            .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
            .unwrap();
        let res = router.oneshot(req).await.unwrap();
        let code = res.status();
        if code.is_success() {
            assert_eq!(res.headers()["cache-control"], "private, no-store");
        }
        let bytes = to_bytes(res.into_body(), 250_000).await.unwrap();
        let response: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(code, status, "{response}");
        response
    }
    async fn get(&self) -> Value {
        self.request(None, StatusCode::OK).await["data"].clone()
    }
    async fn save(&self, body: Value) -> Value {
        self.request(Some(body), StatusCode::OK).await["data"].clone()
    }
    async fn reject(&self, body: Value) {
        let response = self.request(Some(body), StatusCode::BAD_REQUEST).await;
        assert!(!response.to_string().contains("not-for-response"));
    }
}

#[tokio::test]
async fn revisioned_catalog_keeps_rules_and_generation_unchanged() {
    let w = World::new().await;
    let db = &w.state.db;
    let old = stored_route::Entity::find().all(db).await.unwrap();
    let before = w.get().await;
    assert_eq!(before["paths"], json!([]));
    assert_eq!(before["revision"], json!(Uuid::nil()));
    let mut body = w.body();
    let saved = w.save(body.clone()).await;
    assert_eq!(w.get().await, saved);
    assert_eq!(saved["paths"], body["paths"]);
    assert_ne!(saved["revision"], before["revision"]);
    w.request(Some(body.clone()), StatusCode::CONFLICT).await;
    body["revision"] = saved["revision"].clone();
    body["paths"][0]["name"] = json!("updated");
    let next = w.save(body).await;
    assert_ne!(next["revision"], saved["revision"]);
    let cleared = w
        .save(json!({"expected_user_id":w.actor.user_id,"paths":[],"revision":next["revision"]}))
        .await;
    assert_ne!(cleared["revision"], before["revision"]);
    w.request(Some(w.body()), StatusCode::CONFLICT).await;
    assert_eq!(stored_route::Entity::find().all(db).await.unwrap(), old);
    assert_versions(db, &[(w.entry, 9), (w.exit, 12)]).await;
}

#[tokio::test]
async fn membership_and_expected_account_enforced_even_for_an_operator() {
    let mut w = World::new().await;
    let url = format!("/api/v1/workspaces/{}/tunnel-templates", w.workspace);
    let missing = w
        .router()
        .oneshot(Request::builder().uri(&url).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    let body = w.body();
    let saved = w.save(body.clone()).await;
    let db = w.state.db.clone();
    let owner = w.actor.user_id;
    w.actor.user_id = account(&db, w.workspace).await;
    assert_eq!(w.get().await["paths"], json!([]));
    w.request(Some(body), StatusCode::FORBIDDEN).await;
    let stale = w
        .router()
        .layer(Extension(w.actor.clone()))
        .oneshot(
            Request::builder()
                .uri(format!("{url}?expected_user_id={owner}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);
    w.actor.role = ROLE_USER.into();
    w.request(Some(w.body()), StatusCode::FORBIDDEN).await;
    w.actor.role = ROLE_SUPER_ADMIN.into();
    w.actor.user_id = owner;
    let original = w.workspace;
    w.workspace = team(&db).await;
    w.request(None, StatusCode::FORBIDDEN).await;
    w.actor.tenant_id = Some(w.workspace);
    w.request(None, StatusCode::FORBIDDEN).await;
    membership(&db, w.workspace, owner).await;
    assert_eq!(w.get().await["paths"], json!([]));
    w.workspace = original;
    w.actor.tenant_id = Some(original);
    assert_eq!(w.get().await, saved);
    exec(
        &db,
        "UPDATE workspace SET status='disabled' WHERE id=?",
        vec![original.into()],
    )
    .await;
    w.request(None, StatusCode::FORBIDDEN).await;
    exec(
        &db,
        "DELETE FROM workspace_member WHERE workspace_id=?",
        vec![original.into()],
    )
    .await;
    assert_eq!(
        tunnel_template::Entity::find().all(&db).await.unwrap(),
        Vec::<tunnel_template::Model>::new()
    );
}

#[tokio::test]
async fn populated_catalog_protects_downgrade_empty_catalog_downgrades_and_upgrades() {
    let w = World::new().await;
    let first = w.save(w.body()).await;
    let db = &w.state.db;
    let applied = Migrator::get_applied_migrations(db).await.unwrap();
    let template_index = applied
        .iter()
        .position(|m| m.name() == "m0047_tunnel_templates")
        .expect("template migration applied");
    let later = applied.len() - template_index - 1;
    if later > 0 {
        Migrator::down(db, Some(u32::try_from(later).unwrap()))
            .await
            .unwrap();
    }
    assert!(Migrator::down(db, Some(1)).await.is_err());
    assert_eq!(w.get().await, first);
    w.save(json!({"revision":first["revision"],"expected_user_id":w.actor.user_id,"paths":[]}))
        .await;
    Migrator::down(db, Some(1)).await.unwrap();
    let remaining = Migrator::get_applied_migrations(db).await.unwrap();
    assert!(
        remaining
            .iter()
            .map(Migration::name)
            .eq(applied[..template_index].iter().map(Migration::name))
    );
    Migrator::up(db, None).await.unwrap();
    assert_eq!(w.get().await["paths"], json!([]));
    assert_versions(db, &[(w.entry, 9), (w.exit, 12)]).await;
}

#[tokio::test]
async fn concurrent_writers_have_one_winner_on_first_save_and_edit() {
    use relvo_panel_core::services::tunnel_templates::replace;
    let w = World::new().await;
    for _ in 0..2 {
        let mut a = w.body();
        a["revision"] = w.get().await["revision"].clone();
        let mut b = a.clone();
        b["paths"][0]["name"] = json!("other");
        let send = |v| {
            replace(
                &w.state,
                &w.actor,
                w.workspace,
                serde_json::from_value(v).unwrap(),
            )
        };
        let (one, two) = tokio::join!(send(a), send(b));
        let ((Ok(saved), Err(err)) | (Err(err), Ok(saved))) = (one, two) else {
            panic!("expected one writer");
        };
        assert_eq!(err.code, relvo_panel_core::error::ErrorCode::Conflict);
        assert_eq!(w.get().await, serde_json::to_value(saved).unwrap());
    }
}
