//! Quota lists must apply filtering and a stable order before taking a page.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use relvo_panel_core::dto::envelope::{ApiResponse, PageResponse};
use relvo_panel_core::routes::quotas;
use relvo_panel_core::services::auth::WebSessionAuthorizer;
use tower::ServiceExt as _;

use super::{
    Arc, AuthSubject, EntityTrait, PolicySpec, Set, Uuid, World, quota_grant, quota_policy,
    seed_workspace, setup, subject,
};

fn app(w: &World, role: &str, tenant_id: Option<Uuid>) -> Router {
    let mut state = w.state.clone();
    state.authorizer = Arc::new(WebSessionAuthorizer);
    let actor = AuthSubject {
        role: role.to_owned(),
        tenant_id,
        ..subject()
    };
    quotas::router()
        .with_state(state)
        .layer(axum::Extension(actor))
}

#[derive(serde::Deserialize)]
struct Item {
    id: Uuid,
}

async fn assert_pages(app: &Router, resource: &str, filter: &str, expected: &[Uuid]) {
    let (first, second) = expected.split_at(200);
    for (page, ids) in [(1, first), (2, second)] {
        let uri = format!("/api/v1/{resource}?page={page}&per_page=200{filter}");
        let request = Request::get(&uri).body(Body::empty()).expect("GET");
        let response = app.clone().oneshot(request).await.expect("list");
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let bytes = to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("body");
        let data = serde_json::from_slice::<ApiResponse<PageResponse<Item>>>(&bytes)
            .expect("quota page")
            .data;
        assert_eq!((data.page, data.per_page), (page, 200), "{uri}");
        assert_eq!(data.total, expected.len() as u64, "{uri}");
        assert_eq!(data.items.len(), ids.len(), "{uri}");
        for (item, id) in data.items.iter().zip(ids) {
            assert_eq!(item.id, *id, "{uri}");
        }
    }
}

// The setup fixture adds one unrelated row. Insert the rest in reverse ID
// order with a non-match at the start of the sorted list.
fn all_ids(seed: Uuid) -> Vec<Uuid> {
    let mut ids: Vec<_> = (1..=202).map(Uuid::from_u128).chain([seed]).collect();
    ids.sort_unstable();
    ids
}

#[tokio::test]
async fn policy_search_and_deletion_across_page_boundary() {
    let w = setup(PolicySpec::default()).await;
    let template = quota_policy::Entity::find_by_id(w.policy_id)
        .one(&w.db)
        .await
        .expect("policy query")
        .expect("seed policy");
    let policies = (1..=202).rev().map(|n| quota_policy::ActiveModel {
        id: Set(Uuid::from_u128(n)),
        name: Set(if n == 1 { "other" } else { "shared policy" }.to_owned()),
        ..template.clone().into()
    });
    quota_policy::Entity::insert_many(policies)
        .exec(&w.db)
        .await
        .expect("insert policies");

    let admin = app(&w, "super_admin", None);
    assert_pages(&admin, "quota-policies", "", &all_ids(w.policy_id)).await;
    let matches: Vec<_> = (2..=202).map(Uuid::from_u128).collect();
    assert_pages(&admin, "quota-policies", "&q=policy", &matches).await;
    w.quotas()
        .delete_policy(matches[0], None)
        .await
        .expect("delete first matching policy");
    assert_pages(&admin, "quota-policies", "&q=policy", &matches[1..]).await;
    w.close().await;
}

#[tokio::test]
async fn workspace_grants_and_deletion_across_page_boundary() {
    let w = setup(PolicySpec::default()).await;
    let ws = Uuid::new_v4();
    seed_workspace(&w.db, ws, "member").await;
    let grants = (1..=202).rev().map(|n| quota_grant::ActiveModel {
        id: Set(Uuid::from_u128(n)),
        workspace_id: Set(if n == 1 { w.ws } else { ws }),
        policy_id: Set(w.policy_id),
        total_bytes: Set(1024),
        ..Default::default()
    });
    quota_grant::Entity::insert_many(grants)
        .exec(&w.db)
        .await
        .expect("insert grants");

    let admin = app(&w, "super_admin", None);
    assert_pages(&admin, "quota-grants", "", &all_ids(w.grant_id)).await;
    let member = app(&w, "user", Some(ws));
    let scope = format!("&workspace_id={ws}");
    let own: Vec<_> = (2..=202).map(Uuid::from_u128).collect();
    assert_pages(&member, "quota-grants", &scope, &own).await;
    w.quotas()
        .delete_grant(own[0], None)
        .await
        .expect("delete first workspace grant");
    assert_pages(&member, "quota-grants", &scope, &own[1..]).await;
    w.close().await;
}
