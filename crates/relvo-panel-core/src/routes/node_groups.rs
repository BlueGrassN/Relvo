//! Node-group routes use full `/api/v1/node-groups` paths for direct
//! merging into the panel router.

pub mod handlers;

use axum::Router;
use axum::routing::get;

use crate::state::AppState;
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/node-groups",
            get(handlers::list_groups).post(handlers::create_group),
        )
        .route(
            "/api/v1/node-groups/{id}",
            get(handlers::get_group)
                .patch(handlers::update_group)
                .delete(handlers::delete_group),
        )
        .route(
            "/api/v1/node-groups/{id}/sources",
            get(handlers::get_sources).put(handlers::set_sources),
        )
        .route("/api/v1/node-groups/{id}/ports", get(handlers::group_ports))
        .route(
            "/api/v1/node-groups/{id}/members",
            get(handlers::list_members)
                .post(handlers::add_member)
                .put(handlers::replace_members),
        )
        .route(
            "/api/v1/node-groups/{id}/members/{node_id}",
            axum::routing::delete(handlers::remove_member),
        )
}
