//! Node routes. The router carries full
//! `/api/v1/nodes` paths so panel assembly can merge it directly;
//! `AppState` is supplied by the assembly layer.

mod ca;
pub mod handlers;
pub mod user_rates;

use axum::Router;
use axum::routing::{get, post};

use crate::state::AppState;

/// Private router wiring for the operator-configured installation origin.
/// Incoming request headers can never supply or override this value.
#[derive(Clone, Debug)]
pub struct PublicInstallBase(pub String);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/security/ca", get(ca::status).post(ca::advance))
        .route(
            "/api/v1/nodes",
            get(handlers::list_nodes).post(handlers::create_node),
        )
        .route(
            "/api/v1/nodes/{id}",
            get(handlers::get_node)
                .patch(handlers::update_node)
                .delete(handlers::delete_node),
        )
        .route(
            "/api/v1/nodes/{id}/user-rates/{user_id}",
            get(user_rates::get).put(user_rates::set),
        )
        .route("/api/v1/nodes/{id}/drain", post(handlers::drain_node))
        .route("/api/v1/nodes/{id}/resume", post(handlers::resume_node))
        .route(
            "/api/v1/nodes/{id}/cert-revoke",
            post(handlers::cert_revoke_node),
        )
        .route(
            "/api/v1/nodes/{id}/enroll-token",
            post(handlers::issue_enroll_token),
        )
}
