//! Traffic statistics endpoints.
//!
//! Agents report counters through the authenticated control stream.
//! - `GET /traffic/routes/{route_id}/rollups` — per-route rollups.
//! - `GET /traffic/nodes/{node_id}/rollups` — per-node NIC rollups.
//! - `GET /traffic/nodes/{node_id}/interfaces` — interface statistics.
//!
//! Responses use the `ApiResponse` envelope and queries use the
//! `dto::billing` types. The binary mounts this `AppState` router
//! (axum 0.8 `/{id}` syntax). Reads require an `AuthSubject` extension.

pub mod query;

use axum::Router;
use axum::routing::get;

use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/traffic/routes/{route_id}/rollups",
            get(query::get_route_rollups),
        )
        .route(
            "/traffic/nodes/{node_id}/rollups",
            get(query::get_node_rollups),
        )
        .route(
            "/traffic/nodes/{node_id}/interfaces",
            get(query::get_interface_rollups),
        )
}
