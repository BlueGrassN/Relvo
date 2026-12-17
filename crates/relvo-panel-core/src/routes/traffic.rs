//! Traffic statistics endpoints.
//!
//! - `POST /traffic/batches` — batch ingest (HTTP mirror of the
//!   hub `TrafficBatchReport` channel; see `ingest` for the
//!   fail-closed auth seam).
//! - `GET /traffic/routes/{route_id}/rollups` — per-route rollups.
//! - `GET /traffic/nodes/{node_id}/rollups` — per-node NIC rollups.
//!
//! Responses use the `ApiResponse` envelope and queries use the
//! `dto::billing` types. The binary mounts this `AppState` router
//! (axum 0.8 `/{id}` syntax). Reads require an `AuthSubject` extension
//! and the HTTP ingest route requires an `AuthenticatedNode` extension.

pub mod ingest;
pub mod query;

pub use ingest::{TrafficBatchAckResponse, TrafficBatchIngestRequest, TrafficDeltaIngestItem};

use axum::Router;
use axum::routing::{get, post};
use uuid::Uuid;

use crate::state::AppState;

/// Authenticated agent node identity, injected by future
/// agent-token middleware (or the hub's mTLS identity for the
/// non-HTTP path). Handlers fail closed when it is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedNode(pub Uuid);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/traffic/batches", post(ingest::post_batch))
        .route(
            "/traffic/routes/{route_id}/rollups",
            get(query::get_route_rollups),
        )
        .route(
            "/traffic/nodes/{node_id}/rollups",
            get(query::get_node_rollups),
        )
}
