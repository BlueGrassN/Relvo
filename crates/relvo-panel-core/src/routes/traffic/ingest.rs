//! `POST /traffic/batches` — signed-counter batch ingest.
//!
//! The primary agent channel is the hub control stream, where node
//! identity comes from the authenticated mTLS connection. The HTTP mirror
//! for tests and tooling requires both an injected `AuthenticatedNode`
//! extension and a process-wide `BillingService` (see `services::billing`).
//! Requests fail closed if either is missing. The service checks that
//! the body `node_id` matches the authenticated node.

use axum::Json;
use axum::extract::Extension;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::dto::envelope::ApiResponse;
use crate::error::{ApiError, ErrorCode};
use crate::services::billing::{IngestBatch, IngestItem, global_service};

use super::AuthenticatedNode;

/// Signed ingest request (JSON mirror of the proto report; signed
/// counters so server-side `>= 0` enforcement is explicit).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrafficBatchIngestRequest {
    pub node_id: Uuid,
    pub seq_id: i64,
    pub reported_at_unix: i64,
    pub items: Vec<TrafficDeltaIngestItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrafficDeltaIngestItem {
    pub route_id: Uuid,
    /// `ingress|relay|egress|diag`.
    pub leg_role: String,
    pub raw_in_bytes: i64,
    pub raw_out_bytes: i64,
    pub wire_rx_bytes: i64,
    pub wire_tx_bytes: i64,
    pub diag_bytes: i64,
    pub period_hour_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TrafficBatchAckResponse {
    pub seq_id: i64,
    pub accepted_items: u32,
}

impl From<&TrafficBatchIngestRequest> for IngestBatch {
    fn from(req: &TrafficBatchIngestRequest) -> Self {
        Self {
            node_id: req.node_id,
            seq_id: req.seq_id,
            reported_at_unix: req.reported_at_unix,
            items: req
                .items
                .iter()
                .map(|item| IngestItem {
                    route_id: item.route_id,
                    leg_role: item.leg_role.clone(),
                    raw_in_bytes: item.raw_in_bytes,
                    raw_out_bytes: item.raw_out_bytes,
                    wire_rx_bytes: item.wire_rx_bytes,
                    wire_tx_bytes: item.wire_tx_bytes,
                    diag_bytes: item.diag_bytes,
                    period_hour_unix: item.period_hour_unix,
                })
                .collect(),
        }
    }
}

/// `POST /traffic/batches`
pub async fn post_batch(
    authenticated: Option<Extension<AuthenticatedNode>>,
    Json(request): Json<TrafficBatchIngestRequest>,
) -> Result<(StatusCode, Json<ApiResponse<TrafficBatchAckResponse>>), ApiError> {
    let Extension(AuthenticatedNode(node_id)) = authenticated.ok_or_else(|| {
        ApiError::unauthorized("agent authentication required for traffic ingest")
    })?;
    let service = global_service()
        .ok_or_else(|| ApiError::new(ErrorCode::InternalError, "billing service not configured"))?;
    let batch = IngestBatch::from(&request);
    let ack = service.ingest_and_flush(node_id, batch).await?;
    Ok((
        StatusCode::OK,
        Json(ApiResponse::new(TrafficBatchAckResponse {
            seq_id: ack.seq_id,
            accepted_items: ack.accepted_items,
        })),
    ))
}
