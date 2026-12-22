//! Site security administrators coordinate a generation at a time. Returning
//! HTTP 200 reports the durable phase only. Node readiness is reported by
//! authenticated clients after they have installed their matching trust set.
use std::sync::Arc;

use crate::dto::ApiResponse;
use crate::error::ApiError;
use crate::hub::{Hub, make_envelope};
use crate::routes::auth::AuthSubjectExtractor;
use crate::security::admin::require_security_admin;
use crate::services::ca::{
    CaService,
    rotation::{RotationRequest, RotationStatus},
};
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource};
use axum::{Extension, Json, extract::State};
use relvo_proto::v1::control_envelope::Payload;

fn ca(state: &AppState) -> Result<&CaService, ApiError> {
    state
        .ca_service
        .as_deref()
        .ok_or_else(|| ApiError::internal("CA unavailable"))
}

pub async fn status(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
) -> Result<Json<ApiResponse<RotationStatus>>, ApiError> {
    require_security_admin(&state.authorizer, &subject, None).await?;
    Ok(Json(ApiResponse::new(ca(&state)?.rotation_status().await?)))
}

pub async fn advance(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    hub: Option<Extension<Arc<Hub>>>,
    Json(request): Json<RotationRequest>,
) -> Result<Json<ApiResponse<RotationStatus>>, ApiError> {
    require_security_admin(&state.authorizer, &subject, None).await?;
    state
        .authorizer
        .authorize(&subject, AuthAction::Admin, AuthResource::System, None)
        .await?;
    let status = ca(&state)?.advance_rotation(request).await?;
    tracing::info!(operator = %subject.user_id, phase = ?status.phase, "CA rotation requested");
    if let Some(Extension(hub)) = hub {
        for id in hub.connected_nodes() {
            // A full telemetry queue must not disconnect a node for a
            // best-effort nudge. Its autonomous poll repairs a missed one.
            if let Some(slot) = hub.slot(id) {
                let _ = slot.tx.try_send(make_envelope(
                    Payload::CaRotation(relvo_proto::v1::CaRotation::default()),
                    "",
                    "",
                ));
            }
        }
    }
    Ok(Json(ApiResponse::new(status)))
}
