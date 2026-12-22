use super::{
    ApiError, ApiResponse, AppState, AuthSubjectExtractor, DiagTaskDispatcher, Extension, Json,
    Path, State, Uuid, authorize_diag, authorize_route_diagnostic, invalid,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenerCheck {
    pub task_id: Uuid,
    pub rule_id: Uuid,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ListenerResult {
    pub node_id: Uuid,
    pub rule_id: Uuid,
    pub listening: bool,
    pub reachable: bool,
    pub latency_ms: f64,
    pub checked_from_node_id: Uuid,
}

#[utoipa::path(post,path="/api/v1/nodes/{node_id}/diag-listener",
    params(("node_id"=Uuid,description="Enrolled TCP ingress node")),
    request_body=ListenerCheck,
    responses((status=200,description="Installed listener and independent connection result",body=ApiResponse<ListenerResult>),
    (status=409,description="No eligible published signed TCP listener")))]
pub async fn check(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
    Path(node): Path<Uuid>,
    dispatcher: Option<Extension<Arc<dyn DiagTaskDispatcher>>>,
    Json(body): Json<ListenerCheck>,
) -> Result<Json<ApiResponse<ListenerResult>>, ApiError> {
    authorize_diag(&state, &subject).await?;
    if body.rule_id.is_nil() || body.task_id.is_nil() {
        return Err(invalid("rule_id", "expected non-nil task and rule ids"));
    }
    authorize_route_diagnostic(&state, &subject, body.rule_id).await?;
    let Some(Extension(dispatcher)) = dispatcher else {
        return Err(ApiError::internal("diagnostic dispatcher not configured"));
    };
    Ok(Json(ApiResponse::new(
        dispatcher
            .listener(&state.db, node, body, (&subject).into())
            .await?,
    )))
}
