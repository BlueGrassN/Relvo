//! Batch route creation handler (`POST /api/v1/routes/batch`):
//! per-workspace authorization — atomic fails the whole request on
//! any denial, `best_effort` turns denials into per-item errors.

use axum::Json;
use axum::extract::State;
use axum::response::IntoResponse;
use uuid::Uuid;

use super::{Subject, authorize, ok};
use crate::dto::enums::BatchMode;
use crate::dto::route::{BatchRouteItemResult, BatchRoutesRequest, BatchRoutesResponse};
use crate::error::{ApiError, ApiErrorBody};
use crate::services::route::RouteService;
use crate::state::AppState;
use crate::traits::AuthAction;
fn err_body(err: &ApiError) -> ApiErrorBody {
    ApiErrorBody {
        code: err.code,
        message: err.message.clone(),
        params: err.params.clone(),
        request_id: err.request_id.clone(),
    }
}

pub(super) async fn batch_routes(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Json(body): Json<BatchRoutesRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let service = RouteService::from_state(&state);
    match body.mode {
        BatchMode::Atomic => {
            // Authorize every distinct item workspace before any write;
            // one denial fails the whole request.
            let mut seen: Vec<Uuid> = Vec::new();
            for item in &body.items {
                if !seen.contains(&item.workspace_id) {
                    seen.push(item.workspace_id);
                    authorize(
                        &state,
                        &subject,
                        AuthAction::Create,
                        Some(item.workspace_id),
                    )
                    .await?;
                }
            }
            let resp = service.batch(&body, Some(subject.user_id)).await?;
            Ok(ok(resp).into_response())
        }
        BatchMode::BestEffort => {
            // Per-item authorization: denied items become per-item
            // error results without reaching the service.
            let mut allowed_idx: Vec<usize> = Vec::new();
            let mut allowed_items = Vec::new();
            let mut results: Vec<BatchRouteItemResult> = (0..body.items.len())
                .map(|index| BatchRouteItemResult {
                    index,
                    route_id: None,
                    ok: false,
                    error: Some(err_body(&ApiError::internal("missing batch result"))),
                })
                .collect();
            for (idx, item) in body.items.iter().enumerate() {
                match authorize(
                    &state,
                    &subject,
                    AuthAction::Create,
                    Some(item.workspace_id),
                )
                .await
                {
                    Ok(()) => {
                        allowed_idx.push(idx);
                        allowed_items.push(item.clone());
                    }
                    Err(err) => {
                        results[idx] = BatchRouteItemResult {
                            index: idx,
                            route_id: None,
                            ok: false,
                            error: Some(err_body(&err)),
                        };
                    }
                }
            }
            if !allowed_items.is_empty() {
                let sub = BatchRoutesRequest {
                    mode: BatchMode::BestEffort,
                    items: allowed_items,
                };
                let sub_resp = service.batch(&sub, Some(subject.user_id)).await?;
                for (pos, result) in sub_resp.results.into_iter().enumerate() {
                    let idx = allowed_idx[pos];
                    results[idx] = BatchRouteItemResult {
                        index: idx,
                        route_id: result.route_id,
                        ok: result.ok,
                        error: result.error,
                    };
                }
            }
            Ok(ok(BatchRoutesResponse {
                mode: BatchMode::BestEffort,
                results,
            })
            .into_response())
        }
    }
}
