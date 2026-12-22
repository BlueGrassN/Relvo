//! Read-only batch previews. Run policy checks before opening the shared
//! transaction so authorizers using the same connection pool cannot deadlock.
use std::collections::HashMap;

use super::{
    Subject, apply, derived_group, endpoint::Egress, err_body, resolve_ids, validate_op_params,
};
use crate::{
    dto::{
        ApiResponse,
        ops::{BatchOpChange, BatchOpKind, BatchOpPreviewItem, BatchOpsPreview, BatchOpsRequest},
    },
    error::ApiError,
    services::{
        quota::{begin_immediate, map_db, validation},
        route::{RouteService, model::RouteInput},
    },
    state::AppState,
    traits::{AuthAction, AuthResource},
};
use axum::{Json, extract::State};

fn snapshot(input: &RouteInput, op: BatchOpKind) -> Vec<String> {
    match op {
        BatchOpKind::ReplaceTarget => input
            .targets
            .iter()
            .map(|t| {
                if t.host.contains(':') {
                    format!("[{}]:{}", t.host, t.port)
                } else {
                    format!("{}:{}", t.host, t.port)
                }
            })
            .collect(),
        BatchOpKind::SwitchIngress => input
            .ingress_group_id
            .into_iter()
            .chain(input.pinned_ingress_node_id)
            .map(|id| id.to_string())
            .collect(),
        BatchOpKind::SwitchEgress => input
            .hops
            .last()
            .map(|hop| {
                hop.group_id()
                    .into_iter()
                    .map(|id| id.to_string())
                    .chain([hop.node_id.to_string(), hop.endpoint.clone()])
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

pub(super) async fn handler(
    State(state): State<AppState>,
    Subject(actor): Subject,
    Json(req): Json<BatchOpsRequest>,
) -> Result<Json<ApiResponse<BatchOpsPreview>>, ApiError> {
    validate_op_params(&req)?;
    if !matches!(
        req.op,
        BatchOpKind::ReplaceTarget | BatchOpKind::SwitchIngress | BatchOpKind::SwitchEgress
    ) {
        return Err(validation("op", "select a placement or target change"));
    }
    let (ids, sort_map) = resolve_ids(&req)?;
    let service = RouteService::from_state(&state);
    let mut denied = HashMap::new();
    for id in &ids {
        let permission = async {
            let owner = Some(service.get(*id).await?.workspace_id);
            for action in [AuthAction::Read, AuthAction::Update] {
                state
                    .authorizer
                    .authorize(&actor, action, AuthResource::Route, owner)
                    .await?;
            }
            Ok::<_, ApiError>(())
        }
        .await;
        if let Err(error) = permission {
            denied.insert(*id, error);
        }
    }
    let derived = derived_group(&state, &req).await;
    let txn = begin_immediate(&state.db).await?;
    let mut staged = Vec::with_capacity(ids.len());
    let mut results = Vec::with_capacity(ids.len());
    for (index, id) in ids.into_iter().enumerate() {
        let outcome = async {
            if let Some(error) = denied.remove(&id) {
                return Err(error);
            }
            let egress = Egress::load(&txn, &req, state.assigned_streams).await?;
            let mut before = Vec::new();
            let (config_revision, after, affected_node_count) = service
                .preview_batch_edit(
                    &txn,
                    id,
                    req.expected_revisions.get(&id).map(String::as_str),
                    &mut staged,
                    |input| {
                        before = snapshot(input, req.op);
                        apply::edit_input(&req, input, id, &sort_map, derived, egress.as_ref())
                    },
                )
                .await?;
            Ok(BatchOpChange {
                before,
                after: snapshot(&after, req.op),
                config_revision,
                affected_node_count,
            })
        }
        .await;
        results.push(BatchOpPreviewItem {
            index,
            route_id: id,
            ok: outcome.is_ok(),
            error: outcome.as_ref().err().map(err_body),
            change: outcome.ok(),
        });
    }
    txn.rollback().await.map_err(map_db)?;
    Ok(Json(ApiResponse::new(BatchOpsPreview {
        mode: req.mode,
        op: req.op,
        results,
    })))
}
