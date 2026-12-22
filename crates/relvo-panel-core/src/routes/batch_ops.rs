//! Batch operations on existing routes:
//! `POST /api/v1/routes/batch-ops` (replace-target, switch-ingress/
//! egress, tags, sort-order, suspend/resume passthrough, rate-limit)
//! and `GET /api/v1/routes/export-port-table` (GeoDNS-preferred).
//!
//! Batch creation uses `POST /routes/batch`. Updates reuse the route
//! service's transaction-scoped helpers (`affected_nodes`, `bump_nodes`,
//! `active_from_input`, `retain_status_rows`, billing `sync_cache`,
//! `input_from_model`, `apply_patch`) so that each item runs inside the
//! caller's transaction. `atomic` mode applies
//! the whole batch in ONE `BEGIN IMMEDIATE` transaction (re-read ->
//! patch -> `prepare` -> write -> union old/new affected-node
//! `config_version` bump -> status-row retain per item); any
//! failure rolls back everything — zero rows applied, zero node
//! bumps, zero events/cache syncs (side effects publish once,
//! post-commit). `best_effort` runs the same txn body per item and
//! reports typed `ApiErrorBody` per failed item.

mod apply;
mod endpoint;
mod export;
mod preview;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_export;

use std::collections::HashMap;

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use uuid::Uuid;

use super::routes::Subject;
use crate::dto::envelope::ApiResponse;
use crate::dto::ops::{
    BatchOpItemResult, BatchOpKind, BatchOpsRequest, BatchOpsResponse, MAX_BATCH_OP_ROUTES,
};
use crate::error::{ApiError, ApiErrorBody};
use crate::services::quota::validation;
use crate::services::route::RouteService;
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource, AuthSubject};

/// One preload+authorize outcome per effective route id. The route
/// row itself is re-read inside the apply transaction; only its
/// workspace (for authorization) is consumed here.
pub(super) struct PreparedItem {
    pub index: usize,
    pub route_id: Uuid,
    pub error: Option<ApiErrorBody>,
}

fn err_body(err: &ApiError) -> ApiErrorBody {
    err.body()
}

pub(super) fn body_to_error(body: &ApiErrorBody) -> ApiError {
    ApiError {
        code: body.code,
        message: body.message.clone(),
        params: body.params.clone(),
        request_id: Some(body.request_id.clone()),
    }
}

async fn authorize_route(
    state: &AppState,
    subject: &AuthSubject,
    owner_id: Option<Uuid>,
) -> Result<(), ApiError> {
    state
        .authorizer
        .authorize(subject, AuthAction::Update, AuthResource::Route, owner_id)
        .await
}

fn dedupe(ids: &[Uuid]) -> Vec<Uuid> {
    let mut seen: Vec<Uuid> = Vec::new();
    for id in ids {
        if !seen.contains(id) {
            seen.push(*id);
        }
    }
    seen
}

/// Resolve effective route ids (deduped, order-preserved) plus the
/// sort-order map for `set_sort_order`.
fn resolve_ids(req: &BatchOpsRequest) -> Result<(Vec<Uuid>, HashMap<Uuid, i32>), ApiError> {
    let mut sort_map: HashMap<Uuid, i32> = HashMap::new();
    for item in &req.params.sort_orders {
        if sort_map.insert(item.route_id, item.sort_order).is_some() {
            return Err(validation(
                "params.sort_orders",
                "duplicate route_id in sort_orders",
            ));
        }
    }
    let ids = if req.op == BatchOpKind::SetSortOrder && req.route_ids.is_empty() {
        if sort_map.is_empty() {
            return Err(validation(
                "params.sort_orders",
                "sort_orders is required for set_sort_order",
            ));
        }
        req.params
            .sort_orders
            .iter()
            .map(|s| s.route_id)
            .collect::<Vec<_>>()
    } else {
        if req.route_ids.is_empty() {
            return Err(validation("route_ids", "route_ids is required"));
        }
        dedupe(&req.route_ids)
    };
    if ids.is_empty() {
        return Err(validation("route_ids", "route_ids is required"));
    }
    if ids.len() > MAX_BATCH_OP_ROUTES {
        return Err(validation(
            "route_ids",
            format!("at most {MAX_BATCH_OP_ROUTES} routes per batch op"),
        ));
    }
    if req.op == BatchOpKind::SetSortOrder {
        for id in &ids {
            if !sort_map.contains_key(id) {
                return Err(validation(
                    "params.sort_orders",
                    "every route_id needs a sort_order entry",
                ));
            }
        }
        for id in sort_map.keys() {
            if !ids.contains(id) {
                return Err(validation(
                    "params.sort_orders",
                    "sort_orders contains a route_id not in route_ids",
                ));
            }
        }
    }
    if !req.expected_revisions.is_empty()
        && (!matches!(
            req.op,
            BatchOpKind::ReplaceTarget | BatchOpKind::SwitchIngress | BatchOpKind::SwitchEgress
        ) || req.expected_revisions.len() != ids.len()
            || ids
                .iter()
                .any(|id| req.expected_revisions.get(id).is_none_or(String::is_empty)))
    {
        return Err(validation(
            "expected_revisions",
            "expected one preview revision per changed route",
        ));
    }
    Ok((ids, sort_map))
}

/// Op-parameter sanity that is request-global (checked before any
/// per-item work, in both modes).
fn validate_op_params(req: &BatchOpsRequest) -> Result<(), ApiError> {
    let p = &req.params;
    match req.op {
        BatchOpKind::ReplaceTarget => {
            if p.targets.as_ref().is_none_or(Vec::is_empty) {
                return Err(validation(
                    "params.targets",
                    "targets is required for replace_target",
                ));
            }
        }
        BatchOpKind::SwitchIngress => {
            if p.ingress_group_id.is_none() && p.pinned_ingress_node_id.is_none() {
                return Err(validation(
                    "params.ingress_group_id",
                    "ingress_group_id or pinned_ingress_node_id is required for switch_ingress",
                ));
            }
        }
        BatchOpKind::SwitchEgress => {
            if p.egress_node_id.is_none()
                && (p.egress_group_id.is_none() || p.egress_endpoint.is_some())
            {
                return Err(validation(
                    "params.egress_node_id",
                    "choose a fixed node or provide a group without an endpoint",
                ));
            }
        }
        BatchOpKind::SetTags => {
            if p.tags.is_none() {
                return Err(validation("params.tags", "tags is required for set_tags"));
            }
        }
        BatchOpKind::SetRateLimit => {
            if p.bandwidth_up_bps.is_none() && p.bandwidth_down_bps.is_none() {
                return Err(validation(
                    "params.bandwidth_up_bps",
                    "bandwidth_up_bps or bandwidth_down_bps is required for set_rate_limit",
                ));
            }
            for (field, value) in [
                ("params.bandwidth_up_bps", p.bandwidth_up_bps),
                ("params.bandwidth_down_bps", p.bandwidth_down_bps),
            ] {
                if let Some(Some(v)) = value
                    && v < 0
                {
                    return Err(validation(field, "must be >= 0"));
                }
            }
        }
        BatchOpKind::SetSortOrder | BatchOpKind::Suspend | BatchOpKind::Resume => {}
    }
    Ok(())
}

/// Phase 1: preload workspace authorization per item (no writes).
async fn preload_items(
    state: &AppState,
    service: &RouteService,
    subject: &AuthSubject,
    ids: &[Uuid],
) -> Vec<PreparedItem> {
    let mut items: Vec<PreparedItem> = Vec::with_capacity(ids.len());
    for (index, route_id) in ids.iter().copied().enumerate() {
        let error = match service.get(route_id).await {
            Ok(route) => authorize_route(state, subject, Some(route.workspace_id))
                .await
                .err()
                .map(|err| err_body(&err)),
            Err(err) => Some(err_body(&err)),
        };
        items.push(PreparedItem {
            index,
            route_id,
            error,
        });
    }
    items
}

async fn derived_group(state: &AppState, body: &BatchOpsRequest) -> Option<Uuid> {
    match (
        body.op,
        body.params.ingress_group_id,
        body.params.pinned_ingress_node_id,
    ) {
        (BatchOpKind::SwitchIngress, None, Some(pinned)) => {
            endpoint::resolve_derived_group(&state.db, pinned).await
        }
        _ => None,
    }
}

async fn batch_ops_handler(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Json(body): Json<BatchOpsRequest>,
) -> Result<impl IntoResponse, ApiError> {
    validate_op_params(&body)?;
    let (ids, sort_map) = resolve_ids(&body)?;
    let service = RouteService::from_state(&state);
    let atomic = body.mode == crate::dto::enums::BatchMode::Atomic;

    let items = preload_items(&state, &service, &subject, &ids).await;
    if atomic && let Some(first) = items.iter().find_map(|i| i.error.as_ref()) {
        return Err(body_to_error(first));
    }

    // Pinned-only switch_ingress: resolve the derived group once
    // here (same membership query/order as validate::resolve_ingress)
    // and pass it into the transactional apply, which sets it
    // explicitly on the update patch.
    let derived_group = derived_group(&state, &body).await;

    if atomic {
        // One BEGIN IMMEDIATE transaction for the whole batch: any
        // failure rolls back every item (no rows, node bumps,
        // events, or cache syncs are published pre-commit).
        apply::apply_atomic(
            &state,
            &body,
            &ids,
            &sort_map,
            derived_group,
            subject.user_id,
        )
        .await?;
        let results: Vec<BatchOpItemResult> = items
            .iter()
            .map(|item| BatchOpItemResult {
                index: item.index,
                route_id: item.route_id,
                ok: true,
                error: None,
            })
            .collect();
        return Ok(Json(ApiResponse::new(BatchOpsResponse {
            mode: body.mode,
            op: body.op,
            results,
        })));
    }

    // best_effort: per-item transaction, typed error per item.
    let mut results: Vec<BatchOpItemResult> = Vec::with_capacity(items.len());
    for item in &items {
        if let Some(error) = &item.error {
            results.push(BatchOpItemResult {
                index: item.index,
                route_id: item.route_id,
                ok: false,
                error: Some(error.clone()),
            });
            continue;
        }
        match apply::apply_atomic(
            &state,
            &body,
            &[item.route_id],
            &sort_map,
            derived_group,
            subject.user_id,
        )
        .await
        {
            Ok(()) => results.push(BatchOpItemResult {
                index: item.index,
                route_id: item.route_id,
                ok: true,
                error: None,
            }),
            Err(err) => results.push(BatchOpItemResult {
                index: item.index,
                route_id: item.route_id,
                ok: false,
                error: Some(err_body(&err)),
            }),
        }
    }

    Ok(Json(ApiResponse::new(BatchOpsResponse {
        mode: body.mode,
        op: body.op,
        results,
    })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/routes/batch-ops", post(batch_ops_handler))
        .route("/api/v1/routes/batch-ops/preview", post(preview::handler))
        .route(
            "/api/v1/routes/export-port-table",
            get(export::export_port_table),
        )
}
