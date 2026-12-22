//! Route and tunnel template inventory for the API export.
use super::{
    ApiErrorBody, ApiResponse, Path, RouteCreateRequest, RoutePreviewResponse, RouteResponse,
    RouteUpdateRequest, TunnelTemplateCatalog, TunnelTemplateUpdate, Uuid,
};
use relvo_panel_core::dto::{
    BatchRoutesRequest, BatchRoutesResponse, RouteExtendRequest, RouteNodeStatusResponse,
    TrafficAdjustRequest,
};

#[utoipa::path(
    get, path = "/api/v1/workspaces/{workspace_id}/tunnel-templates",
    params(("workspace_id" = Uuid, Path, description = "Current workspace"),
        ("expected_user_id" = Option<Uuid>, Query, description = "Reject an account switch")),
    responses(
        (status = 200, description = "Personal catalog and revision", body = ApiResponse<TunnelTemplateCatalog>),
        (status = 401, description = "Unauthenticated", body = ApiErrorBody),
        (status = 403, description = "Workspace access denied", body = ApiErrorBody)
    )
)]
pub fn read_templates(Path(_workspace_id): Path<Uuid>) {}

#[utoipa::path(
    put, path = "/api/v1/workspaces/{workspace_id}/tunnel-templates",
    params(("workspace_id" = Uuid, Path, description = "Current workspace")),
    request_body = TunnelTemplateUpdate,
    responses(
        (status = 200, description = "Saved personal catalog and new revision", body = ApiResponse<TunnelTemplateCatalog>),
        (status = 400, description = "Invalid template or unavailable inventory", body = ApiErrorBody),
        (status = 401, description = "Unauthenticated", body = ApiErrorBody),
        (status = 403, description = "Workspace access denied", body = ApiErrorBody),
        (status = 409, description = "Revision changed", body = ApiErrorBody)
    )
)]
pub fn replace_templates(Path(_workspace_id): Path<Uuid>) {}

#[utoipa::path(get, path = "/api/v1/routes",
    params(
        ("workspace_id" = Option<Uuid>, Query, description = "Authorized workspace, defaults to the active session"),
        ("q" = Option<String>, Query, description = "Literal remark, external ID, matcher, destination or port, plus permitted user and workspace names"),
        ("protocol" = Option<relvo_panel_core::dto::enums::Protocol>, Query, description = "Exact protocol"),
        ("lifecycle_state" = Option<relvo_panel_core::dto::enums::RouteLifecycleState>, Query, description = "Exact lifecycle state"),
        ("page" = Option<u32>, Query, description = "One-based page number"),
        ("per_page" = Option<u32>, Query, description = "Rows per page")
    ),
    responses((status = 200, description = "List filtered routes in order", body=ApiResponse<relvo_panel_core::dto::envelope::PageResponse<RouteResponse>>))
)]
pub fn list_routes() {}

#[utoipa::path(post, path = "/api/v1/routes", request_body = RouteCreateRequest, responses((status = 201, description = "Create route", body = ApiResponse<RouteResponse>)))]
pub fn create_route() {}

#[utoipa::path(post, path = "/api/v1/routes/preview", request_body = RouteCreateRequest,
    responses((status=200, description="Check placement without reserving a port", body=ApiResponse<RoutePreviewResponse>),
    (status=400, description="Invalid route", body=ApiErrorBody),(status=409, description="Placement conflict", body=ApiErrorBody)))]
pub fn preview_create() {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/preview", request_body = RouteUpdateRequest,
    params(("id" = Uuid, Path, description="Existing route")),
    responses((status=200, description="Preview a route edit and the affected nodes", body=ApiResponse<RoutePreviewResponse>),
    (status=400, description="Invalid route", body=ApiErrorBody),(status=409, description="Revision or placement conflict", body=ApiErrorBody)))]
pub fn preview_update(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/batch", request_body = BatchRoutesRequest, responses((status = 200, description = "Batch route operations (ApiResponse envelope)", body = ApiResponse<BatchRoutesResponse>)))]
pub fn batch_routes() {}

#[utoipa::path(get, path = "/api/v1/routes/{id}", responses((status = 200, description = "Get route", body = ApiResponse<RouteResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Route id")))]
pub fn get_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(put, path = "/api/v1/routes/{id}", request_body = RouteUpdateRequest, responses((status = 200, description = "Update route", body = ApiResponse<RouteResponse>)), params(("id" = Uuid, description = "Route id")))]
pub fn update_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(patch, path = "/api/v1/routes/{id}", request_body = RouteUpdateRequest, responses((status = 200, description = "Patch route", body = ApiResponse<RouteResponse>)), params(("id" = Uuid, description = "Route id")))]
pub fn patch_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(delete, path = "/api/v1/routes/{id}", responses((status = 204, description = "Delete route")), params(("id" = Uuid, description = "Route id")))]
pub fn delete_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/suspend", responses((status = 200, description = "Suspend route (ApiResponse envelope)", body = ApiResponse<RouteResponse>)), params(("id" = Uuid, description = "Route id")))]
pub fn suspend_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/resume", responses((status = 200, description = "Resume route (ApiResponse envelope)", body = ApiResponse<RouteResponse>)), params(("id" = Uuid, description = "Route id")))]
pub fn resume_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/traffic/adjust", request_body = TrafficAdjustRequest, responses((status = 200, description = "Adjust route traffic allowance (ApiResponse envelope)", body = ApiResponse<RouteResponse>)), params(("id" = Uuid, description = "Route id")))]
pub fn adjust_route_traffic(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/extend", request_body = RouteExtendRequest, responses((status = 200, description = "Extend route (ApiResponse envelope)", body = ApiResponse<RouteResponse>)), params(("id" = Uuid, description = "Route id")))]
pub fn extend_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(get, path = "/api/v1/routes/{id}/status", responses((status = 200, description = "Per-node route sync status (ApiResponse envelope)", body = ApiResponse<Vec<RouteNodeStatusResponse>>)), params(("id" = Uuid, description = "Route id")))]
pub fn route_status(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/batch-ops/preview",
    request_body = relvo_panel_core::dto::ops::BatchOpsRequest,
    responses(
        (status = 200, description = "Read-only target, ingress or egress changes with per-rule checks", body = ApiResponse<relvo_panel_core::dto::ops::BatchOpsPreview>),
        (status = 400, description = "Invalid batch operation", body = ApiErrorBody),
        (status = 401, description = "Unauthenticated", body = ApiErrorBody)
    )
)]
pub fn preview_batch_ops() {}
