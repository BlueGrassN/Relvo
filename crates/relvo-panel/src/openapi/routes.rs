//! Route and tunnel template inventory for the API export.
use super::{
    ApiErrorBody, ApiResponse, Path, RouteCreateRequest, RouteResponse, RouteUpdateRequest,
    TunnelTemplateCatalog, TunnelTemplateUpdate, Uuid,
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

#[utoipa::path(get, path = "/api/v1/routes", responses((status = 200, description = "List routes (ApiResponse envelope)")))]
pub fn list_routes() {}

#[utoipa::path(post, path = "/api/v1/routes", request_body = RouteCreateRequest, responses((status = 201, description = "Create route", body = ApiResponse<RouteResponse>)))]
pub fn create_route() {}

#[utoipa::path(post, path = "/api/v1/routes/batch", responses((status = 200, description = "Batch route operations (ApiResponse envelope)")))]
pub fn batch_routes() {}

#[utoipa::path(get, path = "/api/v1/routes/by-ref/{external_ref}", responses((status = 200, description = "Get route by external ref", body = ApiResponse<RouteResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("external_ref" = String, description = "External reference"), ("workspace_id" = Uuid, Query)))]
pub fn get_route_by_ref(Path(_external_ref): Path<String>) {}

#[utoipa::path(get, path = "/api/v1/routes/{id}", responses((status = 200, description = "Get route", body = ApiResponse<RouteResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Route id")))]
pub fn get_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(put, path = "/api/v1/routes/{id}", request_body = RouteUpdateRequest, responses((status = 200, description = "Update route", body = ApiResponse<RouteResponse>)), params(("id" = Uuid, description = "Route id")))]
pub fn update_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(patch, path = "/api/v1/routes/{id}", request_body = RouteUpdateRequest, responses((status = 200, description = "Patch route", body = ApiResponse<RouteResponse>)), params(("id" = Uuid, description = "Route id")))]
pub fn patch_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(delete, path = "/api/v1/routes/{id}", responses((status = 200, description = "Delete route (ApiResponse envelope)")), params(("id" = Uuid, description = "Route id")))]
pub fn delete_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/suspend", responses((status = 200, description = "Suspend route (ApiResponse envelope)")), params(("id" = Uuid, description = "Route id")))]
pub fn suspend_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/resume", responses((status = 200, description = "Resume route (ApiResponse envelope)")), params(("id" = Uuid, description = "Route id")))]
pub fn resume_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/traffic/adjust", responses((status = 200, description = "Adjust route traffic allowance (ApiResponse envelope)")), params(("id" = Uuid, description = "Route id")))]
pub fn adjust_route_traffic(Path(_id): Path<Uuid>) {}

#[utoipa::path(post, path = "/api/v1/routes/{id}/extend", responses((status = 200, description = "Extend route (ApiResponse envelope)")), params(("id" = Uuid, description = "Route id")))]
pub fn extend_route(Path(_id): Path<Uuid>) {}

#[utoipa::path(get, path = "/api/v1/routes/{id}/status", responses((status = 200, description = "Per-node route sync status (ApiResponse envelope)")), params(("id" = Uuid, description = "Route id")))]
pub fn route_status(Path(_id): Path<Uuid>) {}
