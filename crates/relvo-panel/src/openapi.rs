//! Console type-generation schema, relative to the configured mount point.
//! The private control socket is a separate mTLS listener. The ACME
//! challenge is mounted at the site root. Keep the route inventory test and
//! the generated browser bindings in sync whenever a handler changes.

use crate::router::agent_settings::{AgentAddress, AgentSettings};
use axum::extract::Path;
use utoipa::OpenApi;
use uuid::Uuid;

use relvo_panel_core::ApiErrorBody;
use relvo_panel_core::dto::tunnel_template::{
    TunnelTemplate, TunnelTemplateCatalog, TunnelTemplateLeg, TunnelTemplateUpdate,
};
use relvo_panel_core::dto::{
    ApiResponse, CapabilitiesResponse, ChangePasswordRequest, ChangePasswordResponse,
    ExportPortTableResponse, HealthResponse, NodeCreateRequest, NodeResponse, NodeUpdateRequest,
    QuotaPolicyCreateRequest, QuotaPolicyResponse, QuotaPolicyUpdateRequest, RingLogSnapshotDto,
    RouteCreateRequest, RoutePreviewResponse, RouteResponse, RouteUpdateRequest,
};
use relvo_panel_core::services::ca::rotation::{RotationRequest, RotationStatus};
use relvo_panel_core::services::node_group::sources::GroupSources;

/// Panel API document assembled for web development.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Relvo Panel API",
        version = env!("CARGO_PKG_VERSION"),
        description = "Paths are relative to the secret base path. API successes use the ApiResponse envelope except /api/v1/health (bare). Exception: /.well-known/acme-challenge/{token} is mounted at the site root, outside the secret base path."
    ),
    paths(
        stubs::health,
        stubs::capabilities,
        stubs::login,
        stubs::change_password,
        stubs::logout,
        stubs::me,
        stubs::stream_events,
        stubs::traffic_route_rollups,
        stubs::traffic_node_rollups,
        stubs::traffic_node_interfaces,
        stubs::list_nodes,
        routes::patch_route,
        stubs::create_node,
        stubs::get_node,
        relvo_panel_core::routes::nodes::user_rates::get,
        relvo_panel_core::routes::nodes::user_rates::set,
        stubs::update_node,
        stubs::delete_node,
        stubs::drain_node,
        stubs::resume_node,
        stubs::issue_enroll_token,
        stubs::list_groups,
        stubs::create_group,
        stubs::get_group,
        stubs::group_ports,
        stubs::cert_revoke_node,
        stubs::ca_status,
        stubs::advance_ca,
        stubs::update_group,
        stubs::delete_group,
        stubs::get_sources,
        stubs::set_sources,
        stubs::list_members,
        stubs::add_member,
        stubs::replace_members,
        stubs::remove_member,
        routes::read_templates,
        routes::replace_templates,
        routes::list_routes,
        routes::create_route,
        routes::preview_create,
        routes::preview_update,
        routes::batch_routes,
        routes::get_route,
        routes::update_route,
        routes::delete_route,
        routes::suspend_route,
        routes::resume_route,
        routes::adjust_route_traffic,
        routes::extend_route,
        routes::route_status,
        stubs::list_policies,
        stubs::create_policy,
        stubs::get_policy,
        stubs::update_policy,
        stubs::patch_policy,
        stubs::delete_policy,
        stubs::list_grants,
        stubs::create_grant,
        stubs::get_grant,
        stubs::delete_grant,
        stubs::adjust_grant,
        stubs::extend_grant,
        stubs::reset_grant,
        stubs::list_sessions,
        stubs::revoke_session,
        stubs::revoke_all_sessions,
        stubs::register,
        stubs::create_invite,
        stubs::list_invites,
        stubs::revoke_invite,
        stubs::get_security_settings,
        stubs::update_security_settings,
        stubs::test_alert_channel,
        stubs::unlock_login_lockout,
        stubs::list_security_events,
        stubs::list_announcements,
        stubs::create_announcement,
        stubs::get_announcement,
        stubs::update_announcement,
        stubs::patch_announcement,
        stubs::delete_announcement,
        stubs::batch_ops,
        routes::preview_batch_ops,
        stubs::export_port_table,
        relvo_panel_core::routes::diag::links::read,
        stubs::diag_reachability,
        stubs::diag_segment,
        stubs::diag_throughput,
        relvo_panel_core::routes::diag::run_path,
        relvo_panel_core::routes::diag::listener::check,
        stubs::ring_log,
        stubs::status_page,
        stubs::get_backup_config,
        stubs::put_backup_config,
        stubs::export_backup,
        stubs::validate_backup_restore,
        stubs::stage_backup_restore,
        stubs::push_backup,
        stubs::preview_import,
        stubs::enroll,
        stubs::get_agent_settings,
        stubs::put_agent_settings,
        stubs::check_agent_settings,
        stubs::install_script,
        stubs::install_binary,
        stubs::acme_challenge
    ),
    components(schemas(AgentAddress, ApiResponse<AgentSettings>, HealthResponse, CapabilitiesResponse, ApiErrorBody,
        ChangePasswordRequest, ChangePasswordResponse, ApiResponse<ChangePasswordResponse>,
        TunnelTemplateLeg, TunnelTemplate, TunnelTemplateCatalog, TunnelTemplateUpdate,
        ApiResponse<TunnelTemplateCatalog>, RouteCreateRequest, RouteUpdateRequest,
        ApiResponse<RouteResponse>, ApiResponse<RoutePreviewResponse>, ApiResponse<ExportPortTableResponse>,
        NodeCreateRequest, NodeUpdateRequest, ApiResponse<NodeResponse>,
        relvo_panel_core::routes::nodes::user_rates::NodeUserRate,
        ApiResponse<relvo_panel_core::routes::nodes::user_rates::NodeUserRate>,
        RotationRequest, ApiResponse<RotationStatus>,
        GroupSources, ApiResponse<GroupSources>,
        QuotaPolicyCreateRequest, QuotaPolicyUpdateRequest, ApiResponse<QuotaPolicyResponse>))
)]
struct ApiDoc;

/// Render the full document as pretty JSON.
pub fn export_json() -> anyhow::Result<String> {
    let mut doc = serde_json::to_value(ApiDoc::openapi())?;
    schema::collections(&mut doc)?;
    security::register(&mut doc)?;
    operations::register(&mut doc)?;
    schema::complete(&mut doc)?;
    Ok(serde_json::to_string_pretty(&doc)?)
}

mod operations;
#[allow(dead_code)]
mod routes;
mod schema;
mod security;

#[allow(dead_code)]
mod stubs {
    use super::{AgentAddress, AgentSettings};
    use super::{
        ApiErrorBody, ApiResponse, CapabilitiesResponse, ChangePasswordRequest,
        ChangePasswordResponse, ExportPortTableResponse, GroupSources, HealthResponse,
        NodeCreateRequest, NodeResponse, NodeUpdateRequest, Path, QuotaPolicyCreateRequest,
        QuotaPolicyResponse, QuotaPolicyUpdateRequest, RingLogSnapshotDto, RotationRequest,
        RotationStatus, Uuid,
    };
    use relvo_panel_core::{
        dto::{
            EnrollTokenCreateRequest, EnrollTokenResponse, NodeDrainRequest,
            NodeGroupCreateRequest, NodeGroupMemberDto, NodeGroupMembersRequest,
            NodeGroupPortsResponse, NodeGroupResponse, NodeGroupUpdateRequest,
            NodeTrafficRollupResponse, PageResponse, QuotaGrantAdjustRequest,
            QuotaGrantCreateRequest, QuotaGrantExtendRequest, QuotaGrantResetRequest,
            QuotaGrantResponse, TrafficRollupResponse, billing::InterfaceTrafficResponse,
        },
        routes::nodes::handlers::{CertRevokeRequest, CertRevokeResponse},
    };

    #[utoipa::path(get, path = "/api/v1/health", responses((status = 200, description = "Panel liveness (bare shape, no envelope)", body = HealthResponse)))]
    pub fn health() {}

    #[utoipa::path(get, path = "/api/v1/capabilities", responses((status = 200, description = "Community capabilities (ApiResponse envelope)", body = CapabilitiesResponse)))]
    pub fn capabilities() {}

    #[utoipa::path(post, path = "/api/v1/auth/login", responses((status = 200, description = "Login (ApiResponse envelope; sets session + CSRF cookies)"), (status = 401, description = "Invalid credentials", body = ApiErrorBody)))]
    pub fn login() {}

    #[utoipa::path(post, path = "/api/v1/auth/change-password",
        request_body = ChangePasswordRequest,
        responses(
            (status = 200, description = "Password changed and all account sessions revoked. Sign in again.", body = ApiResponse<ChangePasswordResponse>),
            (status = 400, description = "Invalid request or password", body = ApiErrorBody),
            (status = 401, description = "A live session is required", body = ApiErrorBody),
            (status = 403, description = "Origin or CSRF check failed", body = ApiErrorBody),
            (status = 429, description = "Too many attempts", body = ApiErrorBody)
        )
    )]
    pub fn change_password() {}

    #[utoipa::path(post, path = "/api/v1/auth/logout", responses((status = 200, description = "Logout (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
    pub fn logout() {}

    #[utoipa::path(get, path = "/api/v1/auth/me", responses((status = 200, description = "Current subject (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
    pub fn me() {}

    #[utoipa::path(get, path = "/api/v1/stream/events", responses((status = 200, description = "Server-sent panel events, text/event-stream (session cookie required)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
    pub fn stream_events() {}

    #[utoipa::path(get, path = "/api/v1/traffic/routes/{route_id}/rollups", responses((status = 200, description = "Per-route traffic rollups (ApiResponse envelope)", body = ApiResponse<PageResponse<TrafficRollupResponse>>)), params(("route_id" = Uuid, description = "Route id")))]
    pub fn traffic_route_rollups(Path(_route_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/traffic/nodes/{node_id}/rollups", responses((status = 200, description = "Per-node forwarded traffic and counted quota", body = ApiResponse<PageResponse<NodeTrafficRollupResponse>>)), params(("node_id" = Uuid, description = "Node id")))]
    pub fn traffic_node_rollups(Path(_node_id): Path<Uuid>) {}

    /// Operator view of observed network interface traffic, grouped by UTC time bucket.
    #[utoipa::path(
        get, path = "/api/v1/traffic/nodes/{node_id}/interfaces",
        params(("node_id" = Uuid, description = "Node id")),
        responses((status = 200, description = "Received and transmitted bytes and observed seconds",
            body = ApiResponse<PageResponse<InterfaceTrafficResponse>>))
    )]
    pub fn traffic_node_interfaces(Path(_node_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/nodes", responses((status = 200, description = "List nodes (ApiResponse envelope)", body = ApiResponse<PageResponse<NodeResponse>>)))]
    pub fn list_nodes() {}

    #[utoipa::path(post, path = "/api/v1/nodes", request_body = NodeCreateRequest, responses((status = 201, description = "Create node", body = ApiResponse<NodeResponse>)))]
    pub fn create_node() {}

    #[utoipa::path(get, path = "/api/v1/nodes/{id}", responses((status = 200, description = "Get node (ApiResponse envelope)", body = ApiResponse<NodeResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Node id")))]
    pub fn get_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(patch, path = "/api/v1/nodes/{id}", request_body = NodeUpdateRequest, responses((status = 200, description = "Update node", body = ApiResponse<NodeResponse>)), params(("id" = Uuid, description = "Node id")))]
    pub fn update_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/nodes/{id}", responses((status = 204, description = "Delete node")), params(("id" = Uuid, description = "Node id")))]
    pub fn delete_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{id}/drain", request_body = Option<NodeDrainRequest>, responses((status = 200, description = "Drain node (ApiResponse envelope)", body = ApiResponse<NodeResponse>)), params(("id" = Uuid, description = "Node id")))]
    pub fn drain_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{id}/resume", responses((status = 200, description = "Resume node (ApiResponse envelope)", body = ApiResponse<NodeResponse>)), params(("id" = Uuid, description = "Node id")))]
    pub fn resume_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{id}/enroll-token", request_body = EnrollTokenCreateRequest, responses((status = 201, description = "Issue a one-time token separately from the interactive enrollment command. Never cache either.", body = ApiResponse<EnrollTokenResponse>)), params(("id" = Uuid, description = "Node id")))]
    pub fn issue_enroll_token(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{id}/cert-revoke", request_body = CertRevokeRequest, responses((status = 200, description = "Revoke node certificate: CRL version bump + hub push (ApiResponse envelope)", body = ApiResponse<CertRevokeResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Node id")))]
    pub fn cert_revoke_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/security/ca", responses((status = 200, description = "Private CA generation and outstanding node confirmations", body = ApiResponse<RotationStatus>), (status = 403, description = "Site administrator required", body = ApiErrorBody)))]
    pub fn ca_status() {}

    #[utoipa::path(post, path = "/api/v1/security/ca", request_body = RotationRequest, responses((status = 200, description = "Advance one CA rotation phase", body = ApiResponse<RotationStatus>), (status = 403, description = "Site administrator required", body = ApiErrorBody), (status = 409, description = "Stale generation or outstanding nodes", body = ApiErrorBody)))]
    pub fn advance_ca() {}

    #[utoipa::path(get, path = "/api/v1/node-groups", responses((status = 200, description = "List node groups (ApiResponse envelope)", body = ApiResponse<PageResponse<NodeGroupResponse>>)))]
    pub fn list_groups() {}

    #[utoipa::path(post, path = "/api/v1/node-groups", request_body = NodeGroupCreateRequest, responses((status = 201, description = "Create node group (ApiResponse envelope)", body = ApiResponse<NodeGroupResponse>)))]
    pub fn create_group() {}

    #[utoipa::path(get, path = "/api/v1/node-groups/{id}", responses((status = 200, description = "Get node group (ApiResponse envelope)", body = ApiResponse<NodeGroupResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Group id")))]
    pub fn get_group(Path(_id): Path<Uuid>) {}

    /// Requires read access to the group and its nodes. Intervals include both endpoints.
    #[utoipa::path(
        get, path = "/api/v1/node-groups/{id}/ports",
        params(("id" = Uuid, description = "Group id")),
        responses(
            (status = 200, description = "Shared pool and available ports. Automatic allocation also excludes system and ephemeral ports.",
                body = ApiResponse<NodeGroupPortsResponse>),
            (status = 400, description = "Invalid query"),
            (status = 404, description = "Group not found"),
            (status = 422, description = "Invalid ingress group or listen address")
        )
    )]
    pub fn group_ports(Path(_id): Path<Uuid>) {}

    #[utoipa::path(patch, path = "/api/v1/node-groups/{id}", request_body = NodeGroupUpdateRequest, responses((status = 200, description = "Update node group (ApiResponse envelope)", body = ApiResponse<NodeGroupResponse>)), params(("id" = Uuid, description = "Group id")))]
    pub fn update_group(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/node-groups/{id}", responses((status = 204, description = "Delete node group")), params(("id" = Uuid, description = "Group id")))]
    pub fn delete_group(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/node-groups/{id}/sources", responses((status=200, description="Ingress source restrictions",body=ApiResponse<GroupSources>)), params(("id"=Uuid,description="Group id")))]
    pub fn get_sources(Path(_id): Path<Uuid>) {}

    #[utoipa::path(put,path="/api/v1/node-groups/{id}/sources",request_body=GroupSources,responses((status=200,description="Updated source restrictions",body=ApiResponse<GroupSources>),(status=409,description="Stale revision")), params(("id"=Uuid,description="Group id")))]
    pub fn set_sources(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/node-groups/{id}/members", responses((status = 200, description = "List members (ApiResponse envelope)", body = ApiResponse<Vec<NodeGroupMemberDto>>)), params(("id" = Uuid, description = "Group id")))]
    pub fn list_members(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/node-groups/{id}/members", request_body = NodeGroupMemberDto, responses((status = 201, description = "Add member (ApiResponse envelope)", body = ApiResponse<NodeGroupMemberDto>)), params(("id" = Uuid, description = "Group id")))]
    pub fn add_member(Path(_id): Path<Uuid>) {}

    #[utoipa::path(put, path = "/api/v1/node-groups/{id}/members", request_body = NodeGroupMembersRequest, responses((status = 200, description = "Replace members (ApiResponse envelope)", body = ApiResponse<Vec<NodeGroupMemberDto>>)), params(("id" = Uuid, description = "Group id")))]
    pub fn replace_members(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/node-groups/{id}/members/{node_id}", responses((status = 204, description = "Remove member")), params(("id" = Uuid, description = "Group id"), ("node_id" = Uuid, description = "Node id")))]
    pub fn remove_member(Path((_id, _node_id)): Path<(Uuid, Uuid)>) {}

    #[utoipa::path(get, path = "/api/v1/quota-policies", responses((status = 200, description = "List quota policies (ApiResponse envelope)", body = ApiResponse<PageResponse<QuotaPolicyResponse>>)))]
    pub fn list_policies() {}

    #[utoipa::path(post, path = "/api/v1/quota-policies", request_body = QuotaPolicyCreateRequest, responses((status = 201, description = "Create quota policy", body = ApiResponse<QuotaPolicyResponse>)))]
    pub fn create_policy() {}

    #[utoipa::path(get, path = "/api/v1/quota-policies/{id}", responses((status = 200, description = "Get quota policy", body = ApiResponse<QuotaPolicyResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Policy id")))]
    pub fn get_policy(Path(_id): Path<Uuid>) {}

    #[utoipa::path(put, path = "/api/v1/quota-policies/{id}", request_body = QuotaPolicyUpdateRequest, responses((status = 200, description = "Update quota policy", body = ApiResponse<QuotaPolicyResponse>)), params(("id" = Uuid, description = "Policy id")))]
    pub fn update_policy(Path(_id): Path<Uuid>) {}

    #[utoipa::path(patch, path = "/api/v1/quota-policies/{id}", request_body = QuotaPolicyUpdateRequest, responses((status = 200, description = "Patch quota policy", body = ApiResponse<QuotaPolicyResponse>)), params(("id" = Uuid, description = "Policy id")))]
    pub fn patch_policy(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/quota-policies/{id}", responses((status = 204, description = "Delete quota policy")), params(("id" = Uuid, description = "Policy id")))]
    pub fn delete_policy(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/quota-grants", responses((status = 200, description = "List quota grants (ApiResponse envelope)", body = ApiResponse<PageResponse<QuotaGrantResponse>>)))]
    pub fn list_grants() {}

    #[utoipa::path(post, path = "/api/v1/quota-grants", request_body = QuotaGrantCreateRequest, responses((status = 201, description = "Create quota grant (ApiResponse envelope)", body = ApiResponse<QuotaGrantResponse>)))]
    pub fn create_grant() {}

    #[utoipa::path(get, path = "/api/v1/quota-grants/{id}", responses((status = 200, description = "Get quota grant (ApiResponse envelope)", body = ApiResponse<QuotaGrantResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Grant id")))]
    pub fn get_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/quota-grants/{id}", responses((status = 204, description = "Delete quota grant")), params(("id" = Uuid, description = "Grant id")))]
    pub fn delete_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/quota-grants/{id}/adjust", request_body = QuotaGrantAdjustRequest, responses((status = 200, description = "Adjust quota grant (ApiResponse envelope)", body = ApiResponse<QuotaGrantResponse>)), params(("id" = Uuid, description = "Grant id")))]
    pub fn adjust_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/quota-grants/{id}/extend", request_body = QuotaGrantExtendRequest, responses((status = 200, description = "Extend quota grant (ApiResponse envelope)", body = ApiResponse<QuotaGrantResponse>)), params(("id" = Uuid, description = "Grant id")))]
    pub fn extend_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/quota-grants/{id}/reset", request_body = QuotaGrantResetRequest, responses((status = 200, description = "Reset quota grant (ApiResponse envelope)", body = ApiResponse<QuotaGrantResponse>)), params(("id" = Uuid, description = "Grant id")))]
    pub fn reset_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/auth/sessions", responses((status = 200, description = "List own sessions (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
    pub fn list_sessions() {}

    #[utoipa::path(delete, path = "/api/v1/auth/sessions/{id}", responses((status = 204, description = "Revoke one session"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)), params(("id" = Uuid, description = "Session id")))]
    pub fn revoke_session(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/auth/sessions/revoke-all", responses((status = 200, description = "Revoke all own sessions (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
    pub fn revoke_all_sessions() {}

    #[utoipa::path(post, path = "/api/v1/auth/register", responses((status = 201, description = "Register (ApiResponse envelope; no session cookie set)"), (status = 400, description = "Invalid registration", body = ApiErrorBody)))]
    pub fn register() {}

    #[utoipa::path(post, path = "/api/v1/auth/invites", responses((status = 200, description = "Create invite (security admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn create_invite() {}

    #[utoipa::path(get, path = "/api/v1/auth/invites", responses((status = 200, description = "List invites (security admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn list_invites() {}

    #[utoipa::path(delete, path = "/api/v1/auth/invites/{id}", responses((status = 204, description = "Revoke invite (security admin)"), (status = 403, description = "Forbidden", body = ApiErrorBody)), params(("id" = Uuid, description = "Invite id")))]
    pub fn revoke_invite(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/auth/security-settings", responses((status = 200, description = "Security settings (security admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn get_security_settings() {}

    #[utoipa::path(put, path = "/api/v1/auth/security-settings", responses((status = 200, description = "Update security settings (security admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn update_security_settings() {}

    #[utoipa::path(post, path = "/api/v1/auth/alerts/test", responses((status = 200, description = "Test one saved security alert channel. Accepted means relay acceptance only."), (status = 401, description = "Session required", body = ApiErrorBody), (status = 403, description = "Security admin and CSRF required", body = ApiErrorBody), (status = 429, description = "One request per channel per 30 seconds", body = ApiErrorBody)))]
    pub fn test_alert_channel() {}

    #[utoipa::path(post, path = "/api/v1/auth/login-lockouts/unlock", responses((status = 200, description = "Unlock login lockout (security admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn unlock_login_lockout() {}

    #[utoipa::path(get, path = "/api/v1/auth/security-events", responses((status = 200, description = "Security audit events (security admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn list_security_events() {}

    #[utoipa::path(get, path = "/api/v1/announcements", responses((status = 200, description = "List announcements (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
    pub fn list_announcements() {}

    #[utoipa::path(post, path = "/api/v1/announcements", responses((status = 201, description = "Create announcement (admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn create_announcement() {}

    #[utoipa::path(get, path = "/api/v1/announcements/{id}", responses((status = 200, description = "Get announcement (ApiResponse envelope)"), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Announcement id")))]
    pub fn get_announcement(Path(_id): Path<Uuid>) {}

    #[utoipa::path(put, path = "/api/v1/announcements/{id}", responses((status = 200, description = "Update announcement (admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)), params(("id" = Uuid, description = "Announcement id")))]
    pub fn update_announcement(Path(_id): Path<Uuid>) {}

    #[utoipa::path(patch, path = "/api/v1/announcements/{id}", responses((status = 200, description = "Patch announcement (admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)), params(("id" = Uuid, description = "Announcement id")))]
    pub fn patch_announcement(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/announcements/{id}", responses((status = 204, description = "Delete announcement (admin)"), (status = 403, description = "Forbidden", body = ApiErrorBody)), params(("id" = Uuid, description = "Announcement id")))]
    pub fn delete_announcement(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/routes/batch-ops", request_body = relvo_panel_core::dto::ops::BatchOpsRequest, responses((status = 200, description = "Apply changes to selected routes", body=ApiResponse<relvo_panel_core::dto::ops::BatchOpsResponse>), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
    pub fn batch_ops() {}

    #[utoipa::path(get, path = "/api/v1/routes/export-port-table",
        params(("workspace_id" = Option<Uuid>, Query), ("fmt" = Option<String>, Query, description = "json or csv")),
        responses((status = 200, description = "Port ranges by route and listen host", content(
            (ApiResponse<ExportPortTableResponse> = "application/json"), (String = "text/csv")
        )), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
    pub fn export_port_table() {}

    #[utoipa::path(post, path = "/api/v1/nodes/{node_id}/diag-reachability", responses((status = 200, description = "Cross-node reachability probe result (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)), params(("node_id" = Uuid, description = "Probing node id")))]
    pub fn diag_reachability(Path(_node_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{node_id}/diag-segment", responses((status = 200, description = "Run segment (path) diagnostic on node (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)), params(("node_id" = Uuid, description = "Probed node id")))]
    pub fn diag_segment(Path(_node_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{node_id}/diag-throughput",
        request_body=relvo_panel_core::dto::DiagThroughputRequestDto, responses((status = 200, description = "Measure an authenticated adjacent edge",body=ApiResponse<relvo_panel_core::dto::DiagProgressEventDto>), (status = 401, description = "Unauthenticated", body = ApiErrorBody)), params(("node_id" = Uuid, description = "Probed node id")))]
    pub fn diag_throughput(Path(_node_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/nodes/{node_id}/ring-log",
        responses(
            (status = 200, description = "In-memory node or rule log", body = ApiResponse<RingLogSnapshotDto>),
            (status = 401, description = "Unauthenticated", body = ApiErrorBody),
            (status = 403, description = "Operator session required", body = ApiErrorBody)
        ),
        params(("node_id" = Uuid, description = "Node id"), ("route_id" = Option<Uuid>, Query),
            ("max_entries" = Option<u32>, Query), ("since_unix" = Option<i64>, Query), ("min_level" = Option<String>, Query))
    )]
    pub fn ring_log(Path(_node_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/status-page", responses((status = 200, description = "Public sanitized status aggregates (ApiResponse envelope; unauthenticated, rate limited)"), (status = 429, description = "Rate limited", body = ApiErrorBody)))]
    pub fn status_page() {}

    #[utoipa::path(get, path = "/api/v1/backup/config", responses((status = 200, description = "Backup config redacted view (super admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn get_backup_config() {}

    #[utoipa::path(put, path = "/api/v1/backup/config", responses((status = 200, description = "Persist backup config, returns redacted view (super admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn put_backup_config() {}

    #[utoipa::path(post, path = "/api/v1/backup/export", responses((status = 200, description = "Encrypted backup bundle download, application/octet-stream (super admin)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn export_backup() {}

    #[utoipa::path(post, path = "/api/v1/backup/restore/validate", responses((status = 200, description = "Dry-run restore validation report (super admin; ApiResponse envelope)"), (status = 400, description = "Invalid bundle or passphrase", body = ApiErrorBody)))]
    pub fn validate_backup_restore() {}

    #[utoipa::path(post, path = "/api/v1/backup/restore/stage", responses((status = 200, description = "Stage restore for boot-time activation (super admin; ApiResponse envelope)"), (status = 400, description = "Invalid bundle or passphrase", body = ApiErrorBody)))]
    pub fn stage_backup_restore() {}

    #[utoipa::path(post, path = "/api/v1/backup/push", responses((status = 200, description = "Push one backup to one sink now (super admin; ApiResponse envelope)"), (status = 400, description = "Sink not configured", body = ApiErrorBody)))]
    pub fn push_backup() {}

    #[utoipa::path(post, path = "/api/v1/import/preview", responses((status = 200, description = "Import preview rows and report (authenticated; ApiResponse envelope)"), (status = 400, description = "Unsupported format or unparseable document (see params.reason_code)", body = ApiErrorBody)))]
    pub fn preview_import() {}

    #[utoipa::path(post, path = "/enroll", responses((status = 200, description = "Agent enrollment (CSR + one-time enroll token in body -> node certificate; mounted at {secret}/enroll, no session cookie)"), (status = 401, description = "Invalid or expired enroll token", body = ApiErrorBody)))]
    pub fn enroll() {}
    #[utoipa::path(get, path = "/api/v1/settings/agent", responses((status = 200, description = "Current ordered private Agent endpoints and a local IP suggestion", body = ApiResponse<AgentSettings>), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn get_agent_settings() {}

    #[utoipa::path(put, path = "/api/v1/settings/agent", request_body = AgentAddress, responses((status = 200, description = "Apply, persist and publish the ordered private Agent endpoints", body = ApiResponse<AgentSettings>), (status = 400, description = "Invalid or duplicate addresses", body = ApiErrorBody), (status = 409, description = "Local port unavailable", body = ApiErrorBody), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn put_agent_settings() {}

    #[utoipa::path(post, path = "/api/v1/settings/agent/check", request_body = AgentAddress, responses((status = 200, description = "Validate addresses and certificate and check the local bind without saving", body = ApiResponse<AgentSettings>), (status = 400, description = "Invalid or duplicate addresses", body = ApiErrorBody), (status = 409, description = "Local port unavailable", body = ApiErrorBody), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn check_agent_settings() {}

    #[utoipa::path(get, path = "/install.sh", responses((status = 200, description = "Installer script (install token or agent signature required; unauthorized is a disguised 404)")))]
    pub fn install_script() {}

    #[utoipa::path(get, path = "/install/{name}", responses((status = 200, description = "Cached agent binary (install token or agent signature required; unauthorized is a disguised 404)")), params(("name" = String, description = "Artifact file name")))]
    pub fn install_binary(Path(_name): Path<String>) {}

    #[utoipa::path(get, path = "/.well-known/acme-challenge/{token}", responses((status = 200, description = "ACME HTTP-01 challenge answer")), params(("token" = String, description = "Challenge token")))]
    pub fn acme_challenge(Path(_token): Path<String>) {}
}

#[cfg(test)]
mod tests {
    use super::export_json;
    use std::collections::BTreeSet;

    /// The documented inventory, pinned by enumeration here.
    /// NOTE: this test compares the exported document against
    /// this hand-enumerated set — it does **not** introspect
    /// `router.rs`. Adding a mounted route still requires adding
    /// its stub above and its key here (kept in sync by review,
    /// not by the compiler).
    fn expected_paths() -> BTreeSet<&'static str> {
        [
            "/api/v1/health",
            "/api/v1/capabilities",
            "/api/v1/auth/login",
            "/api/v1/auth/change-password",
            "/api/v1/auth/logout",
            "/api/v1/auth/me",
            "/api/v1/stream/events",
            "/api/v1/traffic/routes/{route_id}/rollups",
            "/api/v1/traffic/nodes/{node_id}/rollups",
            "/api/v1/traffic/nodes/{node_id}/interfaces",
            "/api/v1/nodes",
            "/api/v1/nodes/{id}",
            "/api/v1/nodes/{id}/user-rates/{user_id}",
            "/api/v1/nodes/{id}/drain",
            "/api/v1/nodes/{id}/resume",
            "/api/v1/nodes/{id}/enroll-token",
            "/api/v1/nodes/{id}/cert-revoke",
            "/api/v1/security/ca",
            "/api/v1/node-groups",
            "/api/v1/node-groups/{id}",
            "/api/v1/node-groups/{id}/ports",
            "/api/v1/node-groups/{id}/sources",
            "/api/v1/node-groups/{id}/members",
            "/api/v1/node-groups/{id}/members/{node_id}",
            "/api/v1/workspaces/{workspace_id}/tunnel-templates",
            "/api/v1/routes",
            "/api/v1/routes/preview",
            "/api/v1/routes/{id}/preview",
            "/api/v1/routes/batch",
            "/api/v1/routes/{id}",
            "/api/v1/routes/{id}/suspend",
            "/api/v1/routes/{id}/resume",
            "/api/v1/routes/{id}/traffic/adjust",
            "/api/v1/routes/{id}/extend",
            "/api/v1/routes/{id}/status",
            "/api/v1/quota-policies",
            "/api/v1/quota-policies/{id}",
            "/api/v1/quota-grants",
            "/api/v1/quota-grants/{id}",
            "/api/v1/quota-grants/{id}/adjust",
            "/api/v1/quota-grants/{id}/extend",
            "/api/v1/quota-grants/{id}/reset",
            "/api/v1/auth/sessions",
            "/api/v1/auth/sessions/{id}",
            "/api/v1/auth/sessions/revoke-all",
            "/api/v1/auth/register",
            "/api/v1/auth/invites",
            "/api/v1/auth/invites/{id}",
            "/api/v1/auth/security-settings",
            "/api/v1/auth/alerts/test",
            "/api/v1/auth/login-lockouts/unlock",
            "/api/v1/auth/security-events",
            "/api/v1/announcements",
            "/api/v1/announcements/{id}",
            "/api/v1/routes/batch-ops",
            "/api/v1/routes/batch-ops/preview",
            "/api/v1/routes/export-port-table",
            "/api/v1/diag/links",
            "/api/v1/nodes/{node_id}/diag-reachability",
            "/api/v1/nodes/{node_id}/diag-segment",
            "/api/v1/nodes/{node_id}/diag-throughput",
            "/api/v1/nodes/{node_id}/diag-throughput-path",
            "/api/v1/nodes/{node_id}/diag-listener",
            "/api/v1/nodes/{node_id}/ring-log",
            "/api/v1/status-page",
            "/api/v1/backup/config",
            "/api/v1/backup/export",
            "/api/v1/backup/restore/validate",
            "/api/v1/backup/restore/stage",
            "/api/v1/backup/push",
            "/api/v1/import/preview",
            "/enroll",
            "/api/v1/settings/agent",
            "/api/v1/settings/agent/check",
            "/install.sh",
            "/install/{name}",
            "/.well-known/acme-challenge/{token}",
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn operator_traffic_and_group_availability_contracts() {
        let doc: serde_json::Value =
            serde_json::from_str(&export_json().expect("export")).expect("valid json");
        let paths = &doc["paths"];
        let history = &paths["/api/v1/traffic/nodes/{node_id}/interfaces"]["get"];
        let rollups = &paths["/api/v1/traffic/nodes/{node_id}/rollups"]["get"];
        assert_eq!(history["parameters"], rollups["parameters"]);
        assert_eq!(
            history["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ApiResponse_PageResponse_InterfaceTrafficResponse"
        );
        let ports = &paths["/api/v1/node-groups/{id}/ports"]["get"];
        let queries = ports["parameters"].as_array().expect("group queries");
        for (name, default) in [("listen_ip", "0.0.0.0"), ("protocol", "tcp")] {
            let query = queries
                .iter()
                .find(|q| q["in"] == "query" && q["name"] == name)
                .expect("missing group filter");
            assert_eq!(query["required"], false);
            assert_eq!(query["schema"]["default"], default);
        }
        let properties = &doc["components"]["schemas"]["NodeGroupPortsResponse"]["properties"];
        for name in ["pool", "reserved", "occupied", "available", "automatic"] {
            assert_eq!(
                properties[name]["items"]["$ref"],
                "#/components/schemas/PortInterval"
            );
        }
    }

    #[test]
    fn export_contains_exactly_the_mounted_inventory() {
        let json = export_json().expect("export");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(value["info"]["version"], env!("CARGO_PKG_VERSION"));
        let paths = value["paths"].as_object().expect("paths object");
        let actual: BTreeSet<&str> = paths.keys().map(String::as_str).collect();
        let expected = expected_paths();
        assert_eq!(
            actual,
            expected.iter().copied().collect::<BTreeSet<_>>(),
            "exported path set must equal mounted inventory"
        );
        assert!(paths.contains_key("/api/v1/health"));
        assert!(
            value["components"]["schemas"]
                .get("HealthResponse")
                .is_some()
        );
        assert!(value["components"]["schemas"].get("ApiErrorBody").is_some());
    }
}
