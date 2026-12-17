//! `export-openapi` support (`M2-W2-02`, fix round 1).
//!
//! panel-core DTOs carry `ToSchema`, but no handler carries a
//! `#[utoipa::path]` attribute and there is no landed `OpenApi`
//! derive (verified by grep on the base). The binary therefore
//! declares documentation-only stub path fns for **every mounted
//! route** (routing lives in `router.rs` against the landed
//! panel-core routers); the export test pins the exported
//! path-key set against a hand-enumerated inventory (it does
//! not introspect `router.rs` — sync is by review).
//! Path convention: keys are relative to the secret root
//! (`{secret_base_path}`), i.e. API operations are
//! `/api/v1/...`. The agent WebSocket lives on a separate mTLS listener.
//! The ACME challenge is mounted at the site root (`/.well-known/...`),
//! outside the secret base path.
//! Successful API bodies use the
//! frozen `ApiResponse<T>` envelope (noted per-operation);
//! `/api/v1/health` is the bare-shape exception. Full
//! request/response schemas are a follow-up CCR once panel-core
//! annotates its handlers (see card report). CI regenerates
//! `web/src/api/generated.ts` from this export and fails on
//! drift (`web-ci` job in `ci.yml`); keep the stub inventory in
//! sync when adding mounted routes.
//!
//! Community builds expose this only via the CLI subcommand —
//! never as an HTTP endpoint (blueprint: `OpenAPI` HTTP exposure
//! is Pro-only).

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
    QuotaPolicyCreateRequest, QuotaPolicyResponse, QuotaPolicyUpdateRequest, RouteCreateRequest,
    RouteResponse, RouteUpdateRequest,
};

/// Panel API document assembled for CLI export.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Relvo Panel API",
        version = "0.1.0",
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
        stubs::traffic_batches,
        stubs::traffic_route_rollups,
        stubs::traffic_node_rollups,
        stubs::list_nodes,
        routes::patch_route,
        stubs::create_node,
        stubs::get_node,
        stubs::update_node,
        stubs::delete_node,
        stubs::drain_node,
        stubs::resume_node,
        stubs::issue_enroll_token,
        stubs::list_groups,
        stubs::create_group,
        stubs::get_group,
        stubs::cert_revoke_node,
        stubs::update_group,
        stubs::delete_group,
        stubs::list_members,
        stubs::add_member,
        stubs::replace_members,
        stubs::remove_member,
        routes::read_templates,
        routes::replace_templates,
        routes::list_routes,
        routes::create_route,
        routes::batch_routes,
        routes::get_route_by_ref,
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
        stubs::unlock_login_lockout,
        stubs::list_security_events,
        stubs::list_announcements,
        stubs::create_announcement,
        stubs::get_announcement,
        stubs::update_announcement,
        stubs::patch_announcement,
        stubs::delete_announcement,
        stubs::batch_ops,
        stubs::export_port_table,
        stubs::diag_reachability,
        stubs::diag_segment,
        stubs::diag_throughput,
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
    components(schemas(HealthResponse, CapabilitiesResponse, ApiErrorBody,
        ChangePasswordRequest, ChangePasswordResponse, ApiResponse<ChangePasswordResponse>,
        TunnelTemplateLeg, TunnelTemplate, TunnelTemplateCatalog, TunnelTemplateUpdate,
        ApiResponse<TunnelTemplateCatalog>, RouteCreateRequest, RouteUpdateRequest,
        ApiResponse<RouteResponse>, ApiResponse<ExportPortTableResponse>,
        NodeCreateRequest, NodeUpdateRequest, ApiResponse<NodeResponse>,
        QuotaPolicyCreateRequest, QuotaPolicyUpdateRequest, ApiResponse<QuotaPolicyResponse>))
)]
pub struct ApiDoc;

/// Render the full document as pretty JSON.
pub fn export_json() -> anyhow::Result<String> {
    ApiDoc::openapi()
        .to_pretty_json()
        .map_err(|err| anyhow::anyhow!("openapi serialization failed: {err}"))
}

#[allow(dead_code)]
mod routes;

#[allow(dead_code)]
mod stubs {
    use super::{
        ApiErrorBody, ApiResponse, CapabilitiesResponse, ChangePasswordRequest,
        ChangePasswordResponse, ExportPortTableResponse, HealthResponse, NodeCreateRequest,
        NodeResponse, NodeUpdateRequest, Path, QuotaPolicyCreateRequest, QuotaPolicyResponse,
        QuotaPolicyUpdateRequest, Uuid,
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

    #[utoipa::path(post, path = "/api/v1/traffic/batches", responses((status = 200, description = "Ingest one traffic batch (ApiResponse envelope; agent-authenticated node required)"), (status = 401, description = "Missing agent identity", body = ApiErrorBody)))]
    pub fn traffic_batches() {}

    #[utoipa::path(get, path = "/api/v1/traffic/routes/{route_id}/rollups", responses((status = 200, description = "Per-route traffic rollups (ApiResponse envelope)")), params(("route_id" = Uuid, description = "Route id")))]
    pub fn traffic_route_rollups(Path(_route_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/traffic/nodes/{node_id}/rollups", responses((status = 200, description = "Per-node NIC rollups (ApiResponse envelope)")), params(("node_id" = Uuid, description = "Node id")))]
    pub fn traffic_node_rollups(Path(_node_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/nodes", responses((status = 200, description = "List nodes (ApiResponse envelope)")))]
    pub fn list_nodes() {}

    #[utoipa::path(post, path = "/api/v1/nodes", request_body = NodeCreateRequest, responses((status = 201, description = "Create node", body = ApiResponse<NodeResponse>)))]
    pub fn create_node() {}

    #[utoipa::path(get, path = "/api/v1/nodes/{id}", responses((status = 200, description = "Get node (ApiResponse envelope)"), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Node id")))]
    pub fn get_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(patch, path = "/api/v1/nodes/{id}", request_body = NodeUpdateRequest, responses((status = 200, description = "Update node", body = ApiResponse<NodeResponse>)), params(("id" = Uuid, description = "Node id")))]
    pub fn update_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/nodes/{id}", responses((status = 200, description = "Delete node (ApiResponse envelope)")), params(("id" = Uuid, description = "Node id")))]
    pub fn delete_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{id}/drain", responses((status = 200, description = "Drain node (ApiResponse envelope)")), params(("id" = Uuid, description = "Node id")))]
    pub fn drain_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{id}/resume", responses((status = 200, description = "Resume node (ApiResponse envelope)")), params(("id" = Uuid, description = "Node id")))]
    pub fn resume_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{id}/enroll-token", responses((status = 201, description = "Issue a one-time token separately from the interactive enrollment command. Never cache either.")), params(("id" = Uuid, description = "Node id")))]
    pub fn issue_enroll_token(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/nodes/{id}/cert-revoke", responses((status = 200, description = "Revoke node certificate: CRL version bump + hub push (ApiResponse envelope)"), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Node id")))]
    pub fn cert_revoke_node(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/node-groups", responses((status = 200, description = "List node groups (ApiResponse envelope)")))]
    pub fn list_groups() {}

    #[utoipa::path(post, path = "/api/v1/node-groups", responses((status = 201, description = "Create node group (ApiResponse envelope)")))]
    pub fn create_group() {}

    #[utoipa::path(get, path = "/api/v1/node-groups/{id}", responses((status = 200, description = "Get node group (ApiResponse envelope)"), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Group id")))]
    pub fn get_group(Path(_id): Path<Uuid>) {}

    #[utoipa::path(patch, path = "/api/v1/node-groups/{id}", responses((status = 200, description = "Update node group (ApiResponse envelope)")), params(("id" = Uuid, description = "Group id")))]
    pub fn update_group(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/node-groups/{id}", responses((status = 200, description = "Delete node group (ApiResponse envelope)")), params(("id" = Uuid, description = "Group id")))]
    pub fn delete_group(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/node-groups/{id}/members", responses((status = 200, description = "List members (ApiResponse envelope)")), params(("id" = Uuid, description = "Group id")))]
    pub fn list_members(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/node-groups/{id}/members", responses((status = 200, description = "Add member (ApiResponse envelope)")), params(("id" = Uuid, description = "Group id")))]
    pub fn add_member(Path(_id): Path<Uuid>) {}

    #[utoipa::path(put, path = "/api/v1/node-groups/{id}/members", responses((status = 200, description = "Replace members (ApiResponse envelope)")), params(("id" = Uuid, description = "Group id")))]
    pub fn replace_members(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/node-groups/{id}/members/{node_id}", responses((status = 200, description = "Remove member (ApiResponse envelope)")), params(("id" = Uuid, description = "Group id"), ("node_id" = Uuid, description = "Node id")))]
    pub fn remove_member(Path((_id, _node_id)): Path<(Uuid, Uuid)>) {}

    #[utoipa::path(get, path = "/api/v1/quota-policies", responses((status = 200, description = "List quota policies (ApiResponse envelope)")))]
    pub fn list_policies() {}

    #[utoipa::path(post, path = "/api/v1/quota-policies", request_body = QuotaPolicyCreateRequest, responses((status = 201, description = "Create quota policy", body = ApiResponse<QuotaPolicyResponse>)))]
    pub fn create_policy() {}

    #[utoipa::path(get, path = "/api/v1/quota-policies/{id}", responses((status = 200, description = "Get quota policy", body = ApiResponse<QuotaPolicyResponse>), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Policy id")))]
    pub fn get_policy(Path(_id): Path<Uuid>) {}

    #[utoipa::path(put, path = "/api/v1/quota-policies/{id}", request_body = QuotaPolicyUpdateRequest, responses((status = 200, description = "Update quota policy", body = ApiResponse<QuotaPolicyResponse>)), params(("id" = Uuid, description = "Policy id")))]
    pub fn update_policy(Path(_id): Path<Uuid>) {}

    #[utoipa::path(patch, path = "/api/v1/quota-policies/{id}", request_body = QuotaPolicyUpdateRequest, responses((status = 200, description = "Patch quota policy", body = ApiResponse<QuotaPolicyResponse>)), params(("id" = Uuid, description = "Policy id")))]
    pub fn patch_policy(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/quota-policies/{id}", responses((status = 200, description = "Delete quota policy (ApiResponse envelope)")), params(("id" = Uuid, description = "Policy id")))]
    pub fn delete_policy(Path(_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/quota-grants", responses((status = 200, description = "List quota grants (ApiResponse envelope)")))]
    pub fn list_grants() {}

    #[utoipa::path(post, path = "/api/v1/quota-grants", responses((status = 201, description = "Create quota grant (ApiResponse envelope)")))]
    pub fn create_grant() {}

    #[utoipa::path(get, path = "/api/v1/quota-grants/{id}", responses((status = 200, description = "Get quota grant (ApiResponse envelope)"), (status = 404, description = "Not found", body = ApiErrorBody)), params(("id" = Uuid, description = "Grant id")))]
    pub fn get_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(delete, path = "/api/v1/quota-grants/{id}", responses((status = 200, description = "Delete quota grant (ApiResponse envelope)")), params(("id" = Uuid, description = "Grant id")))]
    pub fn delete_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/quota-grants/{id}/adjust", responses((status = 200, description = "Adjust quota grant (ApiResponse envelope)")), params(("id" = Uuid, description = "Grant id")))]
    pub fn adjust_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/quota-grants/{id}/extend", responses((status = 200, description = "Extend quota grant (ApiResponse envelope)")), params(("id" = Uuid, description = "Grant id")))]
    pub fn extend_grant(Path(_id): Path<Uuid>) {}

    #[utoipa::path(post, path = "/api/v1/quota-grants/{id}/reset", responses((status = 200, description = "Reset quota grant (ApiResponse envelope)")), params(("id" = Uuid, description = "Grant id")))]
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

    #[utoipa::path(post, path = "/api/v1/routes/batch-ops", responses((status = 200, description = "Batch route operations over selected routes (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)))]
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

    #[utoipa::path(post, path = "/api/v1/nodes/{node_id}/diag-throughput", responses((status = 200, description = "Run throughput diagnostic on node (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)), params(("node_id" = Uuid, description = "Probed node id")))]
    pub fn diag_throughput(Path(_node_id): Path<Uuid>) {}

    #[utoipa::path(get, path = "/api/v1/nodes/{node_id}/ring-log", responses((status = 200, description = "Fetch node ring-log snapshot (ApiResponse envelope)"), (status = 401, description = "Unauthenticated", body = ApiErrorBody)), params(("node_id" = Uuid, description = "Node id")))]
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
    #[utoipa::path(get, path = "/api/v1/settings/agent", responses((status = 200, description = "Agent control address and local IP suggestion (security admin; ApiResponse envelope)"), (status = 403, description = "Forbidden", body = ApiErrorBody)))]
    pub fn get_agent_settings() {}

    #[utoipa::path(put, path = "/api/v1/settings/agent", responses((status = 200, description = "Apply and persist the private Agent listener (security admin; ApiResponse envelope)"), (status = 409, description = "Port in use", body = ApiErrorBody)))]
    pub fn put_agent_settings() {}

    #[utoipa::path(post, path = "/api/v1/settings/agent/check", responses((status = 200, description = "Check the private Agent name, port and certificate without saving (security admin; ApiResponse envelope)"), (status = 409, description = "Port in use", body = ApiErrorBody)))]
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
            "/api/v1/traffic/batches",
            "/api/v1/traffic/routes/{route_id}/rollups",
            "/api/v1/traffic/nodes/{node_id}/rollups",
            "/api/v1/nodes",
            "/api/v1/nodes/{id}",
            "/api/v1/nodes/{id}/drain",
            "/api/v1/nodes/{id}/resume",
            "/api/v1/nodes/{id}/enroll-token",
            "/api/v1/nodes/{id}/cert-revoke",
            "/api/v1/node-groups",
            "/api/v1/node-groups/{id}",
            "/api/v1/node-groups/{id}/members",
            "/api/v1/node-groups/{id}/members/{node_id}",
            "/api/v1/workspaces/{workspace_id}/tunnel-templates",
            "/api/v1/routes",
            "/api/v1/routes/batch",
            "/api/v1/routes/by-ref/{external_ref}",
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
            "/api/v1/auth/login-lockouts/unlock",
            "/api/v1/auth/security-events",
            "/api/v1/announcements",
            "/api/v1/announcements/{id}",
            "/api/v1/routes/batch-ops",
            "/api/v1/routes/export-port-table",
            "/api/v1/nodes/{node_id}/diag-reachability",
            "/api/v1/nodes/{node_id}/diag-segment",
            "/api/v1/nodes/{node_id}/diag-throughput",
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
    fn export_contains_exactly_the_mounted_inventory() {
        let json = export_json().expect("export");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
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
