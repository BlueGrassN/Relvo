pub mod announcements;
pub mod auth;
pub mod backup;
pub mod batch_ops;
pub mod diag;
pub mod diag_reach;
pub mod enroll;
pub mod import_routes;
pub mod node_groups;
pub mod nodes;
pub mod quotas;
// Preserve the planned routes/routes.rs module path for resource handlers.
#[allow(clippy::module_inception)]
pub mod routes;
pub mod sessions;
pub mod status_page;
pub mod traffic;
pub mod tunnel_templates;
