//! Shared authorization helpers for security-admin surfaces.
//!
//! A candidate must carry the site admin role or scope **and** still have
//! site authority under the installed policy. Read authorization checks
//! current authority even while a Pro license is read-only; existing route
//! and handler write guards enforce the license for mutations.
//!
//! Existing super-admin sessions lack a `sessions.admin` scope.
//! Requiring it would lock those administrators out.

use std::sync::Arc;

use uuid::Uuid;

use crate::error::ApiError;
use crate::services::auth::policy::{ROLE_SUPER_ADMIN, SCOPE_SYSTEM_ADMIN};
use crate::traits::{AuthAction, AuthResource, AuthSubject, PolicyAuthorizer};

/// True when the subject carries landed admin authority by role
/// or by the `system.admin` scope.
#[must_use]
pub fn is_security_admin(subject: &AuthSubject) -> bool {
    subject.role == ROLE_SUPER_ADMIN || subject.scopes.iter().any(|s| s == SCOPE_SYSTEM_ADMIN)
}

/// Require current site security authority; a stale cookie's role or scope
/// cannot skip the installed policy. The site operator role is global, while
/// an explicitly scoped non-operator still carries its target ownership check.
pub async fn require_security_admin(
    authorizer: &Arc<dyn PolicyAuthorizer>,
    subject: &AuthSubject,
    owner_id: Option<Uuid>,
) -> Result<(), ApiError> {
    if !is_security_admin(subject) {
        return Err(ApiError::forbidden("Security admin required"));
    }
    let owner = if subject.role == ROLE_SUPER_ADMIN {
        None
    } else {
        owner_id
    };
    authorizer
        .authorize(subject, AuthAction::Read, AuthResource::System, owner)
        .await
}

/// Clamp list pagination: default 20, hard cap 200 (matches the
/// frozen `dto::envelope` page conventions).
#[must_use]
pub fn clamp_page(limit: u64, offset: u64) -> (u64, u64) {
    let limit = if limit == 0 { 20 } else { limit.min(200) };
    (limit, offset.min(100_000))
}
