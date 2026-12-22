//! Community `PolicyAuthorizer` and `ExternalAuthenticator` defaults.
//!
//! `super_admin` has both `diag:run` and `speedtest:run`.
//! A regular `user` has `diag:run` for light connectivity checks.
//! Throughput tests require an administrator and an explicit
//! `speedtest:run` check via [`require_scope`].

use async_trait::async_trait;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::traits::{
    AuthAction, AuthResource, AuthSubject, ExternalAuthenticator, ExternalCredential,
    PolicyAuthorizer,
};

/// Scope required to run diagnostics.
pub const SCOPE_DIAG_RUN: &str = "diag:run";
/// Scope required to run throughput/speed tests (admin-only).
pub const SCOPE_SPEEDTEST_RUN: &str = "speedtest:run";
/// Scope for node/route read surfaces.
pub const SCOPE_NODES_READ: &str = "nodes.read";
/// Scope for route read surfaces.
pub const SCOPE_ROUTES_READ: &str = "routes.read";
/// Scope for user administration.
pub const SCOPE_USERS_MANAGE: &str = "users.manage";
/// Scope for billing reads.
pub const SCOPE_BILLING_READ: &str = "billing.read";
/// Scope for system administration.
pub const SCOPE_SYSTEM_ADMIN: &str = "system.admin";

/// Role string stored on `user.role` for the panel operator.
pub const ROLE_SUPER_ADMIN: &str = "super_admin";
/// Role string stored on `user.role` for ordinary accounts.
pub const ROLE_USER: &str = "user";
/// `auth_method` stamped on cookie-session subjects.
pub const AUTH_METHOD_COOKIE: &str = "cookie-session";

/// Frozen scope set per role. Unknown roles get no scopes.
#[must_use]
pub fn scopes_for_role(role: &str) -> Vec<String> {
    match role {
        ROLE_SUPER_ADMIN => vec![
            SCOPE_DIAG_RUN.to_owned(),
            SCOPE_SPEEDTEST_RUN.to_owned(),
            SCOPE_NODES_READ.to_owned(),
            SCOPE_ROUTES_READ.to_owned(),
            SCOPE_USERS_MANAGE.to_owned(),
            SCOPE_BILLING_READ.to_owned(),
            SCOPE_SYSTEM_ADMIN.to_owned(),
        ],
        ROLE_USER => vec![
            SCOPE_DIAG_RUN.to_owned(),
            SCOPE_NODES_READ.to_owned(),
            SCOPE_ROUTES_READ.to_owned(),
        ],
        _ => Vec::new(),
    }
}

/// Scope gate for downstream handlers (e.g. speedtest:run).
pub fn require_scope(subject: &AuthSubject, scope: &str) -> Result<(), ApiError> {
    if subject.scopes.iter().any(|s| s == scope) {
        Ok(())
    } else {
        Err(ApiError::forbidden("Missing required scope"))
    }
}

/// Community authorizer.
///
/// Decision table (first match wins):
/// - `super_admin` → allow everything.
/// - `user` + `Admin` action → deny.
/// - `user` + `User|Billing|Audit|Backup|System` resource → deny.
/// - `user` + `Diag` read → allow (`diag:run` scope required).
/// - `user` + `Quota` → only read the active workspace.
/// - `user` + `Node|NodeGroup|Route` → allow iff
///   `owner_id == subject.user_id` or `owner_id == subject.tenant_id`
///   (workspace-owned resources pass their workspace id as owner).
/// - anything else (unknown role, missing owner) → deny.
#[derive(Debug, Default)]
pub struct WebSessionAuthorizer;

#[async_trait]
impl PolicyAuthorizer for WebSessionAuthorizer {
    async fn authorize(
        &self,
        subject: &AuthSubject,
        action: AuthAction,
        resource: AuthResource,
        owner_id: Option<Uuid>,
    ) -> Result<(), ApiError> {
        if subject.role == ROLE_SUPER_ADMIN {
            return Ok(());
        }
        let deny = || ApiError::new(ErrorCode::Forbidden, "Not authorized for this resource");
        if subject.role != ROLE_USER || action == AuthAction::Admin {
            return Err(deny());
        }
        match resource {
            AuthResource::User
            | AuthResource::Billing
            | AuthResource::Audit
            | AuthResource::Backup
            | AuthResource::System => Err(deny()),
            AuthResource::Diag => require_scope(subject, SCOPE_DIAG_RUN),
            AuthResource::Quota => {
                if action == AuthAction::Read && owner_id.is_some() && owner_id == subject.tenant_id
                {
                    Ok(())
                } else {
                    Err(deny())
                }
            }
            AuthResource::Node | AuthResource::NodeGroup | AuthResource::Route => match owner_id {
                Some(owner)
                    if owner == subject.user_id
                        || subject.tenant_id.is_some_and(|t| t == owner) =>
                {
                    Ok(())
                }
                _ => Err(deny()),
            },
        }
    }
}

/// Community authentication uses cookie sessions only.
/// The external authenticator always returns `None`.
#[derive(Debug, Default)]
pub struct CommunityExternalAuthenticator;

#[async_trait]
impl ExternalAuthenticator for CommunityExternalAuthenticator {
    async fn authenticate(
        &self,
        _cred: &ExternalCredential,
    ) -> Result<Option<AuthSubject>, ApiError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject(role: &str) -> AuthSubject {
        AuthSubject {
            user_id: Uuid::new_v4(),
            role: role.to_owned(),
            tenant_id: None,
            scopes: scopes_for_role(role),
            auth_method: AUTH_METHOD_COOKIE.to_owned(),
        }
    }

    #[tokio::test]
    async fn super_admin_holds_speedtest_scope_user_does_not() {
        assert!(
            scopes_for_role(ROLE_SUPER_ADMIN)
                .iter()
                .any(|s| s == SCOPE_SPEEDTEST_RUN)
        );
        assert!(
            scopes_for_role(ROLE_SUPER_ADMIN)
                .iter()
                .any(|s| s == SCOPE_DIAG_RUN)
        );
        assert!(
            !scopes_for_role(ROLE_USER)
                .iter()
                .any(|s| s == SCOPE_SPEEDTEST_RUN)
        );
        let auth = WebSessionAuthorizer;
        auth.authorize(
            &subject(ROLE_SUPER_ADMIN),
            AuthAction::Admin,
            AuthResource::System,
            None,
        )
        .await
        .expect("super admin allowed");
        assert!(
            auth.authorize(
                &subject(ROLE_USER),
                AuthAction::Admin,
                AuthResource::System,
                None,
            )
            .await
            .is_err()
        );
    }
}
