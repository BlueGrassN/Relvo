//! Community capability advertisement.
//!
//! `GET /api/v1/capabilities` returns capability *strings* only:
//! the frontend mounts plugin menus fail-closed on ungranted
//! strings and never renders paid locks. There is deliberately no
//! edition predicate anywhere in this module — the Pro binary (a
//! separate repository) extends the list via
//! [`CapabilitiesService::with_extensions`].

use crate::dto::CapabilitiesResponse;
use crate::services::auth::policy::{ROLE_SUPER_ADMIN, SCOPE_SPEEDTEST_RUN};
use crate::traits::AuthSubject;

/// Sorted Community capability strings.
pub const COMMUNITY_CAPABILITIES: &[&str] = &[
    "auth.session",
    "ca.mtls",
    "diag.reachability",
    "diag.throughput",
    "nodes.read",
    "routes.read",
    "speedtest.run",
];

/// Throughput and speed tests are restricted to administrators.
const ADMIN_ONLY: &[&str] = &["diag.throughput", "speedtest.run"];

#[derive(Debug, Clone)]
pub struct CapabilitiesService {
    extra: Vec<String>,
}

impl Default for CapabilitiesService {
    fn default() -> Self {
        Self::new()
    }
}

impl CapabilitiesService {
    #[must_use]
    pub fn new() -> Self {
        Self { extra: Vec::new() }
    }

    /// Extension seam for the Pro binary to append capabilities.
    #[must_use]
    pub fn with_extensions(extra: Vec<String>) -> Self {
        Self { extra }
    }

    /// Full community list (admin view).
    #[must_use]
    pub fn capabilities(&self) -> Vec<String> {
        let mut caps: Vec<String> = COMMUNITY_CAPABILITIES
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        for extra in &self.extra {
            if !caps.contains(extra) {
                caps.push(extra.clone());
            }
        }
        caps.sort();
        caps
    }

    /// Subject-filtered capability response. Anonymous and ordinary
    /// users never receive admin-only strings; `super_admin`
    /// receives the full list. Scope `speedtest:run` additionally
    /// gates `speedtest.run` when a subject is present.
    #[must_use]
    pub fn response_for(&self, subject: Option<&AuthSubject>) -> CapabilitiesResponse {
        let is_admin = subject.is_some_and(|s| s.role == ROLE_SUPER_ADMIN);
        let has_speedtest_scope =
            subject.is_some_and(|s| s.scopes.iter().any(|sc| sc == SCOPE_SPEEDTEST_RUN));
        let caps = self
            .capabilities()
            .into_iter()
            .filter(|cap| {
                if ADMIN_ONLY.contains(&cap.as_str()) {
                    return is_admin && (cap != "speedtest.run" || has_speedtest_scope);
                }
                true
            })
            .collect();
        CapabilitiesResponse::new(caps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::auth::policy::scopes_for_role;
    use uuid::Uuid;

    #[test]
    fn admin_gets_speedtest_user_and_anonymous_do_not() {
        let svc = CapabilitiesService::new();
        let admin = AuthSubject {
            user_id: Uuid::new_v4(),
            role: ROLE_SUPER_ADMIN.to_owned(),
            tenant_id: None,
            scopes: scopes_for_role(ROLE_SUPER_ADMIN),
            auth_method: "cookie-session".to_owned(),
        };
        let user = AuthSubject {
            role: "user".to_owned(),
            scopes: scopes_for_role("user"),
            ..admin.clone()
        };
        assert!(
            svc.response_for(Some(&admin))
                .capabilities
                .contains(&"speedtest.run".to_owned())
        );
        assert!(
            !svc.response_for(Some(&user))
                .capabilities
                .contains(&"speedtest.run".to_owned())
        );
        assert!(
            !svc.response_for(None)
                .capabilities
                .contains(&"speedtest.run".to_owned())
        );
        assert!(
            svc.response_for(None)
                .capabilities
                .contains(&"ca.mtls".to_owned())
        );
    }
}
