use std::fmt;
use std::net::IpAddr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::error::ApiError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSubject {
    pub user_id: Uuid,
    pub role: String,
    pub tenant_id: Option<Uuid>,
    pub scopes: Vec<String>,
    pub auth_method: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthAction {
    Read,
    Create,
    Update,
    Delete,
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResource {
    Node,
    NodeGroup,
    Route,
    Quota,
    User,
    Billing,
    Diag,
    Audit,
    Backup,
    System,
}

#[async_trait]
pub trait PolicyAuthorizer: Send + Sync {
    async fn authorize(
        &self,
        subject: &AuthSubject,
        action: AuthAction,
        resource: AuthResource,
        owner_id: Option<Uuid>,
    ) -> Result<(), ApiError>;

    /// Optional, narrower admission for a single personal route. This does not
    /// confer general write privileges for imports, batch or lifecycle actions.
    /// Called only on a normal create denial, inside the route transaction.
    async fn authorize_personal_route(
        &self,
        _txn: &sea_orm::DatabaseTransaction,
        _subject: &AuthSubject,
        _request: &crate::dto::route::RouteCreateRequest,
        denial: ApiError,
    ) -> Result<(), ApiError> {
        Err(denial)
    }
}

#[derive(Clone)]
pub struct ExternalCredential {
    pub header_name: String,
    pub token: String,
    pub client_ip: Option<IpAddr>,
}

impl fmt::Debug for ExternalCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalCredential")
            .field("header_name", &self.header_name)
            .field("token", &"[REDACTED]")
            .field("client_ip", &self.client_ip)
            .finish()
    }
}

#[async_trait]
pub trait ExternalAuthenticator: Send + Sync {
    async fn authenticate(
        &self,
        cred: &ExternalCredential,
    ) -> Result<Option<AuthSubject>, ApiError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelEvent {
    pub event_id: Uuid,
    pub event_type: String,
    pub actor_id: Option<Uuid>,
    pub payload: serde_json::Value,
    pub occurred_at_unix: i64,
}

#[async_trait]
pub trait EventBus: Send + Sync {
    async fn publish(&self, event: PanelEvent) -> Result<(), ApiError>;
    fn subscribe(&self) -> broadcast::Receiver<PanelEvent>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_credential_debug_redacts_token() {
        let secret = "super-secret-token-value";
        let credential = ExternalCredential {
            header_name: "X-Api-Key".to_string(),
            token: secret.to_string(),
            client_ip: Some("127.0.0.1".parse().expect("valid loopback IP")),
        };

        let rendered = format!("{credential:?}");

        assert!(!rendered.contains(secret));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("X-Api-Key"));
        assert!(rendered.contains("127.0.0.1"));
    }
}
