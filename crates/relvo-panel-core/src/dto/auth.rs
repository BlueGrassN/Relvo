//! Auth DTOs (consumer: `routes/auth.rs` login/logout/me, admin user CRUD).
//!
//! The CLI can bootstrap an administrator with an init token.
//! This module defines no REST DTO for first-time setup.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use super::enums::UserRole;
use super::secret::SecretString;
use crate::traits::AuthSubject;

/// `POST /auth/login` body. `password` is inbound-only: never serialized
/// back out and redacted in `Debug`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub email: String,
    #[serde(skip_serializing)]
    pub password: SecretString,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// `POST /auth/logout` body: empty (cookie/session carries the identity).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LogoutRequest {}

/// Self-service password change. Identity comes exclusively from the live session.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordRequest {
    #[schema(value_type = String, write_only)]
    pub current_password: SecretString,
    /// At least 12 characters, at most 1024 UTF-8 bytes.
    #[schema(value_type = String, write_only, min_length = 12)]
    pub new_password: SecretString,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChangePasswordResponse {
    pub changed: bool,
}

/// `GET /auth/me` body: field-for-field mirror of the frozen
/// `AuthSubject` in `crate::traits` (including `tenant_id`; the
/// blueprint workspace naming conversion is the route layer's concern).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MeResponse {
    pub user_id: Uuid,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<Uuid>,
    pub scopes: Vec<String>,
    pub auth_method: String,
}

impl From<&AuthSubject> for MeResponse {
    fn from(subject: &AuthSubject) -> Self {
        Self {
            user_id: subject.user_id,
            role: subject.role.clone(),
            tenant_id: subject.tenant_id,
            scopes: subject.scopes.clone(),
            auth_method: subject.auth_method.clone(),
        }
    }
}

impl From<AuthSubject> for MeResponse {
    fn from(subject: AuthSubject) -> Self {
        Self::from(&subject)
    }
}

/// Admin user view, blueprint §5 `USER`. Never carries `password_hash`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserResponse {
    pub id: Uuid,
    pub email: String,
    pub role: UserRole,
    pub tg_chat_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// Admin user creation body. `password` is inbound-only.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserCreateRequest {
    pub email: String,
    #[serde(skip_serializing)]
    pub password: SecretString,
    pub role: UserRole,
    #[serde(default)]
    pub tg_chat_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl fmt::Debug for UserCreateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserCreateRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("role", &self.role)
            .field("tg_chat_id", &self.tg_chat_id)
            .field("external_ref", &self.external_ref)
            .field("metadata", &self.metadata)
            .finish()
    }
}

/// Admin user update body: all fields optional; `password` inbound-only.
#[derive(Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserUpdateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing)]
    pub password: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<UserRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tg_chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl fmt::Debug for UserUpdateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserUpdateRequest")
            .field("email", &self.email)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("role", &self.role)
            .field("tg_chat_id", &self.tg_chat_id)
            .field("external_ref", &self.external_ref)
            .field("metadata", &self.metadata)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_request_round_trip_and_redaction() {
        let req: LoginRequest =
            serde_json::from_str(r#"{"email":"a@example.com","password":"hunter2-secret"}"#)
                .expect("deserialize");
        assert_eq!(req.email, "a@example.com");
        assert_eq!(req.password.expose(), "hunter2-secret");

        let rendered = format!("{req:?}");
        assert!(!rendered.contains("hunter2-secret"));
        assert!(rendered.contains("[REDACTED]"));

        let json = serde_json::to_string(&req).expect("serialize");
        assert!(!json.contains("hunter2-secret"), "{json}");
        assert!(!json.contains("password"), "{json}");
    }

    #[test]
    fn login_request_rejects_unknown_and_missing() {
        assert!(
            serde_json::from_str::<LoginRequest>(r#"{"email":"a@b.c","password":"x","extra":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<LoginRequest>(r#"{"email":"a@b.c"}"#).is_err());
    }

    #[test]
    fn logout_request_is_empty_and_strict() {
        let req: LogoutRequest = serde_json::from_str("{}").expect("de");
        let _ = req;
        assert!(serde_json::from_str::<LogoutRequest>(r#"{"all":true}"#).is_err());
    }

    #[test]
    fn me_response_mirrors_auth_subject() {
        let subject = AuthSubject {
            user_id: Uuid::nil(),
            role: "super_admin".to_string(),
            tenant_id: None,
            scopes: vec!["node:read".to_string()],
            auth_method: "cookie".to_string(),
        };
        let me = MeResponse::from(subject);
        let json = serde_json::to_string(&me).expect("ser");
        assert!(!json.contains("tenant_id"), "{json}");
        let back: MeResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.user_id, Uuid::nil());
        assert_eq!(back.role, "super_admin");
        assert_eq!(back.scopes, vec!["node:read".to_string()]);
    }

    #[test]
    fn user_response_never_contains_password_material() {
        let user = UserResponse {
            id: Uuid::nil(),
            email: "a@example.com".to_string(),
            role: UserRole::User,
            tg_chat_id: String::new(),
            external_ref: None,
            metadata: None,
        };
        let json = serde_json::to_string(&user).expect("ser");
        assert!(!json.contains("password"), "{json}");
        assert!(json.contains("\"super_admin\"") || json.contains("\"user\""));
        let back: UserResponse = serde_json::from_str(&json).expect("de");
        assert_eq!(back.role, UserRole::User);
    }

    #[test]
    fn user_create_password_inbound_only_and_redacted() {
        let req: UserCreateRequest = serde_json::from_str(
            r#"{"email":"a@example.com","password":"pw-secret","role":"user"}"#,
        )
        .expect("de");
        let json = serde_json::to_string(&req).expect("ser");
        assert!(!json.contains("pw-secret"), "{json}");
        assert!(!format!("{req:?}").contains("pw-secret"));
        assert!(
            serde_json::from_str::<UserCreateRequest>(
                r#"{"email":"a@example.com","password":"x","role":"user","password_hash":"y"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn user_update_all_optional() {
        let req: UserUpdateRequest = serde_json::from_str("{}").expect("de");
        assert!(req.email.is_none() && req.password.is_none());
        let req: UserUpdateRequest =
            serde_json::from_str(r#"{"password":"new-secret"}"#).expect("de");
        assert_eq!(
            req.password.as_ref().expect("present").expose(),
            "new-secret"
        );
        assert!(!format!("{req:?}").contains("new-secret"));
    }
}
