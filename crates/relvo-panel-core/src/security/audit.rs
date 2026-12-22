//! Append-only security audit log (`security_event`).
//!
//! Security events include
//! login outcomes, lockout triggers/unlocks, session revocation /
//! force-kick, invite lifecycle, registration outcomes, and
//! settings/alert-config changes. Callers build `detail` from typed
//! values only; [`sanitize_detail`] rejects credential-shaped keys
//! AND credential-shaped string values (at any depth), so a
//! password, session or CSRF token, invite plaintext, bot token,
//! or webhook/SMTP secret cannot be persisted here by accident —
//! whether smuggled under a benign key (`"note": "password=…"`)
//! or a credential key (`"code": "<invite plaintext>"`).

pub mod operation;

use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set,
};
use serde_json::Value;
use uuid::Uuid;

use super::entities::security_event;
use crate::error::ApiError;
use crate::traits::AuthSubject;

// Frozen action taxonomy.
pub const ACTION_LOGIN_SUCCEEDED: &str = "login.succeeded";
pub const ACTION_LOGIN_FAILED: &str = "login.failed";
pub const ACTION_LOCKOUT_TRIGGERED: &str = "login.lockout_triggered";
pub const ACTION_LOCKOUT_UNLOCKED: &str = "login.lockout_unlocked";
pub const ACTION_SESSION_REVOKED: &str = "session.revoked";
pub const ACTION_SESSION_FORCE_KICKED: &str = "session.force_kicked";
pub const ACTION_INVITE_CREATED: &str = "invite.created";
pub const ACTION_INVITE_CONSUMED: &str = "invite.consumed";
pub const ACTION_INVITE_REVOKED: &str = "invite.revoked";
pub const ACTION_REGISTRATION_SUCCEEDED: &str = "registration.succeeded";
pub const ACTION_REGISTRATION_FAILED: &str = "registration.failed";
pub const ACTION_REGISTRATION_MODE_CHANGED: &str = "registration.mode_changed";
pub const ACTION_SETTINGS_UPDATED: &str = "security.settings_updated";
pub const ACTION_ALERT_TEST_REQUESTED: &str = "alert.test_requested";
pub const ACTION_ALERT_TEST_FINISHED: &str = "alert.test_finished";
pub const ACTION_ALERT_CONFIG_UPDATED: &str = "alert.config_updated";

pub const OUTCOME_SUCCESS: &str = "success";
pub const OUTCOME_FAILURE: &str = "failure";

/// Key fragments (lowercase) that may never appear in audit detail.
const BANNED_KEY_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "token",
    "secret",
    "csrf",
    "code_hash",
    "invite_code",
    "authorization",
    "credential",
    "private_key",
];

/// Credential-shaped substrings (lowercase) that may never appear
/// inside a string *value*. Bounded scan: values longer than the
/// detail cap are rejected outright before scanning.
const BANNED_VALUE_FRAGMENTS: &[&str] = &[
    "password=",
    "password:",
    "passwd=",
    "passwd:",
    "token=",
    "secret=",
    "secret:",
    "bearer ",
    "authorization:",
    "relvo_invite_",
    "relvo_session=",
    "relvo_csrf=",
    "-----begin ",
    "private_key",
];

/// One audit row as read back by query APIs. Mirrors the table;
/// `detail` is the allowlisted JSON, never secret-bearing.
#[derive(Debug, Clone, PartialEq)]
pub struct SecurityEventRecord {
    pub id: Uuid,
    pub actor_user_id: Option<Uuid>,
    pub action: String,
    pub target_user_id: Option<Uuid>,
    pub target_label: Option<String>,
    pub client_ip: Option<String>,
    pub outcome: String,
    pub detail: Option<Value>,
    pub created_at: DateTime<Utc>,
}

/// Reject detail payloads carrying credential-shaped keys or
/// string values at any depth, and cap serialized size so the
/// log stays bounded. Value scanning is bounded: any single
/// string longer than the 2048-byte detail cap is rejected
/// before scanning.
pub fn sanitize_detail(detail: &Value) -> Result<Option<String>, ApiError> {
    fn walk(v: &Value) -> Result<(), ApiError> {
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    let lk = k.to_lowercase();
                    if BANNED_KEY_FRAGMENTS.iter().any(|b| lk.contains(b)) {
                        return Err(ApiError::bad_request("Audit detail rejected"));
                    }
                    walk(val)?;
                }
                Ok(())
            }
            Value::Array(items) => {
                for item in items {
                    walk(item)?;
                }
                Ok(())
            }
            Value::String(s) => {
                if s.len() > 2048 {
                    return Err(ApiError::bad_request("Audit detail rejected"));
                }
                let ls = s.to_lowercase();
                if BANNED_VALUE_FRAGMENTS.iter().any(|b| ls.contains(b)) {
                    return Err(ApiError::bad_request("Audit detail rejected"));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    walk(detail)?;
    let text = serde_json::to_string(detail)
        .map_err(|_| ApiError::internal("audit detail serialization failed"))?;
    if text.len() > 2048 {
        return Err(ApiError::bad_request("Audit detail rejected"));
    }
    Ok(Some(text))
}

pub struct AuditService {
    db: DatabaseConnection,
}

impl fmt::Debug for AuditService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditService")
            .field("db", &"[REDACTED]")
            .finish()
    }
}

impl AuditService {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Arc<Self> {
        Arc::new(Self { db })
    }

    /// Append one event. `actor` is `None` for anonymous/system
    /// actions (failed logins, public registration).
    #[allow(clippy::too_many_arguments)]
    pub async fn record(
        &self,
        actor: Option<Uuid>,
        action: &str,
        target_user_id: Option<Uuid>,
        target_label: Option<String>,
        client_ip: Option<String>,
        outcome: &str,
        detail: Option<Value>,
    ) -> Result<Uuid, ApiError> {
        Self::record_in(
            &self.db,
            actor,
            action,
            target_user_id,
            target_label,
            client_ip,
            outcome,
            detail,
        )
        .await
    }

    /// Append through the caller's connection so the event can be committed
    /// atomically with the operation it records.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_in(
        conn: &impl ConnectionTrait,
        actor: Option<Uuid>,
        action: &str,
        target_user_id: Option<Uuid>,
        target_label: Option<String>,
        client_ip: Option<String>,
        outcome: &str,
        detail: Option<Value>,
    ) -> Result<Uuid, ApiError> {
        let detail_json = match &detail {
            Some(v) => sanitize_detail(v)?,
            None => None,
        };
        let id = Uuid::new_v4();
        security_event::ActiveModel {
            id: Set(id),
            actor_user_id: Set(actor),
            action: Set(action.to_owned()),
            target_user_id: Set(target_user_id),
            target_label: Set(target_label),
            client_ip: Set(client_ip),
            outcome: Set(outcome.to_owned()),
            detail_json: Set(detail_json),
            created_at: Set(Utc::now()),
        }
        .insert(conn)
        .await
        .map_err(|err| {
            let request_id = Uuid::new_v4().to_string();
            tracing::error!(%request_id, kind = ?std::mem::discriminant(&err), "security audit insert failed");
            ApiError::internal("Internal server error").with_request_id(request_id)
        })?;
        Ok(id)
    }

    /// Record with an authenticated actor subject.
    #[allow(
        clippy::too_many_arguments,
        reason = "thin wrapper forwarding to record()"
    )]
    pub async fn record_for(
        &self,
        subject: &AuthSubject,
        action: &str,
        target_user_id: Option<Uuid>,
        target_label: Option<String>,
        client_ip: Option<String>,
        outcome: &str,
        detail: Option<Value>,
    ) -> Result<Uuid, ApiError> {
        self.record(
            Some(subject.user_id),
            action,
            target_user_id,
            target_label,
            client_ip,
            outcome,
            detail,
        )
        .await
    }

    /// Newest-first query with optional action filter; bounded page.
    pub async fn query(
        &self,
        action: Option<&str>,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<SecurityEventRecord>, ApiError> {
        let limit = clamp_limit(limit);
        let mut q = security_event::Entity::find().order_by_desc(security_event::Column::CreatedAt);
        if let Some(a) = action {
            q = q.filter(security_event::Column::Action.eq(a.to_owned()));
        }
        let rows = q.limit(limit).offset(offset).all(&self.db).await?;
        Ok(rows.into_iter().map(row_to_record).collect())
    }
}

/// Shared page-size clamp: default 50, hard cap 200.
#[must_use]
pub fn clamp_limit(limit: u64) -> u64 {
    if limit == 0 { 50 } else { limit.min(200) }
}

fn row_to_record(row: security_event::Model) -> SecurityEventRecord {
    SecurityEventRecord {
        id: row.id,
        actor_user_id: row.actor_user_id,
        action: row.action,
        target_user_id: row.target_user_id,
        target_label: row.target_label,
        client_ip: row.client_ip,
        outcome: row.outcome,
        detail: row
            .detail_json
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok()),
        created_at: row.created_at,
    }
}
