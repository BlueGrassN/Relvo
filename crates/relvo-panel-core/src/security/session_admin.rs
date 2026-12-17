//! Active-session administration.
//!
//! Listing reads the `session` entity (m0003, frozen — no
//! ip/user-agent/last-seen columns exist, so summaries expose
//! user/role/context timestamps only and **never** `token_hash` /
//! `csrf_hash`). Revocation deletes rows through the
//! [`SessionStore`]/entity, which is effective immediately: the
//! next request with a revoked token fails subject resolution with
//! `401` (proven in `security_test`).
//!
//! Authorization: any authenticated user may list/revoke **their
//! own** sessions; touching another user's sessions requires
//! security-admin authority ([`super::admin`]).

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use uuid::Uuid;

use super::admin::{clamp_page, require_security_admin};
use super::audit::{
    ACTION_SESSION_FORCE_KICKED, ACTION_SESSION_REVOKED, AuditService, OUTCOME_SUCCESS,
};
use crate::entity::session;
use crate::error::ApiError;
use crate::services::auth::SessionStore;
use crate::traits::{AuthSubject, PolicyAuthorizer};

/// One live session as shown to admins/owners. No hash fields.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionSummary {
    pub id: Uuid,
    pub user_id: Uuid,
    pub role: String,
    pub tenant_id: Option<Uuid>,
    pub auth_method: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub struct SessionAdminService {
    db: DatabaseConnection,
    sessions: Arc<SessionStore>,
    authorizer: Arc<dyn PolicyAuthorizer>,
    audit: Arc<AuditService>,
}

impl fmt::Debug for SessionAdminService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAdminService")
            .field("db", &"[REDACTED]")
            .field("sessions", &self.sessions)
            .finish_non_exhaustive()
    }
}

impl SessionAdminService {
    #[must_use]
    pub fn new(
        db: DatabaseConnection,
        sessions: Arc<SessionStore>,
        authorizer: Arc<dyn PolicyAuthorizer>,
    ) -> Arc<Self> {
        let audit = AuditService::new(db.clone());
        Arc::new(Self {
            db,
            sessions,
            authorizer,
            audit,
        })
    }

    /// List live sessions. `target_user_id = None` (or own id)
    /// lists the caller's sessions; another user's list requires
    /// security-admin authority. Expired rows are excluded.
    pub async fn list_sessions(
        &self,
        subject: &AuthSubject,
        target_user_id: Option<Uuid>,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<SessionSummary>, ApiError> {
        let target = target_user_id.unwrap_or(subject.user_id);
        if target != subject.user_id {
            require_security_admin(&self.authorizer, subject, Some(target)).await?;
        }
        let (limit, offset) = clamp_page(limit, offset);
        let rows = session::Entity::find()
            .filter(session::Column::UserId.eq(target))
            .filter(session::Column::ExpiresAt.gt(Utc::now()))
            .order_by_desc(session::Column::CreatedAt)
            .limit(limit)
            .offset(offset)
            .all(&self.db)
            .await?;
        Ok(rows.into_iter().map(row_to_summary).collect())
    }

    /// Revoke one session by row id. Owner or security admin.
    /// Unknown id → generic `404` (no oracle for other users' ids).
    pub async fn revoke_session(
        &self,
        subject: &AuthSubject,
        session_id: Uuid,
        ip: Option<IpAddr>,
    ) -> Result<(), ApiError> {
        let row = session::Entity::find_by_id(session_id)
            .one(&self.db)
            .await?
            .ok_or_else(|| ApiError::not_found("Session not found"))?;
        if row.user_id != subject.user_id {
            require_security_admin(&self.authorizer, subject, Some(row.user_id)).await?;
        }
        self.sessions.delete_by_id(session_id).await?;
        self.audit
            .record_for(
                subject,
                ACTION_SESSION_REVOKED,
                Some(row.user_id),
                Some(row.id.to_string()),
                ip.map(|v| v.to_string()),
                OUTCOME_SUCCESS,
                None,
            )
            .await?;
        Ok(())
    }

    /// Revoke every session of a user (force-kick). Own sessions
    /// always allowed; another user's requires security admin and
    /// is audited as a force-kick. Returns rows revoked.
    pub async fn revoke_all_for_user(
        &self,
        subject: &AuthSubject,
        target_user_id: Uuid,
        ip: Option<IpAddr>,
    ) -> Result<u64, ApiError> {
        let kicking_other = target_user_id != subject.user_id;
        if kicking_other {
            require_security_admin(&self.authorizer, subject, Some(target_user_id)).await?;
        }
        let count = self.sessions.revoke_all_for_user(target_user_id).await?;
        let action = if kicking_other {
            ACTION_SESSION_FORCE_KICKED
        } else {
            ACTION_SESSION_REVOKED
        };
        self.audit
            .record_for(
                subject,
                action,
                Some(target_user_id),
                None,
                ip.map(|v| v.to_string()),
                OUTCOME_SUCCESS,
                Some(serde_json::json!({ "revoked_count": count })),
            )
            .await?;
        Ok(count)
    }
}

fn row_to_summary(row: session::Model) -> SessionSummary {
    SessionSummary {
        id: row.id,
        user_id: row.user_id,
        role: row.role,
        tenant_id: row.tenant_id,
        auth_method: row.auth_method,
        created_at: row.created_at,
        expires_at: row.expires_at,
    }
}
