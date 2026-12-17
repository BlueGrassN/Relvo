//! One-time invite codes (`invite_code`).
//!
//! Plaintext is returned exactly once as [`Zeroizing`]; at rest
//! only its SHA-256 hex hash is stored (same pattern as session
//! tokens). Consumption is a single atomic
//! `UPDATE … WHERE used_by IS NULL AND not expired` inside the
//! caller's transaction — never check-then-set — so a code can be
//! consumed at most once even under concurrency. Lookups go
//! through the unique hash; unknown / used / expired codes are
//! indistinguishable to callers of the registration flow.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sea_orm::prelude::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, EntityTrait,
    QueryFilter, QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;

use super::admin::{clamp_page, require_security_admin};
use super::audit::{ACTION_INVITE_CREATED, ACTION_INVITE_REVOKED, AuditService, OUTCOME_SUCCESS};
use super::entities::invite_code;
use super::settings::SecuritySettingsService;
use crate::error::ApiError;
use crate::services::auth::sha256::{random_token_hex, sha256_hex};
use crate::traits::{AuthSubject, PolicyAuthorizer};

pub const INVITE_PREFIX: &str = "relvo_invite_";

/// Newly created invite: plaintext crosses the wire exactly once.
pub struct CreatedInvite {
    pub id: Uuid,
    pub code: relvo_crypto::Zeroizing<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for CreatedInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedInvite")
            .field("id", &self.id)
            .field("code", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Invite metadata for admin lists (hash never exposed).
#[derive(Debug, Clone, PartialEq)]
pub struct InviteSummary {
    pub id: Uuid,
    pub created_by: Uuid,
    pub used_by: Option<Uuid>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
}

pub struct InviteService {
    db: DatabaseConnection,
    settings: Arc<SecuritySettingsService>,
    audit: Arc<AuditService>,
    authorizer: Option<Arc<dyn PolicyAuthorizer>>,
}

impl fmt::Debug for InviteService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteService")
            .field("db", &"[REDACTED]")
            .finish()
    }
}

impl InviteService {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Arc<Self> {
        Self::with_authorizer(db, None)
    }

    #[must_use]
    pub fn with_authorizer(
        db: DatabaseConnection,
        authorizer: Option<Arc<dyn PolicyAuthorizer>>,
    ) -> Arc<Self> {
        let settings = SecuritySettingsService::new(db.clone());
        let audit = AuditService::new(db.clone());
        Arc::new(Self {
            db,
            settings,
            audit,
            authorizer,
        })
    }

    /// Admin-only generation. Hash-only storage.
    pub async fn create(
        &self,
        actor: &AuthSubject,
        ip: Option<IpAddr>,
    ) -> Result<CreatedInvite, ApiError> {
        self.require_admin(actor).await?;
        let ttl_hours = self.settings.get().await?.invite_ttl_hours;
        let code = relvo_crypto::Zeroizing::new(format!("{INVITE_PREFIX}{}", random_token_hex()));
        let now = Utc::now();
        let expires_at = Some(now + Duration::hours(ttl_hours.max(1)));
        let id = Uuid::new_v4();
        invite_code::ActiveModel {
            id: Set(id),
            code_hash: Set(sha256_hex(code.as_bytes())),
            created_by: Set(actor.user_id),
            used_by: Set(None),
            expires_at: Set(expires_at),
            created_at: Set(now),
            used_at: Set(None),
        }
        .insert(&self.db)
        .await?;
        self.audit
            .record_for(
                actor,
                ACTION_INVITE_CREATED,
                None,
                Some(id.to_string()),
                ip.map(|v| v.to_string()),
                OUTCOME_SUCCESS,
                Some(serde_json::json!({"expires_at_unix": expires_at.map(|t| t.timestamp())})),
            )
            .await?;
        Ok(CreatedInvite {
            id,
            code,
            expires_at,
        })
    }

    /// Admin list (metadata only), newest first.
    pub async fn list(
        &self,
        actor: &AuthSubject,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<InviteSummary>, ApiError> {
        self.require_admin(actor).await?;
        let (limit, offset) = clamp_page(limit, offset);
        let rows = invite_code::Entity::find()
            .order_by_desc(invite_code::Column::CreatedAt)
            .limit(limit)
            .offset(offset)
            .all(&self.db)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| InviteSummary {
                id: r.id,
                created_by: r.created_by,
                used_by: r.used_by,
                expires_at: r.expires_at,
                created_at: r.created_at,
                used_at: r.used_at,
            })
            .collect())
    }

    /// Admin revoke of an unused invite (no-op for used ones).
    pub async fn revoke(
        &self,
        actor: &AuthSubject,
        invite_id: Uuid,
        ip: Option<IpAddr>,
    ) -> Result<(), ApiError> {
        self.require_admin(actor).await?;
        let row = invite_code::Entity::find_by_id(invite_id)
            .one(&self.db)
            .await?
            .ok_or_else(|| ApiError::not_found("Invite not found"))?;
        if row.used_by.is_none() {
            invite_code::Entity::delete_by_id(invite_id)
                .exec(&self.db)
                .await?;
            self.audit
                .record_for(
                    actor,
                    ACTION_INVITE_REVOKED,
                    None,
                    Some(invite_id.to_string()),
                    ip.map(|v| v.to_string()),
                    OUTCOME_SUCCESS,
                    None,
                )
                .await?;
        }
        Ok(())
    }

    async fn require_admin(&self, actor: &AuthSubject) -> Result<(), ApiError> {
        match &self.authorizer {
            Some(auth) => require_security_admin(auth, actor, None).await,
            None => {
                if super::admin::is_security_admin(actor) {
                    Ok(())
                } else {
                    Err(ApiError::forbidden("Security admin required"))
                }
            }
        }
    }
}

/// SHA-256 hex of an invite plaintext (hash-at-rest key).
#[must_use]
pub fn invite_hash(code: &str) -> String {
    sha256_hex(code.as_bytes())
}

/// Atomically consume an invite inside `conn`'s transaction.
/// Returns `true` iff exactly one previously-unused, unexpired
/// row was flipped. Never distinguishes unknown/used/expired.
pub async fn consume_in_txn<C: ConnectionTrait>(
    conn: &C,
    code_hash: &str,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    let expiry_ok = Condition::any()
        .add(invite_code::Column::ExpiresAt.is_null())
        .add(invite_code::Column::ExpiresAt.gt(now));
    let res = invite_code::Entity::update_many()
        .col_expr(invite_code::Column::UsedBy, Expr::val(user_id))
        .col_expr(invite_code::Column::UsedAt, Expr::val(now))
        .filter(invite_code::Column::CodeHash.eq(code_hash.to_owned()))
        .filter(invite_code::Column::UsedBy.is_null())
        .filter(expiry_ok)
        .exec(conn)
        .await?;
    Ok(res.rows_affected == 1)
}
