//! DB-backed cookie-session store.
//!
//! Sessions persist in the `session` table keyed by
//! `SHA-256(session_token)` hex; the raw token and CSRF token never
//! touch the database (CSRF is likewise stored hashed). Restart
//! semantics: sessions survive restarts (rows + absolute expiry in
//! the DB), unlike an in-memory store.
//!
//! Live sessions per user are capped at
//! [`MAX_SESSIONS_PER_USER`] (oldest evicted first) and after an
//! expired-row sweep the global live count is capped at
//! [`MAX_SESSIONS_GLOBAL`] (oldest evicted first). Eviction targets
//! the stalest live sessions of the same principal/all principals; it
//! never silently drops the row set unboundedly.

use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set,
};
use uuid::Uuid;

pub mod live;

use super::sha256::{random_token_hex, sha256_hex};
use crate::entity::{session, user};
use crate::error::ApiError;
use crate::traits::AuthSubject;

/// Default absolute session lifetime.
pub const DEFAULT_SESSION_TTL: Duration = Duration::days(7);
/// Max concurrent live sessions per user.
pub const MAX_SESSIONS_PER_USER: u64 = 32;
/// Max live sessions overall before oldest-first eviction.
pub const MAX_SESSIONS_GLOBAL: u64 = 10_000;

/// A freshly minted session: raw tokens cross the wire exactly once
/// (cookie headers) and must never be logged or persisted.
pub struct CreatedSession {
    pub session_token: String,
    pub csrf_token: String,
    pub subject: AuthSubject,
    pub expires_at: DateTime<Utc>,
}

pub struct SessionStore {
    db: DatabaseConnection,
    ttl: Duration,
    revocations: tokio::sync::broadcast::Sender<live::Revocation>,
    dummy_phc: String,
}

impl fmt::Debug for SessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionStore")
            .field("db", &"[REDACTED]")
            .field("ttl_seconds", &self.ttl.num_seconds())
            .field("dummy_phc", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// PHC of a random throwaway password, generated once and used to
/// equalize login timing for unknown emails.
fn make_dummy_phc() -> String {
    let token = random_token_hex();
    relvo_crypto::password::hash_password(token.as_bytes()).unwrap_or_default()
}

impl SessionStore {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Arc<Self> {
        Self::with_ttl(db, DEFAULT_SESSION_TTL)
    }

    #[must_use]
    pub fn with_ttl(db: DatabaseConnection, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            db,
            ttl,
            revocations: tokio::sync::broadcast::channel(64).0,
            dummy_phc: make_dummy_phc(),
        })
    }

    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Dummy PHC for timing-equalized verification of unknown users.
    #[must_use]
    pub fn dummy_phc(&self) -> &str {
        &self.dummy_phc
    }

    #[must_use]
    pub fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    pub async fn create(&self, subject: &AuthSubject) -> Result<CreatedSession, ApiError> {
        self.prepare_slot(subject).await?;
        self.insert(&self.db, subject).await
    }

    /// Serialize issuance with password changes. A login that verified the
    /// previous hash must never mint a session after the revocation commits.
    pub(super) async fn create_for_login(
        &self,
        subject: &AuthSubject,
        verified_hash: &str,
    ) -> Result<CreatedSession, ApiError> {
        self.prepare_slot(subject).await?;
        let txn = crate::services::quota::begin_immediate(&self.db).await?;
        let mut query =
            user::Entity::find_by_id(subject.user_id).filter(user::Column::Role.eq(&subject.role));
        if txn.get_database_backend() == DbBackend::Postgres {
            query = query.lock_shared();
        }
        let account = query.one(&txn).await?;
        if account.is_none_or(|row| row.password_hash != verified_hash) {
            return Err(ApiError::unauthorized("Invalid email or password"));
        }
        let session = self.insert(&txn, subject).await?;
        txn.commit().await?;
        Ok(session)
    }

    async fn prepare_slot(&self, subject: &AuthSubject) -> Result<(), ApiError> {
        self.prune_expired().await?;
        self.evict_for_user(subject.user_id).await?;
        self.evict_global().await
    }

    async fn insert(
        &self,
        db: &impl ConnectionTrait,
        subject: &AuthSubject,
    ) -> Result<CreatedSession, ApiError> {
        let session_token = random_token_hex();
        let csrf_token = random_token_hex();
        let now = Utc::now();
        let expires_at = now + self.ttl;
        let scopes_json = serde_json::to_string(&subject.scopes)
            .map_err(|_| ApiError::internal("session scopes serialization failed"))?;
        session::ActiveModel {
            id: Set(Uuid::new_v4()),
            token_hash: Set(sha256_hex(session_token.as_bytes())),
            user_id: Set(subject.user_id),
            role: Set(subject.role.clone()),
            tenant_id: Set(subject.tenant_id),
            scopes_json: Set(scopes_json),
            auth_method: Set(subject.auth_method.clone()),
            csrf_hash: Set(sha256_hex(csrf_token.as_bytes())),
            created_at: Set(now),
            expires_at: Set(expires_at),
        }
        .insert(db)
        .await?;
        Ok(CreatedSession {
            session_token,
            csrf_token,
            subject: subject.clone(),
            expires_at,
        })
    }

    /// Resolve a cookie against the current account, session and workspace.
    /// The issued account role must still match; changed roles require a
    /// new login instead of silently elevating or retaining old privileges.
    pub async fn get_subject(&self, token: &str) -> Result<Option<AuthSubject>, ApiError> {
        if token.is_empty() {
            return Ok(None);
        }
        Ok(self
            .live_row(&sha256_hex(token.as_bytes()))
            .await?
            .as_ref()
            .and_then(row_to_subject))
    }

    /// CSRF proof is not authentication. Keep it usable for signing out an
    /// unexpired session even after its account role or membership changed.
    /// Protected requests must still obtain a current authorization subject.
    pub async fn csrf_hash_for(&self, token: &str) -> Result<Option<String>, ApiError> {
        Ok(self.get_csrf_row(token).await?.map(|row| row.csrf_hash))
    }

    async fn get_csrf_row(&self, token: &str) -> Result<Option<session::Model>, ApiError> {
        if token.is_empty() {
            return Ok(None);
        }
        let row = session::Entity::find()
            .filter(session::Column::TokenHash.eq(sha256_hex(token.as_bytes())))
            .one(&self.db)
            .await?;
        match row {
            Some(row) if row.expires_at > Utc::now() => Ok(Some(row)),
            Some(row) => {
                let _ = self.delete_by_id(row.id).await;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    pub async fn revoke(&self, token: &str) -> Result<(), ApiError> {
        if token.is_empty() {
            return Ok(());
        }
        let hash = sha256_hex(token.as_bytes());
        let res = session::Entity::delete_many()
            .filter(session::Column::TokenHash.eq(hash.clone()))
            .exec(&self.db)
            .await?;
        if res.rows_affected != 0 {
            let _ = self.revocations.send(live::Revocation::TokenHash(hash));
        }
        Ok(())
    }

    /// Force-kick: revoke every session belonging to `user_id`.
    pub async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<u64, ApiError> {
        let res = session::Entity::delete_many()
            .filter(session::Column::UserId.eq(user_id))
            .exec(&self.db)
            .await?;
        if res.rows_affected != 0 {
            self.notify_revoked_user(user_id);
        }
        Ok(res.rows_affected)
    }

    pub(super) fn notify_revoked_user(&self, user_id: Uuid) {
        let _ = self.revocations.send(live::Revocation::User(user_id));
    }

    pub(crate) async fn delete_by_id(&self, id: Uuid) -> Result<(), ApiError> {
        if session::Entity::delete_by_id(id)
            .exec(&self.db)
            .await?
            .rows_affected
            != 0
        {
            let _ = self.revocations.send(live::Revocation::Session(id));
        }
        Ok(())
    }

    async fn prune_expired(&self) -> Result<(), ApiError> {
        let _ = session::Entity::delete_many()
            .filter(session::Column::ExpiresAt.lte(Utc::now()))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    async fn evict_for_user(&self, user_id: Uuid) -> Result<(), ApiError> {
        let count = session::Entity::find()
            .filter(session::Column::UserId.eq(user_id))
            .count(&self.db)
            .await?;
        if count < MAX_SESSIONS_PER_USER {
            return Ok(());
        }
        let excess = count - MAX_SESSIONS_PER_USER + 1;
        let oldest = session::Entity::find()
            .filter(session::Column::UserId.eq(user_id))
            .order_by_asc(session::Column::CreatedAt)
            .limit(excess.min(MAX_SESSIONS_PER_USER))
            .all(&self.db)
            .await?;
        for row in oldest {
            self.delete_by_id(row.id).await?;
        }
        Ok(())
    }

    async fn evict_global(&self) -> Result<(), ApiError> {
        let count = session::Entity::find().count(&self.db).await?;
        if count < MAX_SESSIONS_GLOBAL {
            return Ok(());
        }
        let excess = count - MAX_SESSIONS_GLOBAL + 1;
        let oldest = session::Entity::find()
            .order_by_asc(session::Column::CreatedAt)
            .limit(excess.min(1024))
            .all(&self.db)
            .await?;
        for row in oldest {
            self.delete_by_id(row.id).await?;
        }
        Ok(())
    }
}

fn row_to_subject(row: &session::Model) -> Option<AuthSubject> {
    // An intentionally empty scope list is valid; a corrupt claim set is
    // not. Never hand a privileged role to a policy on malformed claims.
    let scopes = serde_json::from_str(&row.scopes_json).ok()?;
    Some(AuthSubject {
        user_id: row.user_id,
        role: row.role.clone(),
        tenant_id: row.tenant_id,
        scopes,
        auth_method: row.auth_method.clone(),
    })
}
