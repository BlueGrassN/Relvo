//! Database-backed rate limiter for login attempts.
//!
//! Every login outcome is persisted as a `login_attempt` row, so
//! lockout state survives restarts (no in-memory-only semantics to
//! document). A sliding window of [`WINDOW`] minutes fails closed
//! with `429 RATE_LIMITED` *before* any password verification when
//! either tier is exhausted:
//!
//! - per-account: [`MAX_FAILURES_PER_EMAIL`] failures for the
//!   normalized email since its last success (or window start);
//! - per-IP: [`MAX_FAILURES_PER_IP`] failures from one peer IP;
//! - global backstop: [`MAX_FAILURES_GLOBAL`] failures across all
//!   principals in the window.
//!
//! Attempts are reserved atomically (tentative failure row inserted
//! before verification, flipped on success) under a reservation
//! lock, so parallel bursts cannot all pass the budget check.
//! Rows older than the window + 1 day are pruned on the login path
//! (`reserve`/`record`), keeping the table bounded. A successful
//! login resets only the per-email tier (failures stop counting
//! from that instant). An admin unlock clears the subject's tier by
//! deleting its failure rows ([`LoginLimiter::clear_email`] /
//! [`LoginLimiter::clear_ip`], invoked from the lockout service when
//! it is wired with this limiter); the global backstop is never
//! cleared by a single-subject unlock.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, Set,
};
use uuid::Uuid;

use crate::entity::login_attempt;
use crate::error::ApiError;

/// Sliding lockout window.
pub const WINDOW: Duration = Duration::minutes(15);
/// Per-account failure budget inside [`WINDOW`].
pub const MAX_FAILURES_PER_EMAIL: u64 = 5;
/// Per-IP failure budget inside [`WINDOW`].
pub const MAX_FAILURES_PER_IP: u64 = 20;
/// Global failure backstop inside [`WINDOW`].
pub const MAX_FAILURES_GLOBAL: u64 = 200;

pub struct LoginLimiter {
    db: DatabaseConnection,
    /// Serializes check+reservation so parallel attempts cannot all
    /// pass the budget check before any failure is recorded.
    reserve_lock: tokio::sync::Mutex<()>,
}

impl fmt::Debug for LoginLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginLimiter")
            .field("reserve_lock", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl LoginLimiter {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Arc<Self> {
        Arc::new(Self {
            db,
            reserve_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn rate_limited() -> ApiError {
        ApiError::new(
            crate::error::ErrorCode::RateLimited,
            "Too many failed login attempts; try again later",
        )
    }

    /// Fail closed before password work when any tier is exhausted
    /// (read-only snapshot; the login path uses [`Self::reserve`],
    /// which is atomic under parallelism).
    pub async fn check(&self, email_norm: &str, ip: IpAddr) -> Result<(), ApiError> {
        self.check_inner(email_norm, ip).await
    }

    async fn check_inner(&self, email_norm: &str, ip: IpAddr) -> Result<(), ApiError> {
        let since = Utc::now() - WINDOW;
        if self.count_failures_since(since, None, None).await? >= MAX_FAILURES_GLOBAL {
            return Err(Self::rate_limited());
        }
        if self
            .count_failures_since(since, Some(email_norm), None)
            .await?
            >= MAX_FAILURES_PER_EMAIL
        {
            return Err(Self::rate_limited());
        }
        if self
            .count_failures_since(since, None, Some(&ip.to_string()))
            .await?
            >= MAX_FAILURES_PER_IP
        {
            return Err(Self::rate_limited());
        }
        Ok(())
    }

    /// Atomically check budgets and insert a tentative (failure)
    /// attempt row BEFORE password verification. Parallel bursts
    /// therefore consume budget as they reserve, not after Argon2.
    /// Returns the attempt id; flip via [`Self::mark_success`] on a
    /// verified login, leave as failure otherwise. Prunes expired
    /// rows on the login path.
    pub async fn reserve(&self, email_norm: &str, ip: IpAddr) -> Result<Uuid, ApiError> {
        let attempt_id = {
            let _guard = self.reserve_lock.lock().await;
            self.check_inner(email_norm, ip).await?;
            let id = Uuid::new_v4();
            login_attempt::ActiveModel {
                id: Set(id),
                email_norm: Set(email_norm.to_owned()),
                client_ip: Set(ip.to_string()),
                succeeded: Set(false),
                attempted_at: Set(Utc::now()),
            }
            .insert(&self.db)
            .await?;
            id
        };
        let _ = self.prune().await;
        Ok(attempt_id)
    }

    /// Flip a reserved attempt to success (resets the per-email tier
    /// from this instant, per `count_failures_since` semantics).
    pub async fn mark_success(&self, attempt_id: Uuid) -> Result<(), ApiError> {
        login_attempt::ActiveModel {
            id: Set(attempt_id),
            succeeded: Set(true),
            ..Default::default()
        }
        .update(&self.db)
        .await?;
        Ok(())
    }

    /// Admin-unlock reset of the per-email tier: delete every
    /// failure row for `email_norm` so the next login is no longer
    /// refused by this tier. Idempotent (an unknown email deletes
    /// nothing). Serialized under `reserve_lock` like `reserve`, so
    /// a concurrent burst cannot interleave a reservation between
    /// the budget check and this clear. Deleted rows also stop
    /// counting toward the per-IP/global tallies; the unlock itself
    /// stays audited by the lockout service, and success rows are
    /// kept.
    pub async fn clear_email(&self, email_norm: &str) -> Result<(), ApiError> {
        let _guard = self.reserve_lock.lock().await;
        login_attempt::Entity::delete_many()
            .filter(login_attempt::Column::EmailNorm.eq(email_norm.to_owned()))
            .filter(login_attempt::Column::Succeeded.eq(false))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    /// Admin-unlock reset of the per-IP tier: delete every failure
    /// row from `ip`, so the next login from that peer is no longer
    /// refused by this tier. Idempotent (an unknown IP deletes
    /// nothing); same `reserve_lock` discipline as
    /// [`Self::clear_email`]. Deleted rows also stop counting
    /// toward the per-email/global tallies.
    pub async fn clear_ip(&self, ip: IpAddr) -> Result<(), ApiError> {
        let _guard = self.reserve_lock.lock().await;
        login_attempt::Entity::delete_many()
            .filter(login_attempt::Column::ClientIp.eq(ip.to_string()))
            .filter(login_attempt::Column::Succeeded.eq(false))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    async fn count_failures_since(
        &self,
        since: DateTime<Utc>,
        email: Option<&str>,
        ip: Option<&str>,
    ) -> Result<u64, ApiError> {
        let mut q = login_attempt::Entity::find()
            .filter(login_attempt::Column::AttemptedAt.gte(since))
            .filter(login_attempt::Column::Succeeded.eq(false));
        if let Some(email) = email {
            // Per-email tier counts only failures after the last
            // success for that email (success resets the tier).
            if let Some(last_ok) = self.last_success_at(email).await? {
                q = q.filter(login_attempt::Column::AttemptedAt.gt(last_ok));
            }
            q = q.filter(login_attempt::Column::EmailNorm.eq(email.to_owned()));
        }
        if let Some(ip) = ip {
            q = q.filter(login_attempt::Column::ClientIp.eq(ip.to_owned()));
        }
        Ok(q.count(&self.db).await?)
    }

    async fn last_success_at(&self, email: &str) -> Result<Option<DateTime<Utc>>, ApiError> {
        let row = login_attempt::Entity::find()
            .filter(login_attempt::Column::EmailNorm.eq(email.to_owned()))
            .filter(login_attempt::Column::Succeeded.eq(true))
            .order_by_desc(login_attempt::Column::AttemptedAt)
            .one(&self.db)
            .await?;
        Ok(row.map(|r| r.attempted_at))
    }

    pub async fn record(
        &self,
        email_norm: &str,
        ip: IpAddr,
        succeeded: bool,
    ) -> Result<(), ApiError> {
        login_attempt::ActiveModel {
            id: Set(Uuid::new_v4()),
            email_norm: Set(email_norm.to_owned()),
            client_ip: Set(ip.to_string()),
            succeeded: Set(succeeded),
            attempted_at: Set(Utc::now()),
        }
        .insert(&self.db)
        .await?;
        let _ = self.prune().await;
        Ok(())
    }

    /// Delete rows older than the window + 1 day. Wired into the
    /// login path (`reserve`/`record`) so the table stays bounded
    /// by recent spray volume instead of growing forever.
    pub async fn prune(&self) -> Result<(), ApiError> {
        let cutoff = Utc::now() - WINDOW - Duration::days(1);
        login_attempt::Entity::delete_many()
            .filter(login_attempt::Column::AttemptedAt.lt(cutoff))
            .exec(&self.db)
            .await?;
        Ok(())
    }
}

/// Shared email normalization: trim + lowercase (single definition
/// for limiter keys and account lookup).
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}
