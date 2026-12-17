//! Persistent brute-force escalation (`login_lockout`).
//!
//! [`LoginLimiter`] counts `login_attempt` rows within a 15-minute
//! sliding window (5 per email, 20 per IP and 200 globally).
//! This service adds durable *temporary lockouts with escalating
//! durations* per account and per IP. Lockout state lives in the DB
//! (`login_lockout`), so it survives restarts and is shared across
//! processes; nothing is in-memory only.
//!
//! ## Lockout duration by escalation tier
//!
//! | Lock # (consecutive, per subject) | Duration |
//! |---|---|
//! | 1st | 15 minutes |
//! | 2nd | 1 hour |
//! | 3rd | 6 hours |
//! | 4th and later | 24 hours (cap) |
//!
//! Thresholds mirror the limiter: [`ACCOUNT_MAX_FAILURES`] (=5)
//! consecutive failures for one normalized email, or
//! [`IP_MAX_FAILURES`] (=20) consecutive failures from one IP.
//! A successful login clears the *account* consecutive-failure
//! counter and its escalation tier (mirrors the limiter, where
//! success resets only the per-email tier); it never clears IP
//! failures (shared/NAT peers stay counted). An admin unlock clears
//! lock, counters, and escalation tier for that subject only, and
//! — when this service is wired with a [`LoginLimiter`] — that
//! subject's limiter failure rows (per-email tier for an account
//! unlock, per-IP tier for an IP unlock), so the login path's
//! limiter reservation no longer refuses the subject either. The
//! limiter's global backstop is never cleared by an unlock.
//!
//! Accepted residual (deliberate tradeoff): because the account
//! lock binds regardless of source IP and escalates to 24 h,
//! anyone who knows a victim's email can keep that account
//! locked in repeated cycles — the correct password is refused
//! while locked, and only an admin unlock (`unlock_account` /
//! unlock route) escapes. Self-unlock is intentionally not
//! offered. Operators must treat admin unlock as part of the
//! incident runbook; the per-IP tier and the limiter's global
//! backstop bound the spray cost to the attacker.
//!
//! Before verifying a password, the login path calls
//! [`LoginLockoutService::check`] and reserves a limiter attempt.
//! It then calls `record_failure` or `record_success`. When a limiter
//! is attached, `record_failure` also updates it. The login path uses
//! a separate limiter reservation to avoid counting failures twice.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sea_orm::{ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set};

use super::audit::{
    ACTION_LOCKOUT_TRIGGERED, ACTION_LOCKOUT_UNLOCKED, AuditService, OUTCOME_FAILURE,
    OUTCOME_SUCCESS,
};
use super::entities::login_lockout;
use crate::error::ApiError;
use crate::error::ErrorCode;
use crate::services::auth::{LoginLimiter, limiter};
use crate::traits::AuthSubject;

/// Consecutive-failure threshold per account (mirrors limiter tier).
pub const ACCOUNT_MAX_FAILURES: i64 = 5;
/// Consecutive-failure threshold per IP (mirrors limiter tier).
pub const IP_MAX_FAILURES: i64 = 20;

pub const KIND_ACCOUNT: &str = "account";
pub const KIND_IP: &str = "ip";

/// Escalating duration for the `n`-th consecutive lockout (1-based).
#[must_use]
pub fn lockout_duration(lockout_number: i64) -> Duration {
    match lockout_number {
        i64::MIN..=1 => Duration::minutes(15),
        2 => Duration::hours(1),
        3 => Duration::hours(6),
        _ => Duration::hours(24),
    }
}

fn rate_limited() -> ApiError {
    ApiError::new(
        ErrorCode::RateLimited,
        "Too many failed login attempts; try again later",
    )
}

/// Snapshot of one subject's lockout state.
#[derive(Debug, Clone, PartialEq)]
pub struct LockoutState {
    pub subject_kind: String,
    pub subject_key: String,
    pub failure_count: i64,
    pub lockout_count: i64,
    pub locked_until: Option<DateTime<Utc>>,
    pub last_failure_at: Option<DateTime<Utc>>,
}

pub struct LoginLockoutService {
    db: DatabaseConnection,
    limiter: Option<Arc<LoginLimiter>>,
    audit: Arc<AuditService>,
}

impl fmt::Debug for LoginLockoutService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginLockoutService")
            .field("db", &"[REDACTED]")
            .field("limiter", &self.limiter.is_some())
            .finish_non_exhaustive()
    }
}

impl LoginLockoutService {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Arc<Self> {
        Self::with_limiter(db, None)
    }

    #[must_use]
    pub fn with_limiter(db: DatabaseConnection, limiter: Option<Arc<LoginLimiter>>) -> Arc<Self> {
        let audit = AuditService::new(db.clone());
        Arc::new(Self { db, limiter, audit })
    }

    /// Fail closed (`429`) when the account or the IP is currently
    /// locked. Read-only; creates no rows.
    pub async fn check(&self, email_norm: &str, ip: IpAddr) -> Result<(), ApiError> {
        self.check_at(email_norm, ip, Utc::now()).await
    }

    pub async fn check_at(
        &self,
        email_norm: &str,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        for (kind, key) in [(KIND_ACCOUNT, email_norm), (KIND_IP, &ip.to_string())] {
            if let Some(row) = self.find(kind, key).await?
                && row.locked_until.is_some_and(|u| u > now)
            {
                return Err(rate_limited());
            }
        }
        Ok(())
    }

    /// Combined gate for the login path: persistent lockout first,
    /// then the sliding-window limiter (when configured).
    pub async fn check_with_limiter(&self, email_norm: &str, ip: IpAddr) -> Result<(), ApiError> {
        self.check_at(email_norm, ip, Utc::now()).await?;
        if let Some(l) = &self.limiter {
            l.check(email_norm, ip).await?;
        }
        Ok(())
    }

    /// Record one failed attempt at `now`: feeds the limiter (when
    /// wired), increments both consecutive counters, and triggers /
    /// escalates a lock once a tier threshold is reached. Failures
    /// recorded while already locked do not extend the lock.
    pub async fn record_failure(
        &self,
        email_norm: &str,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        if let Some(l) = &self.limiter {
            let _ = l.record(email_norm, ip, false).await;
        }
        let ip_key = ip.to_string();
        self.bump(
            KIND_ACCOUNT,
            email_norm,
            ACCOUNT_MAX_FAILURES,
            ip_key.clone(),
            now,
        )
        .await?;
        self.bump(KIND_IP, &ip_key, IP_MAX_FAILURES, ip_key.clone(), now)
            .await?;
        Ok(())
    }

    /// Successful login: reset the account tier only (see module
    /// doc). Does not touch the IP subject.
    pub async fn record_success(&self, email_norm: &str, ip: IpAddr) -> Result<(), ApiError> {
        if let Some(row) = self.find(KIND_ACCOUNT, email_norm).await? {
            let mut am: login_lockout::ActiveModel = row.into();
            am.failure_count = Set(0);
            am.lockout_count = Set(0);
            am.locked_until = Set(None);
            am.updated_at = Set(Utc::now());
            let _ = ip;
            am.update(&self.db).await?;
        }
        Ok(())
    }

    /// Admin unlock of one account subject: clears lock, failure
    /// counter, and escalation tier, plus the wired limiter's
    /// per-email tier (see module doc). Audited.
    pub async fn unlock_account(
        &self,
        actor: &AuthSubject,
        email_norm: &str,
        ip: Option<IpAddr>,
    ) -> Result<(), ApiError> {
        self.unlock(actor, KIND_ACCOUNT, email_norm, None, ip).await
    }

    /// Admin unlock of one IP subject: clears lock, failure
    /// counter, and escalation tier, plus the wired limiter's
    /// per-IP tier (see module doc). Audited.
    pub async fn unlock_ip(
        &self,
        actor: &AuthSubject,
        ip_to_unlock: IpAddr,
        ip: Option<IpAddr>,
    ) -> Result<(), ApiError> {
        self.unlock(
            actor,
            KIND_IP,
            &ip_to_unlock.to_string(),
            Some(ip_to_unlock),
            ip,
        )
        .await
    }

    async fn unlock(
        &self,
        actor: &AuthSubject,
        kind: &str,
        key: &str,
        ip_to_unlock: Option<IpAddr>,
        ip: Option<IpAddr>,
    ) -> Result<(), ApiError> {
        if let Some(row) = self.find(kind, key).await? {
            let mut am: login_lockout::ActiveModel = row.into();
            am.failure_count = Set(0);
            am.lockout_count = Set(0);
            am.locked_until = Set(None);
            am.updated_at = Set(Utc::now());
            am.update(&self.db).await?;
        }
        // Clear the wired limiter's matching tier before auditing
        // success: a failed clear must surface as an error (the
        // unlock is idempotent and can be retried), never as a
        // 200 that still leaves the subject refused at login.
        if let Some(limiter) = &self.limiter {
            match (kind, ip_to_unlock) {
                (KIND_ACCOUNT, _) => limiter.clear_email(key).await?,
                (KIND_IP, Some(target)) => limiter.clear_ip(target).await?,
                _ => {}
            }
        }

        self.audit
            .record_for(
                actor,
                ACTION_LOCKOUT_UNLOCKED,
                None,
                Some(format!("{kind}:{key}")),
                ip.map(|v| v.to_string()),
                OUTCOME_SUCCESS,
                Some(serde_json::json!({"subject_kind": kind})),
            )
            .await?;
        Ok(())
    }

    /// Current state for one subject (admin/debug surfaces).
    pub async fn state(&self, kind: &str, key: &str) -> Result<Option<LockoutState>, ApiError> {
        Ok(self.find(kind, key).await?.map(|r| LockoutState {
            subject_kind: r.subject_kind,
            subject_key: r.subject_key,
            failure_count: r.failure_count,
            lockout_count: r.lockout_count,
            locked_until: r.locked_until,
            last_failure_at: r.last_failure_at,
        }))
    }

    async fn find(&self, kind: &str, key: &str) -> Result<Option<login_lockout::Model>, ApiError> {
        Ok(login_lockout::Entity::find()
            .filter(login_lockout::Column::SubjectKind.eq(kind.to_owned()))
            .filter(login_lockout::Column::SubjectKey.eq(key.to_owned()))
            .one(&self.db)
            .await?)
    }

    async fn bump(
        &self,
        kind: &str,
        key: &str,
        threshold: i64,
        ip_key: String,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let triggered =
            super::lockout_bump::bump_atomic(&self.db, kind, key, threshold, now).await?;
        if let Some((n, until)) = triggered {
            self.audit
                .record(
                    None,
                    ACTION_LOCKOUT_TRIGGERED,
                    None,
                    Some(format!("{kind}:{key}")),
                    Some(ip_key),
                    OUTCOME_FAILURE,
                    Some(serde_json::json!({
                        "subject_kind": kind,
                        "lockout_count": n,
                        "locked_until_unix": until.timestamp(),
                    })),
                )
                .await?;
        }
        Ok(())
    }
}

/// Re-exported normalization (single definition in the limiter).
#[must_use]
pub fn normalize_email(email: &str) -> String {
    limiter::normalize_email(email)
}
