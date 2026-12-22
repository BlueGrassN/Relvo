//! Public registration service.
//!
//! Modes live in `security_setting.registration_mode` (default
//! `admin_only`): `admin_only` refuses public registration,
//! `invite_only` requires a valid one-time invite code (see
//! [`super::invites`]), `open` needs none. The HTTP handler is
//! [`super::register_route::router`].
//!
//! Registration creates a `user{role:"user"}` plus a personal
//! workspace + membership (mirroring bootstrap), Argon2id-hashes
//! the password via `relvo-crypto`, consumes the invite
//! atomically inside the same transaction (any failure rolls the
//! whole registration back), and audits the outcome — invite
//! plaintext and passwords never enter audit rows and duplicate
//! emails / bad invites produce one generic error (no account
//! enumeration). No session is minted (fixation hygiene).
//!
//! A failed invite consume also feeds the persistent lockout
//! service (when wired), so invite guessing is rate-limited like
//! password guessing.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    QueryFilter, Set, TransactionTrait,
};
use uuid::Uuid;

mod pending;
pub use pending::PendingRegistration;

use super::audit::AuditService;
use super::invites::{consume_in_txn, invite_hash};
use super::lockout::LoginLockoutService;
use super::settings::{RegistrationMode, SecuritySettingsService};
use crate::entity::{user, workspace, workspace_member};
use crate::error::ApiError;
use crate::error::ErrorCode;
use crate::services::auth::policy::ROLE_USER;

pub const MIN_PASSWORD_LEN: usize = 12;
pub const MAX_EMAIL_LEN: usize = 254;

fn generic_registration_error() -> ApiError {
    ApiError::bad_request("Registration could not be completed")
}

/// Validate normalized account details without creating a user.
pub fn validate_account(email: &str, password: &str) -> Result<(), ApiError> {
    validate_email(email)?;
    validate_password(password)
}

/// Check the same email policy on account updates and registration.
pub fn validate_email(email: &str) -> Result<(), ApiError> {
    if email.is_empty()
        || email.len() > MAX_EMAIL_LEN
        || !email.contains('@')
        || email.chars().any(char::is_whitespace)
    {
        return Err(generic_registration_error());
    }
    Ok(())
}

/// Check the same password policy on account updates and registration.
pub fn validate_password(password: &str) -> Result<(), ApiError> {
    if password.len() > relvo_crypto::password::MAX_PASSWORD_LEN {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "Password is too long",
        ));
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "Password is too short",
        ));
    }
    Ok(())
}

/// Inner failure carrying whether the outer [`RegistrationService::register`]
/// must record a lockout failure *after* this function returns
/// (i.e. after any open transaction has rolled back and released
/// its connection/write lock). Bump-carrying failures are exactly
/// the invite-guessing paths (pre-check miss, atomic-consume miss).
struct Failure {
    error: ApiError,
    bump_lockout: bool,
}

impl Failure {
    fn no_bump(error: ApiError) -> Self {
        Self {
            error,
            bump_lockout: false,
        }
    }

    fn from_db(err: sea_orm::DbErr) -> Self {
        Self::no_bump(ApiError::from(err))
    }
}

/// Registered account outcome (no session is minted).
#[derive(Debug, Clone, PartialEq)]
pub struct RegisteredUser {
    pub user_id: Uuid,
    pub workspace_id: Uuid,
    pub email_norm: String,
}

pub struct RegistrationService {
    db: DatabaseConnection,
    settings: Arc<SecuritySettingsService>,
    audit: Arc<AuditService>,
    lockout: Option<Arc<LoginLockoutService>>,
}

impl fmt::Debug for RegistrationService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationService")
            .field("db", &"[REDACTED]")
            .finish()
    }
}

impl RegistrationService {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Arc<Self> {
        Self::with_lockout(db, None)
    }

    #[must_use]
    pub fn with_lockout(
        db: DatabaseConnection,
        lockout: Option<Arc<LoginLockoutService>>,
    ) -> Arc<Self> {
        let settings = SecuritySettingsService::new(db.clone());
        let audit = AuditService::new(db.clone());
        Arc::new(Self {
            db,
            settings,
            audit,
            lockout,
        })
    }

    /// Register a new ordinary account. `invite_code` plaintext is
    /// borrowed only to hash it; it is never logged or persisted.
    pub async fn register(
        &self,
        email: &str,
        password: &relvo_crypto::Zeroizing<String>,
        invite_code: Option<&relvo_crypto::Zeroizing<String>>,
        client_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<RegisteredUser, ApiError> {
        self.begin(email, password, invite_code, client_ip, now)
            .await?
            .commit()
            .await
    }

    /// Prepare a new account and workspace without committing either one.
    /// Related writes must use the same transaction until commit or rollback.
    pub async fn begin(
        &self,
        email: &str,
        password: &relvo_crypto::Zeroizing<String>,
        invite_code: Option<&relvo_crypto::Zeroizing<String>>,
        client_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<PendingRegistration, ApiError> {
        let email_norm = crate::services::auth::limiter::normalize_email(email);
        match self
            .register_inner(&email_norm, password, invite_code, client_ip, now)
            .await
        {
            Ok(pending) => Ok(pending),
            Err(fail) => {
                // Wait for rollback before issuing independent writes. This
                // also works with a single SQLite connection.
                if fail.bump_lockout
                    && let Some(lock) = &self.lockout
                    && let Err(error) = lock.record_failure(&email_norm, client_ip, now).await
                {
                    tracing::error!(
                        code = error.code.as_str(),
                        "registration lockout update failed"
                    );
                }
                pending::audit_failure(&self.audit, &email_norm, client_ip, &fail.error).await;
                Err(fail.error)
            }
        }
    }

    async fn register_inner(
        &self,
        email_norm: &str,
        password: &relvo_crypto::Zeroizing<String>,
        invite_code: Option<&relvo_crypto::Zeroizing<String>>,
        client_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<PendingRegistration, Failure> {
        validate_account(email_norm, password).map_err(Failure::no_bump)?;
        let invite = self
            .registration_gate(email_norm, invite_code, client_ip, now)
            .await?;
        // Hash outside the transaction (CPU work, no lock held).
        let password_hash = relvo_crypto::password::hash_password(password.as_bytes())
            .map_err(|_| Failure::no_bump(ApiError::internal("password hashing failed")))?;

        let txn = self.db.begin().await.map_err(Failure::from_db)?;
        match Self::create_account(&txn, email_norm, password_hash, invite.as_deref(), now).await {
            Ok(account) => Ok(PendingRegistration::new(
                txn,
                account,
                self.audit.clone(),
                client_ip,
                invite.is_some(),
            )),
            Err(failure) => {
                pending::rollback(txn).await;
                Err(failure)
            }
        }
    }

    async fn create_account(
        txn: &DatabaseTransaction,
        email_norm: &str,
        password_hash: String,
        invite: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<RegisteredUser, Failure> {
        if user::Entity::find()
            .filter(user::Column::Email.eq(email_norm.to_owned()))
            .one(txn)
            .await
            .map_err(Failure::from_db)?
            .is_some()
        {
            return Err(Failure::no_bump(generic_registration_error()));
        }
        let user_id = Uuid::new_v4();
        let ws_id = Uuid::new_v4();
        let ws_name = email_norm
            .split('@')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("user")
            .to_owned();
        user::ActiveModel {
            id: Set(user_id),
            email: Set(email_norm.to_owned()),
            password_hash: Set(password_hash),
            role: Set(ROLE_USER.to_owned()),
            tg_chat_id: Set(String::new()),
            external_ref: Set(None),
            metadata: Set(None),
        }
        .insert(txn)
        .await
        .map_err(|_| Failure::no_bump(generic_registration_error()))?;
        workspace::ActiveModel {
            id: Set(ws_id),
            kind: Set("personal".to_owned()),
            name: Set(ws_name),
            status: Set("active".to_owned()),
            external_ref: Set(None),
            metadata: Set(None),
        }
        .insert(txn)
        .await
        .map_err(Failure::from_db)?;
        workspace_member::ActiveModel {
            workspace_id: Set(ws_id),
            user_id: Set(user_id),
        }
        .insert(txn)
        .await
        .map_err(Failure::from_db)?;

        if let Some(hash) = invite {
            // One atomic consume; any miss rolls the whole
            // registration back (user/workspace never commit).
            // The lockout bump is deferred to the outer caller:
            // recording it here would write via a second pooled
            // connection while this transaction still holds the
            // SQLite write lock (5 s stall, then a lost bump).
            if !consume_in_txn(txn, hash, user_id, now)
                .await
                .map_err(Failure::no_bump)?
            {
                return Err(Failure {
                    error: generic_registration_error(),
                    bump_lockout: true,
                });
            }
        }
        Ok(RegisteredUser {
            user_id,
            workspace_id: ws_id,
            email_norm: email_norm.to_owned(),
        })
    }

    /// Pre-hash gate: registration mode, lockout check, and the
    /// invite read-check (indexed lookup) BEFORE Argon2id — junk
    /// codes must not burn a password hash per attempt on this
    /// unauthenticated path. The atomic in-transaction consume
    /// remains the final guard (races serialize there). Returns
    /// the invite hash when a code was presented.
    async fn registration_gate(
        &self,
        email_norm: &str,
        invite_code: Option<&relvo_crypto::Zeroizing<String>>,
        client_ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, Failure> {
        let mode = self
            .settings
            .registration_mode()
            .await
            .map_err(Failure::no_bump)?;
        if mode == RegistrationMode::AdminOnly {
            return Err(Failure::no_bump(ApiError::forbidden(
                "Registration is disabled",
            )));
        }
        if mode == RegistrationMode::InviteOnly && invite_code.is_none() {
            return Err(Failure::no_bump(ApiError::forbidden(
                "A valid invite code is required",
            )));
        }
        if let Some(lock) = &self.lockout {
            lock.check_at(email_norm, client_ip, now)
                .await
                .map_err(Failure::no_bump)?;
        }
        let invite = invite_code.map(|c| invite_hash(c.as_str()));
        if let Some(hash) = &invite {
            let row = super::entities::invite_code::Entity::find()
                .filter(super::entities::invite_code::Column::CodeHash.eq(hash.clone()))
                .one(&self.db)
                .await
                .map_err(Failure::from_db)?;
            let valid = row
                .is_some_and(|r| r.used_by.is_none() && r.expires_at.is_none_or(|exp| exp > now));
            if !valid {
                return Err(Failure {
                    error: generic_registration_error(),
                    bump_lockout: true,
                });
            }
        }
        Ok(invite)
    }
}

#[cfg(test)]
mod password_limits {
    use super::*;
    use relvo_crypto::password::MAX_PASSWORD_LEN;

    #[test]
    fn limits_count_characters_for_minimum_and_bytes_for_maximum() {
        let check = |password: &str| validate_account("user@example.org", password);
        assert!(check(&"界".repeat(MIN_PASSWORD_LEN - 1)).is_err());
        assert!(check(&"界".repeat(MIN_PASSWORD_LEN)).is_ok());
        let maximum = "é".repeat(MAX_PASSWORD_LEN / 2);
        assert!(check(&maximum).is_ok());
        assert!(check(&(maximum + "a")).is_err());
    }
}
