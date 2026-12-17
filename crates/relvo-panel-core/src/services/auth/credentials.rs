//! Shared credential verification for login and sensitive account changes.
//! Only the login caller may issue sessions or report login events.

use std::net::IpAddr;

use chrono::Utc;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QuerySelect};

use super::{AuthService, limiter::normalize_email};
use crate::dto::SecretString;
use crate::entity::user;
use crate::error::ApiError;
use crate::security::lockout::LoginLockoutService;
use crate::traits::AuthSubject;

fn invalid_credentials() -> ApiError {
    ApiError::unauthorized("Invalid email or password")
}

impl AuthService {
    /// Check the current password of a live, authenticated subject. The
    /// account identifier and rate-limit key never come from the request body.
    pub async fn reauthenticate(
        &self,
        subject: &AuthSubject,
        password: &SecretString,
        client_ip: IpAddr,
    ) -> Result<(), ApiError> {
        self.confirm_account(subject, password, client_ip).await?;
        tracing::info!(user_id = %subject.user_id, %client_ip, "account password confirmed");
        Ok(())
    }

    pub(super) async fn confirm_account(
        &self,
        subject: &AuthSubject,
        password: &SecretString,
        client_ip: IpAddr,
    ) -> Result<user::Model, ApiError> {
        let email = user::Entity::find_by_id(subject.user_id)
            .select_only()
            .column(user::Column::Email)
            .into_tuple::<String>()
            .one(&self.db)
            .await?
            .ok_or_else(invalid_credentials)?;

        self.verify_credentials(&email, password.as_bytes(), client_ip, Some(subject))
            .await
    }

    pub(super) async fn verify_credentials(
        &self,
        email: &str,
        password: &[u8],
        client_ip: IpAddr,
        expected: Option<&AuthSubject>,
    ) -> Result<user::Model, ApiError> {
        let email_norm = normalize_email(email);
        // Persistent lockout precedes the atomic sliding-window reservation.
        // Leave the limiter out of the lockout service to avoid double counting.
        let lockout = LoginLockoutService::new(self.db.clone());
        lockout.check(&email_norm, client_ip).await?;
        let attempt_id = self.limiter.reserve(&email_norm, client_ip).await?;

        let account = user::Entity::find()
            .filter(user::Column::Email.eq(email_norm.clone()))
            .one(&self.db)
            .await?
            // Bind the second lookup to the same account even if the email
            // was reassigned or the session's role changed during the check.
            .filter(|row| expected.is_none_or(|s| s.user_id == row.id && s.role == row.role));
        let phc = account.as_ref().map_or_else(
            || self.sessions.dummy_phc(),
            |row| row.password_hash.as_str(),
        );
        let verified =
            relvo_crypto::password::verify_password(password, phc).unwrap_or_else(|_| {
                tracing::warn!(%client_ip, "invalid password input or stored credential");
                false
            });
        let Some(account) = account.filter(|_| verified && !password.is_empty()) else {
            // The reservation already counts as a failure. Only a failed
            // credential check increments the persistent counters.
            tracing::warn!(%client_ip, reauthentication = expected.is_some(), "password check failed");
            if let Err(err) = lockout
                .record_failure(&email_norm, client_ip, Utc::now())
                .await
            {
                tracing::warn!(error = %err, "password lockout bookkeeping failed");
            }
            return Err(invalid_credentials());
        };
        self.limiter.mark_success(attempt_id).await?;
        lockout.record_success(&email_norm, client_ip).await?;
        Ok(account)
    }
}
