//! Re-authenticate the current account before rotating its password and
//! invalidating its cookie sessions in a single write transaction.
use std::net::IpAddr;

use chrono::Utc;
use relvo_crypto::password::{MAX_PASSWORD_LEN, hash_password};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, sea_query::Expr};

use super::{AuthService, sha256::sha256_hex};
use crate::dto::ChangePasswordRequest;
use crate::entity::{session, user};
use crate::error::{ApiError, ErrorCode};
use crate::security::registration::MIN_PASSWORD_LEN;
use crate::traits::AuthSubject;

fn invalid(field: &'static str) -> ApiError {
    let mut error = ApiError::new(ErrorCode::ValidationFailed, "Invalid password change");
    error.params.insert("field".into(), field.into());
    error
        .params
        .insert("reason_code".into(), format!("{field}_invalid"));
    error
}

impl AuthService {
    pub(crate) async fn change_password(
        &self,
        subject: &AuthSubject,
        session_token: &str,
        request: ChangePasswordRequest,
        client_ip: IpAddr,
    ) -> Result<(), ApiError> {
        let new = &request.new_password;
        if new.len() > MAX_PASSWORD_LEN || new.chars().count() < MIN_PASSWORD_LEN {
            return Err(invalid("new_password"));
        }
        let account = self
            .confirm_account(subject, &request.current_password, client_ip)
            .await
            .map_err(|err| {
                if err.code == ErrorCode::Unauthorized {
                    invalid("current_password")
                } else {
                    err
                }
            })?;
        if new == &request.current_password {
            return Err(invalid("new_password"));
        }
        // Never hold a write lock during either Argon2 operation.
        let replacement = hash_password(new.as_bytes())
            .map_err(|_| ApiError::internal("Password change failed"))?;
        drop(request);
        self.replace_password(&account, session_token, replacement)
            .await?;
        tracing::info!(user_id = %account.id, %client_ip, "password changed and sessions revoked");
        Ok(())
    }

    async fn replace_password(
        &self,
        account: &user::Model,
        token: &str,
        replacement: String,
    ) -> Result<(), ApiError> {
        let tx = crate::services::quota::begin_immediate(&self.db).await?;
        // Only one concurrent change can consume the verified credential.
        let update = user::Entity::update_many()
            .col_expr(user::Column::PasswordHash, Expr::val(replacement))
            .filter(user::Column::Id.eq(account.id))
            .filter(user::Column::Role.eq(&account.role))
            .filter(user::Column::PasswordHash.eq(&account.password_hash))
            .exec(&tx)
            .await?;
        if update.rows_affected != 1 {
            return Err(ApiError::unauthorized("Authentication required"));
        }
        // A concurrent logout or expiry invalidates this change as well.
        let current = session::Entity::delete_many()
            .filter(session::Column::UserId.eq(account.id))
            .filter(session::Column::TokenHash.eq(sha256_hex(token.as_bytes())))
            .filter(session::Column::Role.eq(&account.role))
            .filter(session::Column::ExpiresAt.gt(Utc::now()))
            .exec(&tx)
            .await?;
        if current.rows_affected != 1 {
            return Err(ApiError::unauthorized("Authentication required"));
        }
        session::Entity::delete_many()
            .filter(session::Column::UserId.eq(account.id))
            .exec(&tx)
            .await?;
        tx.commit().await?;
        self.sessions.notify_revoked_user(account.id);
        Ok(())
    }
}
