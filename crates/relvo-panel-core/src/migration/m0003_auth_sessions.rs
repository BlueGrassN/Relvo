//! `m0003_auth_sessions` — cookie-session and login-attempt storage
//! (`M2-W1-03`). Sessions persist only the SHA-256 hash of the opaque
//! session/CSRF tokens; subject fields are a login-time snapshot so
//! `/auth/me` and authorizer calls need no user join. Login attempts
//! persist per-email/per-IP failure history for the DB-backed limiter.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    boolean, pk_uuid, string, string_uniq, timestamp_with_time_zone, uuid, uuid_null,
};

pub struct M0003AuthSessions;

impl MigrationName for M0003AuthSessions {
    fn name(&self) -> &'static str {
        "m0003_auth_sessions"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0003AuthSessions {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("session")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string_uniq("token_hash"))
                    .col(uuid("user_id"))
                    .col(string("role"))
                    .col(uuid_null("tenant_id"))
                    .col(string("scopes_json"))
                    .col(string("auth_method"))
                    .col(string("csrf_hash"))
                    .col(timestamp_with_time_zone("created_at"))
                    .col(timestamp_with_time_zone("expires_at"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_session_user_id")
                            .from("session", Alias::new("user_id"))
                            .to("user", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_session_user_id")
                    .table("session")
                    .col(Alias::new("user_id"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_session_expires_at")
                    .table("session")
                    .col(Alias::new("expires_at"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("login_attempt")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string("email_norm"))
                    .col(string("client_ip"))
                    .col(boolean("succeeded"))
                    .col(timestamp_with_time_zone("attempted_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_login_attempt_email_at")
                    .table("login_attempt")
                    .col(Alias::new("email_norm"))
                    .col(Alias::new("attempted_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_login_attempt_ip_at")
                    .table("login_attempt")
                    .col(Alias::new("client_ip"))
                    .col(Alias::new("attempted_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_login_attempt_attempted_at")
                    .table("login_attempt")
                    .col(Alias::new("attempted_at"))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("login_attempt").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("session").if_exists().to_owned())
            .await?;
        Ok(())
    }
}
