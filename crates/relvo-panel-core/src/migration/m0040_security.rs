//! `m0040_security` — panel security hardening storage (`M3-W1-01`).
//!
//! Adds four tables and deliberately does **not** alter the frozen
//! `m0003` `session`/`login_attempt` tables (no ip/ua/last-seen
//! columns; the session-admin list therefore exposes only
//! user/role/created/expiry/auth-method):
//!
//! - `login_lockout`: persistent escalating per-account + per-IP
//!   temporary lockouts layered on the W1-03 `login_attempt` limiter
//!   (unique `(subject_kind, subject_key)` — one row per principal).
//! - `security_event`: append-only audit (actor, action, target,
//!   target label, client ip, outcome, allowlist detail JSON, ts).
//!   Detail JSON is built from typed fields by the audit service;
//!   secrets never enter it.
//! - `invite_code`: invite codes stored as SHA-256 hex hashes only,
//!   one-time use (`used_by`/`used_at`), optional expiry.
//! - `security_setting`: singleton (`id = 1` CHECK, mirroring
//!   `system_meta`) holding the registration mode, invite TTL, and
//!   **non-secret** alert-routing config. Alert secrets (Telegram
//!   bot token, webhook secret, SMTP password) are never persisted
//!   here: the binary injects them at runtime as `Zeroizing` values
//!   (see `security::notify_config`), so a DB leak cannot disclose
//!   them and no master-key wrapping is needed on this card.

use relvo_schema::integer;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    big_integer, boolean, pk_uuid, string, string_null, string_uniq, timestamp_with_time_zone,
    timestamp_with_time_zone_null, uuid, uuid_null,
};

pub struct M0040Security;

impl MigrationName for M0040Security {
    fn name(&self) -> &'static str {
        "m0040_security"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0040Security {
    #[allow(
        clippy::too_many_lines,
        reason = "single flat DDL sequence for four tables"
    )]
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("login_lockout")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string("subject_kind"))
                    .col(string("subject_key"))
                    .col(
                        big_integer("failure_count")
                            .default(Expr::val(0_i64))
                            .take(),
                    )
                    .col(
                        big_integer("lockout_count")
                            .default(Expr::val(0_i64))
                            .take(),
                    )
                    .col(timestamp_with_time_zone_null("locked_until"))
                    .col(timestamp_with_time_zone_null("last_failure_at"))
                    .col(timestamp_with_time_zone("created_at"))
                    .col(timestamp_with_time_zone("updated_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("uq_login_lockout_subject")
                    .table("login_lockout")
                    .col(Alias::new("subject_kind"))
                    .col(Alias::new("subject_key"))
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_login_lockout_locked_until")
                    .table("login_lockout")
                    .col(Alias::new("locked_until"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("security_event")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(uuid_null("actor_user_id"))
                    .col(string("action"))
                    .col(uuid_null("target_user_id"))
                    .col(string_null("target_label"))
                    .col(string_null("client_ip"))
                    .col(string("outcome"))
                    .col(string_null("detail_json"))
                    .col(timestamp_with_time_zone("created_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_security_event_created_at")
                    .table("security_event")
                    .col(Alias::new("created_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_security_event_actor_at")
                    .table("security_event")
                    .col(Alias::new("actor_user_id"))
                    .col(Alias::new("created_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_security_event_action_at")
                    .table("security_event")
                    .col(Alias::new("action"))
                    .col(Alias::new("created_at"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("invite_code")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string_uniq("code_hash"))
                    .col(uuid("created_by"))
                    .col(uuid_null("used_by"))
                    .col(timestamp_with_time_zone_null("expires_at"))
                    .col(timestamp_with_time_zone("created_at"))
                    .col(timestamp_with_time_zone_null("used_at"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_invite_code_created_by")
                            .from("invite_code", Alias::new("created_by"))
                            .to("user", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_invite_code_used_by")
                            .from("invite_code", Alias::new("used_by"))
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
                    .name("ix_invite_code_created_by")
                    .table("invite_code")
                    .col(Alias::new("created_by"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("security_setting")
                    .if_not_exists()
                    .col(integer("id").primary_key().take())
                    .col(
                        string("registration_mode")
                            .default(Expr::val("admin_only"))
                            .take(),
                    )
                    .col(
                        big_integer("invite_ttl_hours")
                            .default(Expr::val(168_i64))
                            .take(),
                    )
                    .col(boolean("alert_tg_enabled").default(Expr::val(false)).take())
                    .col(string_null("alert_tg_chat_id"))
                    .col(string_null("alert_tg_api_base"))
                    .col(
                        boolean("alert_webhook_enabled")
                            .default(Expr::val(false))
                            .take(),
                    )
                    .col(string_null("alert_webhook_url"))
                    .col(
                        boolean("alert_smtp_enabled")
                            .default(Expr::val(false))
                            .take(),
                    )
                    .col(string_null("alert_smtp_host"))
                    .col(
                        integer("alert_smtp_port")
                            .default(Expr::val(587_i32))
                            .take(),
                    )
                    .col(string_null("alert_smtp_from"))
                    .col(string_null("alert_smtp_to"))
                    .col(
                        timestamp_with_time_zone("updated_at")
                            .default(Expr::current_timestamp())
                            .take(),
                    )
                    .check(Check::named(
                        "ck_security_setting_singleton",
                        Expr::col(Alias::new("id")).eq(1_i32),
                    ))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table("security_setting")
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(Table::drop().table("invite_code").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("security_event").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("login_lockout").if_exists().to_owned())
            .await?;
        Ok(())
    }
}
