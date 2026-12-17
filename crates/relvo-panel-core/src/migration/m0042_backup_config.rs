//! `m0042_backup_config` — singleton backup/scheduler config
//! (`M3-W3-00-INTEGRATOR`; HTTP layer over the `M3-W1-02` backup
//! service).
//!
//! One row (`id = 1` CHECK, mirroring `system_meta` /
//! `security_setting`) holds the scheduler cadence plus the
//! `Telegram` / `S3` / `WebDAV` sink routing. Secret columns
//! (`*_enc`) store AEAD-sealed blobs under the host CA master
//! key (see `routes::backup`): a DB leak alone discloses no
//! secret — the 0600 master key in the secret dir is also
//! required — and the read API only ever returns presence
//! booleans for them.

use relvo_schema::integer;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{big_integer, boolean, string_null, timestamp_with_time_zone};

pub struct M0042BackupConfig;

impl MigrationName for M0042BackupConfig {
    fn name(&self) -> &'static str {
        "m0042_backup_config"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0042BackupConfig {
    #[allow(
        clippy::too_many_lines,
        reason = "single flat DDL sequence for the singleton row"
    )]
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("backup_config")
                    .if_not_exists()
                    .col(integer("id").primary_key().take())
                    .col(
                        big_integer("scheduler_interval_secs")
                            .default(Expr::val(3600_i64))
                            .take(),
                    )
                    .col(
                        boolean("scheduler_run_on_start")
                            .default(Expr::val(false))
                            .take(),
                    )
                    .col(
                        big_integer("scheduler_keep_last")
                            .default(Expr::val(7_i64))
                            .take(),
                    )
                    .col(string_null("backup_passphrase_enc"))
                    .col(boolean("tg_enabled").default(Expr::val(false)).take())
                    .col(string_null("tg_chat_id"))
                    .col(string_null("tg_api_base"))
                    .col(
                        big_integer("tg_timeout_secs")
                            .default(Expr::val(120_i64))
                            .take(),
                    )
                    .col(string_null("tg_bot_token_enc"))
                    .col(boolean("s3_enabled").default(Expr::val(false)).take())
                    .col(string_null("s3_endpoint"))
                    .col(string_null("s3_bucket"))
                    .col(string_null("s3_prefix"))
                    .col(string_null("s3_region"))
                    .col(string_null("s3_access_key_id"))
                    .col(string_null("s3_secret_enc"))
                    .col(boolean("s3_path_style").default(Expr::val(false)).take())
                    .col(
                        big_integer("s3_timeout_secs")
                            .default(Expr::val(120_i64))
                            .take(),
                    )
                    .col(boolean("webdav_enabled").default(Expr::val(false)).take())
                    .col(string_null("webdav_base_url"))
                    .col(string_null("webdav_username"))
                    .col(string_null("webdav_password_enc"))
                    .col(
                        boolean("webdav_allow_http")
                            .default(Expr::val(false))
                            .take(),
                    )
                    .col(
                        big_integer("webdav_timeout_secs")
                            .default(Expr::val(120_i64))
                            .take(),
                    )
                    .col(
                        timestamp_with_time_zone("updated_at")
                            .default(Expr::current_timestamp())
                            .take(),
                    )
                    .check(Check::named(
                        "ck_backup_config_singleton",
                        Expr::col(Alias::new("id")).eq(1_i32),
                    ))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("backup_config").if_exists().to_owned())
            .await
    }
}
