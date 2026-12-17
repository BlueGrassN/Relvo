//! `m0004_ca_storage` — singleton encrypted CA material row
//! (`M2-W1-03`). Root-CA and panel signing keys are stored only as
//! AEAD-wrapped bytes (hex text) sealed under the local master key
//! whose file lives under the state secret path. Revoked/issued
//! serial ledgers ride the same row as JSON text so a revoke update
//! (serial set + CRL version bump) commits atomically.

use relvo_schema::integer;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{big_integer, string, string_null, timestamp_with_time_zone};

pub struct M0004CaStorage;

impl MigrationName for M0004CaStorage {
    fn name(&self) -> &'static str {
        "m0004_ca_storage"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0004CaStorage {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("ca_store")
                    .if_not_exists()
                    .col(integer("id").primary_key().take())
                    .col(string("cluster_epoch"))
                    .col(string_null("ca_cert_pem"))
                    .col(string_null("ca_key_wrapped_hex"))
                    .col(string_null("retiring_root_pem"))
                    .col(string_null("panel_pubkey_hex"))
                    .col(string_null("panel_key_wrapped_hex"))
                    .col(big_integer("crl_version").default(Expr::val(0_i64)).take())
                    .col(string("revoked_serials_json"))
                    .col(string("issued_serials_json"))
                    .col(
                        timestamp_with_time_zone("updated_at")
                            .default(Expr::current_timestamp())
                            .take(),
                    )
                    .check(Check::named(
                        "ck_ca_store_singleton",
                        Expr::col(Alias::new("id")).eq(1_i32),
                    ))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("ca_store").if_exists().to_owned())
            .await?;
        Ok(())
    }
}
