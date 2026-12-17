//! `m0012_enroll_token` — one-time node enrollment tokens (install-token
//! issuance for `NODE` rows). Stores only the domain-separated SHA-256
//! hash of each token plus its expiry / consumption stamps; the plaintext
//! token exists only in the issuance response.
//!
//! Shape: `id` PK, `node_id` FK -> `node.id` (cascade), `token_hash`
//! unique hex digest, `expires_at`, `consumed_at` (null until the single
//! atomic consume), `created_at`.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    string, timestamp_with_time_zone, timestamp_with_time_zone_null, uuid,
};

pub struct M0012EnrollToken;

impl MigrationName for M0012EnrollToken {
    fn name(&self) -> &'static str {
        "m0012_enroll_token"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0012EnrollToken {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("enroll_token")
                    .if_not_exists()
                    .col(sea_orm_migration::schema::pk_uuid("id"))
                    .col(uuid("node_id"))
                    .col(string("token_hash"))
                    .col(timestamp_with_time_zone("expires_at"))
                    .col(timestamp_with_time_zone_null("consumed_at"))
                    .col(timestamp_with_time_zone("created_at"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_enroll_token_node_id")
                            .from("enroll_token", Alias::new("node_id"))
                            .to("node", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("uq_enroll_token_hash")
                    .table("enroll_token")
                    .col(Alias::new("token_hash"))
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_enroll_token_node_id")
                    .table("enroll_token")
                    .col(Alias::new("node_id"))
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("enroll_token").if_exists().to_owned())
            .await?;
        Ok(())
    }
}
