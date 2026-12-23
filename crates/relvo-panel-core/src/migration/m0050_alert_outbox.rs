//! Durable, channel-independent operator alert delivery.
use relvo_schema::integer;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{big_integer, big_integer_null, pk_uuid, text};

pub(super) struct M0050AlertOutbox;

impl MigrationName for M0050AlertOutbox {
    fn name(&self) -> &'static str {
        "m0050_alert_outbox"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0050AlertOutbox {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("alert_outbox")
                    .col(pk_uuid("id"))
                    .col(text("body"))
                    .col(big_integer("queued_at"))
                    .col(big_integer("retry_at"))
                    .col(integer("attempts"))
                    .col(integer("delivered"))
                    .col(big_integer_null("completed_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_alert_outbox_due")
                    .table("alert_outbox")
                    .col("completed_at")
                    .col("retry_at")
                    .col("queued_at")
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("alert_outbox").to_owned())
            .await
    }
}
