//! `m0041_ops` — announcements and one expiry marker per node or grant.
//!
//! `announcement` shape (defined here; no blueprint §5 entity):
//! `id`, nullable `workspace_id` (`NULL` = global), `title`, `body`,
//! `severity` (`info|warning|critical`, default `info`), `pinned`
//! (default false), `publish_at`, nullable `expires_at`, nullable
//! `created_by` (FK `user`, `SetNull` on delete), `created_at`,
//! `updated_at`. Visibility window is `[publish_at, expires_at)`.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    boolean, pk_uuid, string, timestamp_with_time_zone, timestamp_with_time_zone_null, uuid,
    uuid_null,
};

pub struct M0041OpsMigration;

const DEADLINES: [&str; 3] = ["node", "quota_grant", "route"];

impl MigrationName for M0041OpsMigration {
    fn name(&self) -> &'static str {
        "m0041_ops"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0041OpsMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in DEADLINES {
            manager
                .create_index(
                    Index::create()
                        .name(format!("ix_{table}_expiry"))
                        .table(table)
                        .col(Alias::new("expires_at"))
                        .col(Alias::new("id"))
                        .to_owned(),
                )
                .await?;
        }
        manager
            .create_table(
                Table::create()
                    .table("announcement")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(uuid_null("workspace_id"))
                    .col(string("title"))
                    .col(string("body"))
                    .col(string("severity").default(Expr::val("info")).take())
                    .col(boolean("pinned").default(Expr::val(false)).take())
                    .col(timestamp_with_time_zone("publish_at"))
                    .col(timestamp_with_time_zone_null("expires_at"))
                    .col(uuid_null("created_by"))
                    .col(timestamp_with_time_zone("created_at"))
                    .col(timestamp_with_time_zone("updated_at"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_announcement_workspace_id")
                            .from("announcement", Alias::new("workspace_id"))
                            .to("workspace", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_announcement_created_by")
                            .from("announcement", Alias::new("created_by"))
                            .to("user", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::SetNull),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("ix_announcement_workspace_pinned_publish")
                    .table("announcement")
                    .col(Alias::new("workspace_id"))
                    .col(Alias::new("pinned"))
                    .col(Alias::new("publish_at"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_announcement_expires_at")
                    .table("announcement")
                    .col(Alias::new("expires_at"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("expiry_notices")
                    .if_not_exists()
                    .col(string("kind"))
                    .col(uuid("resource_id"))
                    .col(timestamp_with_time_zone("deadline"))
                    .primary_key(
                        Index::create()
                            .name("pk_expiry_notices")
                            .table("expiry_notices")
                            .col(Alias::new("kind"))
                            .col(Alias::new("resource_id")),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in DEADLINES {
            manager
                .drop_index(
                    Index::drop()
                        .name(format!("ix_{table}_expiry"))
                        .table(table)
                        .to_owned(),
                )
                .await?;
        }
        manager
            .drop_table(Table::drop().table("expiry_notices").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("announcement").if_exists().to_owned())
            .await
    }
}
