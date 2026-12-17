//! `m0041_ops` — announcements (the only new table in the M3 ops
//! range; the public status page is a projection over `node` /
//! `route` / `route_node_status` and needs no table).
//!
//! `announcement` shape (defined here; no blueprint §5 entity):
//! `id`, nullable `workspace_id` (`NULL` = global), `title`, `body`,
//! `severity` (`info|warning|critical`, default `info`), `pinned`
//! (default false), `publish_at`, nullable `expires_at`, nullable
//! `created_by` (FK `user`, `SetNull` on delete), `created_at`,
//! `updated_at`. Visibility window is `[publish_at, expires_at)`.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    boolean, pk_uuid, string, timestamp_with_time_zone, timestamp_with_time_zone_null, uuid_null,
};

pub struct M0041OpsMigration;

impl MigrationName for M0041OpsMigration {
    fn name(&self) -> &'static str {
        "m0041_ops"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0041OpsMigration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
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

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("announcement").if_exists().to_owned())
            .await
    }
}
