//! `m0001_workspace_user` — blueprint §5 `WORKSPACE` / `USER`, the implied
//! `WORKSPACE_MEMBER` join (relations in §5), and the singleton
//! `system_meta` row holding system `cluster_epoch` metadata.

use relvo_schema::integer;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    json_null, pk_uuid, string, string_null, string_uniq, timestamp_with_time_zone, uuid,
};

pub struct M0001WorkspaceUser;

impl MigrationName for M0001WorkspaceUser {
    fn name(&self) -> &'static str {
        "m0001_workspace_user"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0001WorkspaceUser {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("workspace")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string("kind"))
                    .col(string("name"))
                    .col(string("status"))
                    .col(string_null("external_ref").unique_key().take())
                    .col(json_null("metadata"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("user")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string_uniq("email"))
                    .col(string("password_hash"))
                    .col(string("role"))
                    .col(string("tg_chat_id"))
                    .col(string_null("external_ref").unique_key().take())
                    .col(json_null("metadata"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("workspace_member")
                    .if_not_exists()
                    .col(uuid("workspace_id"))
                    .col(uuid("user_id"))
                    .primary_key(
                        Index::create()
                            .name("pk_workspace_member")
                            .table("workspace_member")
                            .col(Alias::new("workspace_id"))
                            .col(Alias::new("user_id")),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_workspace_member_workspace_id")
                            .from("workspace_member", Alias::new("workspace_id"))
                            .to("workspace", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_workspace_member_user_id")
                            .from("workspace_member", Alias::new("user_id"))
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
                    .name("ix_workspace_member_user_id")
                    .table("workspace_member")
                    .col(Alias::new("user_id"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("system_meta")
                    .if_not_exists()
                    .col(integer("id").primary_key().take())
                    .col(string("cluster_epoch"))
                    .col(
                        timestamp_with_time_zone("updated_at")
                            .default(Expr::current_timestamp())
                            .take(),
                    )
                    .check(Check::named(
                        "ck_system_meta_singleton",
                        Expr::col(Alias::new("id")).eq(1_i32),
                    ))
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("system_meta").if_exists().to_owned())
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table("workspace_member")
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(Table::drop().table("user").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("workspace").if_exists().to_owned())
            .await?;
        Ok(())
    }
}
