//! `m0011_node_group_member` — blueprint §5 `NODE_GROUP_MEMBER`
//! (composite PK `(group_id, node_id)`; `weight` default 100, `priority`
//! default 0).

use relvo_schema::integer;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{boolean, uuid};

pub struct M0011NodeGroupMember;

impl MigrationName for M0011NodeGroupMember {
    fn name(&self) -> &'static str {
        "m0011_node_group_member"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0011NodeGroupMember {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("node_group_member")
                    .if_not_exists()
                    .col(uuid("group_id"))
                    .col(uuid("node_id"))
                    .primary_key(
                        Index::create()
                            .name("pk_node_group_member")
                            .table("node_group_member")
                            .col(Alias::new("group_id"))
                            .col(Alias::new("node_id")),
                    )
                    .col(integer("weight").default(Expr::val(100_i32)).take())
                    .col(integer("priority").default(Expr::val(0_i32)).take())
                    .col(boolean("is_backup"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_node_group_member_group_id")
                            .from("node_group_member", Alias::new("group_id"))
                            .to("node_group", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_node_group_member_node_id")
                            .from("node_group_member", Alias::new("node_id"))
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
                    .name("ix_node_group_member_node_id")
                    .table("node_group_member")
                    .col(Alias::new("node_id"))
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table("node_group_member")
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
}
