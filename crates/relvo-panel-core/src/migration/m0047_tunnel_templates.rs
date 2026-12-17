//! One revisioned document per existing workspace membership.
//! Node references deliberately have no FK. Operators must be able to
//! inspect and remove a saved path after a node is retired.

use sea_orm::Statement;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{json, uuid};

pub(super) struct M0047TunnelTemplates;

const TABLE: &str = "tunnel_template";

impl MigrationName for M0047TunnelTemplates {
    fn name(&self) -> &'static str {
        "m0047_tunnel_templates"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0047TunnelTemplates {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }

    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let key = || (Alias::new("workspace_id"), Alias::new("user_id"));
        manager
            .create_table(
                Table::create()
                    .table(TABLE)
                    .col(uuid("workspace_id"))
                    .col(uuid("user_id"))
                    .col(uuid("revision"))
                    .col(json("paths"))
                    .primary_key(
                        Index::create()
                            .name("pk_tunnel_template")
                            .table(TABLE)
                            .col(Alias::new("workspace_id"))
                            .col(Alias::new("user_id")),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_tunnel_template_member")
                            .from(TABLE, key())
                            .to("workspace_member", key())
                            .on_update(ForeignKeyAction::Restrict)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Clearing a catalog retains a revision to prevent an old tab from
        // resurrecting deleted data. Empty documents are safe to downgrade.
        let db = manager.get_connection();
        if db
            .query_one_raw(Statement::from_string(
                manager.get_database_backend(),
                "SELECT 1 FROM tunnel_template WHERE CAST(paths AS TEXT) <> '[]' LIMIT 1",
            ))
            .await?
            .is_some()
        {
            return Err(DbErr::Migration(
                "clear saved tunnel templates before downgrade".into(),
            ));
        }
        manager
            .drop_table(Table::drop().table(TABLE).to_owned())
            .await
    }
}
