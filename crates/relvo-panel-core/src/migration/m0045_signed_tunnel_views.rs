//! Track each node’s last signed view to keep snapshot versions monotonic.
use sea_orm::Statement;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{big_integer, binary, boolean, pk_uuid};

pub(super) struct M0045SignedTunnelViews;

impl MigrationName for M0045SignedTunnelViews {
    fn name(&self) -> &'static str {
        "m0045_signed_tunnel_views"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0045SignedTunnelViews {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }

    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("node_snapshot_view")
                    .col(pk_uuid("node_id"))
                    .col(big_integer("version"))
                    .col(binary("fingerprint"))
                    .col(ColumnDef::new(Alias::new("confirmed_hash")).binary().null())
                    .col(boolean("status_pending").default(false))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_node_snapshot_view_node")
                            .from("node_snapshot_view", Alias::new("node_id"))
                            .to("node", Alias::new("id"))
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        if db
            .query_one_raw(Statement::from_string(
                manager.get_database_backend(),
                "SELECT 1 FROM node LIMIT 1",
            ))
            .await?
            .is_some()
        {
            return Err(DbErr::Migration(
                "signed tunnel views are forward-only while nodes exist".to_owned(),
            ));
        }
        manager
            .drop_table(Table::drop().table("node_snapshot_view").to_owned())
            .await
    }
}
