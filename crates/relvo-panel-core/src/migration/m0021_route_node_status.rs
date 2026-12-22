//! `m0021_route_node_status` — blueprint §5 `ROUTE_NODE_STATUS`
//! (composite PK `(route_id, node_id)`).

use relvo_schema::integer_null;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{big_integer, string, timestamp_with_time_zone, uuid};

pub struct M0021RouteNodeStatus;

impl MigrationName for M0021RouteNodeStatus {
    fn name(&self) -> &'static str {
        "m0021_route_node_status"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0021RouteNodeStatus {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("route_node_status")
                    .if_not_exists()
                    .col(uuid("route_id"))
                    .col(uuid("node_id"))
                    .primary_key(
                        Index::create()
                            .name("pk_route_node_status")
                            .table("route_node_status")
                            .col(Alias::new("route_id"))
                            .col(Alias::new("node_id")),
                    )
                    .col(string("state"))
                    .col(string("last_error"))
                    .col(
                        big_integer("reported_version")
                            .default(Expr::val(0i64))
                            .take(),
                    )
                    .col(big_integer("applied_version"))
                    .col(integer_null("actual_listen_port"))
                    .col(timestamp_with_time_zone("updated_at"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_route_node_status_route_id")
                            .from("route_node_status", Alias::new("route_id"))
                            .to("route", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_route_node_status_node_id")
                            .from("route_node_status", Alias::new("node_id"))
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
                    .name("ix_route_node_status_node_id")
                    .table("route_node_status")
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
                    .table("route_node_status")
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
}
