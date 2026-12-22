//! `m0031_rollups` — blueprint §5 `TRAFFIC_ROLLUP` / `NODE_TRAFFIC_ROLLUP`
//! (composite PKs `(route_id|node_id, bucket_type, bucket_start)`).

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{big_integer, string, timestamp_with_time_zone, uuid};

pub struct M0031Rollups;

impl MigrationName for M0031Rollups {
    fn name(&self) -> &'static str {
        "m0031_rollups"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0031Rollups {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("traffic_rollup")
                    .if_not_exists()
                    .col(uuid("route_id"))
                    .col(string("bucket_type"))
                    .col(timestamp_with_time_zone("bucket_start"))
                    .primary_key(
                        Index::create()
                            .name("pk_traffic_rollup")
                            .table("traffic_rollup")
                            .col(Alias::new("route_id"))
                            .col(Alias::new("bucket_type"))
                            .col(Alias::new("bucket_start")),
                    )
                    .col(big_integer("raw_in_bytes"))
                    .col(big_integer("raw_out_bytes"))
                    .col(big_integer("wire_bytes"))
                    .col(big_integer("billed_bytes"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_traffic_rollup_route_id")
                            .from("traffic_rollup", Alias::new("route_id"))
                            .to("route", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("node_traffic_rollup")
                    .if_not_exists()
                    .col(uuid("node_id"))
                    .col(string("bucket_type"))
                    .col(timestamp_with_time_zone("bucket_start"))
                    .primary_key(
                        Index::create()
                            .name("pk_node_traffic_rollup")
                            .table("node_traffic_rollup")
                            .col(Alias::new("node_id"))
                            .col(Alias::new("bucket_type"))
                            .col(Alias::new("bucket_start")),
                    )
                    .col(big_integer("nic_rx_bytes"))
                    .col(big_integer("nic_tx_bytes"))
                    .col(big_integer("counted_quota_bytes"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_node_traffic_rollup_node_id")
                            .from("node_traffic_rollup", Alias::new("node_id"))
                            .to("node", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        create_interface_rollups(manager).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table("node_interface_rollup")
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table("node_traffic_rollup")
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(Table::drop().table("traffic_rollup").if_exists().to_owned())
            .await?;
        Ok(())
    }
}

async fn create_interface_rollups(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    // OS counters have no billing or workspace semantics. Keep them
    // separate even when the node has no forwarding rules at all.
    manager
        .create_table(
            Table::create()
                .table("node_interface_rollup")
                .if_not_exists()
                .col(uuid("node_id"))
                .col(string("bucket_type"))
                .col(timestamp_with_time_zone("bucket_start"))
                .primary_key(
                    Index::create()
                        .name("pk_node_interface_rollup")
                        .table("node_interface_rollup")
                        .col(Alias::new("node_id"))
                        .col(Alias::new("bucket_type"))
                        .col(Alias::new("bucket_start")),
                )
                .col(big_integer("rx_bytes"))
                .col(big_integer("tx_bytes"))
                .col(big_integer("observed_seconds"))
                .col(big_integer("first_sample"))
                .col(big_integer("last_sample"))
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_node_interface_rollup_node_id")
                        .from("node_interface_rollup", Alias::new("node_id"))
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
                .if_not_exists()
                .name("idx_node_interface_retention")
                .table("node_interface_rollup")
                .col(Alias::new("bucket_type"))
                .col(Alias::new("bucket_start"))
                .to_owned(),
        )
        .await?;
    Ok(())
}
