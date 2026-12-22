//! Preserve only billing ownership and short-lived audit rows after route deletion.
//! Live traffic tables and their cascading foreign keys remain unchanged.
use relvo_schema::integer;
use sea_orm::Statement;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    big_integer, json_binary, string, string_null, timestamp_with_time_zone, uuid,
};

pub(super) struct M0048RetiredBilling;

impl MigrationName for M0048RetiredBilling {
    fn name(&self) -> &'static str {
        "m0048_retired_billing"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0048RetiredBilling {
    fn use_transaction(&self) -> Option<bool> {
        Some(true)
    }

    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("retired_route")
                    .col(uuid("route_id").primary_key())
                    .col(uuid("workspace_id"))
                    .col(timestamp_with_time_zone("retired_at"))
                    .col(string("billing_direction"))
                    .col(integer("applied_multiplier_bps"))
                    .col(integer("applied_overhead_bps"))
                    .col(json_binary("reporters"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_retired_route_workspace")
                            .from("retired_route", Alias::new("workspace_id"))
                            .to("workspace", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        let batch_key = || (Alias::new("node_id"), Alias::new("seq_id"));
        manager
            .create_table(
                super::m0030_traffic::delta_table(
                    "late_traffic_delta",
                    "pk_late_traffic_delta",
                    "ck_late_traffic_delta_rates",
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_late_traffic_delta_route")
                        .from("late_traffic_delta", Alias::new("route_id"))
                        .to("retired_route", Alias::new("route_id"))
                        .on_update(ForeignKeyAction::Cascade)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_late_traffic_delta_batch")
                        .from("late_traffic_delta", batch_key())
                        .to("traffic_batch", batch_key())
                        .on_update(ForeignKeyAction::Cascade)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
            )
            .await?;
        create_retired_legs(manager).await?;
        create_rate_snapshots(manager).await?;
        for (name, table, column) in [
            ("ix_route_rate_owner", "route_rate_snapshot", "workspace_id"),
            ("ix_retired_leg_replaced", "retired_leg", "replaced_at"),
            ("ix_retired_leg_workspace", "retired_leg", "workspace_id"),
            ("ix_retired_leg_node", "retired_leg", "node_id"),
            ("ix_retired_route_retired_at", "retired_route", "retired_at"),
            (
                "ix_retired_route_workspace",
                "retired_route",
                "workspace_id",
            ),
            (
                "ix_late_traffic_delta_route",
                "late_traffic_delta",
                "route_id",
            ),
        ] {
            manager
                .create_index(
                    Index::create()
                        .name(name)
                        .table(table)
                        .col(Alias::new(column))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        if db
            .query_one_raw(Statement::from_string(
                manager.get_database_backend(),
                "SELECT 1 FROM retired_route UNION ALL SELECT 1 FROM late_traffic_delta \
                 UNION ALL SELECT 1 FROM retired_leg UNION ALL SELECT 1 FROM route_rate_snapshot LIMIT 1",
            ))
            .await?
            .is_some()
        {
            return Err(DbErr::Migration(
                "retired billing records must age out before downgrade".into(),
            ));
        }
        for table in [
            "late_traffic_delta",
            "retired_route",
            "retired_leg",
            "route_rate_snapshot",
        ] {
            manager
                .drop_table(Table::drop().table(table).to_owned())
                .await?;
        }
        Ok(())
    }
}

async fn create_retired_legs(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table("retired_leg")
                .col(uuid("route_id"))
                .col(uuid("node_id"))
                .col(string("leg_role"))
                .col(uuid("workspace_id"))
                .col(sea_orm_migration::schema::uuid_null("group_id"))
                .col(sea_orm_migration::schema::json_binary_null(
                    "previous_groups",
                ))
                .col(timestamp_with_time_zone("replaced_at"))
                .primary_key(
                    Index::create()
                        .name("pk_retired_leg")
                        .table("retired_leg")
                        .col(Alias::new("route_id"))
                        .col(Alias::new("node_id"))
                        .col(Alias::new("leg_role")),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_retired_leg_workspace")
                        .from("retired_leg", Alias::new("workspace_id"))
                        .to("workspace", Alias::new("id"))
                        .on_update(ForeignKeyAction::Cascade)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_retired_leg_node")
                        .from("retired_leg", Alias::new("node_id"))
                        .to("node", Alias::new("id"))
                        .on_update(ForeignKeyAction::Cascade)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await
}

async fn create_rate_snapshots(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table("route_rate_snapshot")
                .col(uuid("route_id"))
                .col(big_integer("effective_from"))
                .col(big_integer("rate_from"))
                .col(string_null("external_ref"))
                .col(uuid("workspace_id"))
                .col(string("billing_direction"))
                .col(integer("applied_multiplier_bps"))
                .col(integer("applied_overhead_bps"))
                .primary_key(
                    Index::create()
                        .name("pk_route_rate_snapshot")
                        .table("route_rate_snapshot")
                        .col(Alias::new("route_id"))
                        .col(Alias::new("effective_from")),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_route_rate_owner")
                        .from("route_rate_snapshot", Alias::new("workspace_id"))
                        .to("workspace", Alias::new("id"))
                        .on_update(ForeignKeyAction::Cascade)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await
}
