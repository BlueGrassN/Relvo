//! `m0030_traffic` — blueprint §5 `TRAFFIC_BATCH` / `TRAFFIC_DELTA`
//! (composite PKs are the ingest idempotency keys; `TRAFFIC_DELTA` carries
//! `leg_role` and `wire_rx`/`wire_tx`, and a composite FK
//! `(node_id, seq_id)` to its batch).

use relvo_schema::integer_null;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    big_integer, binary, json_null, string, timestamp_with_time_zone,
    timestamp_with_time_zone_null, uuid,
};

pub struct M0030Traffic;

impl MigrationName for M0030Traffic {
    fn name(&self) -> &'static str {
        "m0030_traffic"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0030Traffic {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("traffic_batch")
                    .if_not_exists()
                    .col(uuid("node_id"))
                    .col(big_integer("seq_id"))
                    .primary_key(
                        Index::create()
                            .name("pk_traffic_batch")
                            .table("traffic_batch")
                            .col(Alias::new("node_id"))
                            .col(Alias::new("seq_id")),
                    )
                    .col(timestamp_with_time_zone("reported_at"))
                    .col(binary("period_receipt_v1"))
                    .col(json_null("quarantined_items"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_traffic_batch_node_id")
                            .from("traffic_batch", Alias::new("node_id"))
                            .to("node", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                delta_table(
                    "traffic_delta",
                    "pk_traffic_delta",
                    "ck_traffic_delta_rates",
                )
                .if_not_exists()
                // Both batch-key columns are required. The batch's node
                // FK already enforces ownership and cascades changes to
                // these rows, including when the node is deleted.
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_traffic_delta_route_id")
                        .from("traffic_delta", Alias::new("route_id"))
                        .to("route", Alias::new("id"))
                        .on_update(ForeignKeyAction::Cascade)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_traffic_delta_batch")
                        .from(
                            "traffic_delta",
                            (Alias::new("node_id"), Alias::new("seq_id")),
                        )
                        .to(
                            "traffic_batch",
                            (Alias::new("node_id"), Alias::new("seq_id")),
                        )
                        .on_update(ForeignKeyAction::Cascade)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_traffic_delta_route_id")
                    .table("traffic_delta")
                    .col(Alias::new("route_id"))
                    .to_owned(),
            )
            .await?;

        create_receipt_gaps(manager).await?;
        create_receipt_segments(manager).await?;
        create_usage_periods(manager).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager
            .get_connection()
            .query_one_raw(sea_orm::Statement::from_string(
                manager.get_database_backend(),
                "SELECT 1 FROM traffic_batch UNION ALL SELECT 1 FROM traffic_receipt_segment UNION ALL SELECT 1 FROM traffic_receipt_gap UNION ALL SELECT 1 FROM route_usage_period UNION ALL SELECT 1 FROM grant_usage_period LIMIT 1",
            ))
            .await?
            .is_some()
        {
            return Err(DbErr::Migration(
                "billing receipts are forward-only once recorded".into(),
            ));
        }
        for table in [
            "grant_usage_period",
            "route_usage_period",
            "traffic_receipt_segment",
            "traffic_receipt_gap",
        ] {
            manager
                .drop_table(Table::drop().table(table).if_exists().to_owned())
                .await?;
        }
        manager
            .drop_table(Table::drop().table("traffic_delta").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("traffic_batch").if_exists().to_owned())
            .await?;
        Ok(())
    }
}

// The live and retired tables share the same receipt key and exact
// accounting fields. Only their route references differ. Spell out the
// predicate groups as rendered by PostgreSQL for cross-database checks.
pub(super) fn delta_table(
    table: &'static str,
    primary: &'static str,
    constraint: &'static str,
) -> sea_orm::sea_query::TableCreateStatement {
    Table::create()
        .table(table)
        .col(uuid("node_id"))
        .col(big_integer("seq_id"))
        .col(uuid("route_id"))
        .col(string("leg_role"))
        .primary_key(
            Index::create()
                .name(primary)
                .table(table)
                .col(Alias::new("node_id"))
                .col(Alias::new("seq_id"))
                .col(Alias::new("route_id"))
                .col(Alias::new("leg_role")),
        )
        .col(big_integer("raw_in_bytes"))
        .col(big_integer("raw_out_bytes"))
        .col(big_integer("wire_rx_bytes"))
        .col(big_integer("wire_tx_bytes"))
        .col(big_integer("diag_bytes"))
        .col(integer_null("applied_multiplier_bps"))
        .col(integer_null("applied_overhead_bps"))
        .col(sea_orm_migration::schema::json_binary_null("rate_segments"))
        .col(big_integer("billed_bytes"))
        .check(Check::named(
            constraint,
            Expr::cust("((rate_segments IS NULL) AND (applied_multiplier_bps IS NOT NULL) AND (applied_overhead_bps IS NOT NULL))
             OR ((rate_segments IS NOT NULL) AND (applied_multiplier_bps IS NULL) AND (applied_overhead_bps IS NULL))"),
        ))
        .to_owned()
}

async fn create_receipt_gaps(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table("traffic_receipt_gap")
                .col(uuid("node_id"))
                .col(big_integer("first_seq_id"))
                .col(big_integer("last_seq_id"))
                .primary_key(
                    Index::create()
                        .col(Alias::new("node_id"))
                        .col(Alias::new("first_seq_id")),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_traffic_receipt_gap_node_id")
                        .from("traffic_receipt_gap", Alias::new("node_id"))
                        .to("node", Alias::new("id"))
                        .on_update(ForeignKeyAction::Cascade)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await
}

async fn create_receipt_segments(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table("traffic_receipt_segment")
                .col(uuid("node_id"))
                .col(big_integer("first_seq_id"))
                .col(big_integer("last_seq_id"))
                .col(binary("receipts"))
                .col(timestamp_with_time_zone("received_at"))
                .primary_key(
                    Index::create()
                        .col(Alias::new("node_id"))
                        .col(Alias::new("first_seq_id")),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_traffic_receipt_segment_node_id")
                        .from("traffic_receipt_segment", Alias::new("node_id"))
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
                .name("ix_traffic_receipt_segment_received")
                .table("traffic_receipt_segment")
                .col(Alias::new("received_at"))
                .to_owned(),
        )
        .await
}

async fn create_usage_periods(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    for (name, parent, owner) in [
        ("route_usage_period", "route", "route_id"),
        ("grant_usage_period", "quota_grant", "grant_id"),
    ] {
        let mut table = Table::create();
        table
            .table(name)
            .col(uuid(owner))
            .col(big_integer("end_unix"))
            .col(big_integer("used_bytes"))
            .primary_key(
                Index::create()
                    .col(Alias::new(owner))
                    .col(Alias::new("end_unix")),
            )
            .foreign_key(
                ForeignKey::create()
                    .name(format!("fk_{name}_owner"))
                    .from(name, Alias::new(owner))
                    .to(parent, Alias::new("id"))
                    .on_update(ForeignKeyAction::Cascade)
                    .on_delete(ForeignKeyAction::Cascade),
            );
        if parent == "quota_grant" {
            table
                .col(big_integer("total_bytes"))
                .col(timestamp_with_time_zone_null("expires_at"));
        }
        manager.create_table(table).await?;
    }
    Ok(())
}
