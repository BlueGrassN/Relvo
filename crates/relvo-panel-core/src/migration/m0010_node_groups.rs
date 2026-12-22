//! `m0010_node_groups` — blueprint §5 `NODE_GROUP` / `NODE`
//! (万分比 `*_bps` fixed-point integers, `NODE.billing_timezone`,
//! `nic_tx_only`/`nic_max_rx_tx`/`nic_bidir_rx_plus_tx` direction,
//! `min_retained_seq_id` prune watermark).

use relvo_schema::{integer, integer_null};
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    big_integer, big_integer_null, boolean, json, json_null, pk_uuid, string, string_null,
    timestamp_with_time_zone_null, uuid, uuid_null,
};

pub struct M0010NodeGroups;

impl MigrationName for M0010NodeGroups {
    fn name(&self) -> &'static str {
        "m0010_node_groups"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0010NodeGroups {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("node_group")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string("name"))
                    .col(string("role"))
                    .col(json_null("public_addrs"))
                    .col(string("billing_direction"))
                    .col(string("multiplier_mode"))
                    .col(
                        integer("multiplier_bps")
                            .default(Expr::val(10_000_i32))
                            .take(),
                    )
                    .col(
                        integer("overhead_factor_bps")
                            .default(Expr::val(10_000_i32))
                            .take(),
                    )
                    .col(boolean("allow_private_targets"))
                    .col(json_null("source_policy"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("node")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string("origin"))
                    .col(uuid_null("peer_grant_id"))
                    .col(string("name"))
                    .col(string("status"))
                    .col(string("port_pool_spec"))
                    .col(string("reserved_ports"))
                    .col(json_null("nat_port_map"))
                    .col(json("listen_ips"))
                    .col(json("public_addrs"))
                    .col(json("tunnel_endpoint"))
                    .col(string("ed25519_pubkey"))
                    .col(big_integer_null("monthly_traffic_limit_bytes"))
                    .col(integer("billing_reset_day"))
                    .col(string("billing_timezone").default(Expr::val("UTC")).take())
                    .col(string("node_billing_direction"))
                    .col(string("over_limit_action"))
                    .col(string_null("provider"))
                    .col(timestamp_with_time_zone_null("expires_at"))
                    .col(integer_null("max_offline_secs"))
                    .col(
                        big_integer("min_retained_seq_id")
                            .default(Expr::val(0_i64))
                            .take(),
                    )
                    .col(
                        big_integer("config_version")
                            .default(Expr::val(0_i64))
                            .take(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("node_user_rate")
                    .col(uuid("node_id"))
                    .col(uuid("user_id"))
                    .col(big_integer("upload_bps"))
                    .col(big_integer("download_bps"))
                    .primary_key(
                        Index::create()
                            .name("pk_node_user_rate")
                            .table("node_user_rate")
                            .col(Alias::new("node_id"))
                            .col(Alias::new("user_id")),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_user_rate_node")
                            .from("node_user_rate", Alias::new("node_id"))
                            .to("node", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_user_rate_user")
                            .from("node_user_rate", Alias::new("user_id"))
                            .to("user", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("node_user_rate").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("node").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("node_group").if_exists().to_owned())
            .await?;
        Ok(())
    }
}
