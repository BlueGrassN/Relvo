//! `m0020_routes` — blueprint §5 `ROUTE` (static multi-hop `hops_json` /
//! `via_endpoint`, `guard_policy_json` incl. `trusted_proxies`, and the
//! optional Pro columns).
//! `external_ref` is unique per workspace: composite unique index
//! `(workspace_id, external_ref)`.

use relvo_schema::{integer, integer_null};
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    big_integer, big_integer_null, json, json_null, pk_uuid, string, string_null,
    timestamp_with_time_zone_null, uuid, uuid_null,
};

pub struct M0020Routes;

impl MigrationName for M0020Routes {
    fn name(&self) -> &'static str {
        "m0020_routes"
    }
}

async fn create_route_indexes(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_index(
            Index::create()
                .name("uq_route_workspace_external_ref")
                .table("route")
                .col(Alias::new("workspace_id"))
                .col(Alias::new("external_ref"))
                .unique()
                .to_owned(),
        )
        .await?;
    manager
        .create_index(
            Index::create()
                .name("ix_route_ingress_group_id")
                .table("route")
                .col(Alias::new("ingress_group_id"))
                .to_owned(),
        )
        .await?;
    manager
        .create_index(
            Index::create()
                .name("ix_route_pinned_ingress_node_id")
                .table("route")
                .col(Alias::new("pinned_ingress_node_id"))
                .to_owned(),
        )
        .await?;
    Ok(())
}

#[async_trait::async_trait]
impl MigrationTrait for M0020Routes {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("route")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(uuid("workspace_id"))
                    .col(uuid("ingress_group_id"))
                    .col(uuid_null("pinned_ingress_node_id"))
                    .col(string_null("external_ref"))
                    .col(json_null("metadata"))
                    .col(string("remark"))
                    .col(json("tags"))
                    .col(integer("sort_order").default(Expr::val(0_i32)).take())
                    .col(string("lifecycle_state"))
                    .col(string("protocol"))
                    .col(string("matcher_type"))
                    .col(string("matcher_value"))
                    .col(string("port_map_mode"))
                    .col(string("direction"))
                    .col(json("hops_json"))
                    .col(json("target_pool_json"))
                    .col(string("dns_policy"))
                    .col(string_null("listen_ip_override"))
                    .col(string_null("egress_bind_ip_override"))
                    .col(integer_null("tcp_idle_timeout_secs"))
                    .col(integer_null("udp_idle_timeout_secs"))
                    .col(string("inbound_proxy_protocol"))
                    .col(string("outbound_proxy_protocol"))
                    .col(json("guard_policy_json"))
                    .col(integer_null("multiplier_override_bps"))
                    .col(big_integer_null("traffic_limit_bytes"))
                    .col(
                        big_integer("traffic_used_bytes")
                            .default(Expr::val(0_i64))
                            .take(),
                    )
                    .col(string("traffic_reset_cycle"))
                    .col(timestamp_with_time_zone_null("traffic_reset_at"))
                    .col(integer_null("traffic_alert_pct"))
                    .col(big_integer_null("bandwidth_up_bps"))
                    .col(big_integer_null("bandwidth_down_bps"))
                    .col(string_null("cutoff_mode_override"))
                    .col(integer_null("max_concurrent_conns_override"))
                    .col(integer_null("max_concurrent_per_ip_override"))
                    .col(timestamp_with_time_zone_null("expires_at"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_route_workspace_id")
                            .from("route", Alias::new("workspace_id"))
                            .to("workspace", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_route_ingress_group_id")
                            .from("route", Alias::new("ingress_group_id"))
                            .to("node_group", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Restrict),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_route_pinned_ingress_node_id")
                            .from("route", Alias::new("pinned_ingress_node_id"))
                            .to("node", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::SetNull),
                    )
                    .to_owned(),
            )
            .await?;
        create_route_indexes(manager).await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("route").if_exists().to_owned())
            .await?;
        Ok(())
    }
}
