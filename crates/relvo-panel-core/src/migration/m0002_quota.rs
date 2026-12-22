//! `m0002_quota` — blueprint §5 `QUOTA_POLICY` / `QUOTA_GRANT`.

use relvo_schema::integer;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{
    big_integer, boolean, json, json_null, pk_uuid, string, string_null,
    timestamp_with_time_zone_null, uuid,
};

pub struct M0002Quota;

impl MigrationName for M0002Quota {
    fn name(&self) -> &'static str {
        "m0002_quota"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0002Quota {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("quota_policy")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(string("name"))
                    .col(big_integer("traffic_limit_bytes"))
                    .col(integer("max_rules"))
                    .col(integer("max_ports"))
                    .col(json("allowed_ingress_group_ids"))
                    .col(json("allowed_egress_group_ids"))
                    .col(boolean("allow_direct"))
                    .col(boolean("allow_udp"))
                    .col(string("reset_cycle"))
                    .col(string("cutoff_mode"))
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table("quota_grant")
                    .if_not_exists()
                    .col(pk_uuid("id"))
                    .col(uuid("workspace_id"))
                    .col(uuid("policy_id"))
                    .col(big_integer("total_bytes"))
                    .col(big_integer("used_bytes").default(Expr::val(0_i64)).take())
                    .col(timestamp_with_time_zone_null("reset_at"))
                    .col(timestamp_with_time_zone_null("expires_at"))
                    .col(boolean("read_only").default(Expr::val(false)).take())
                    .col(string_null("external_ref"))
                    .col(json_null("metadata"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_quota_grant_workspace_id")
                            .from("quota_grant", Alias::new("workspace_id"))
                            .to("workspace", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_quota_grant_policy_id")
                            .from("quota_grant", Alias::new("policy_id"))
                            .to("quota_policy", Alias::new("id"))
                            .on_update(ForeignKeyAction::Cascade)
                            .on_delete(ForeignKeyAction::Restrict),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_quota_grant_workspace_id")
                    .table("quota_grant")
                    .col(Alias::new("workspace_id"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("uq_quota_grant_workspace_ref")
                    .table("quota_grant")
                    .col(Alias::new("workspace_id"))
                    .col(Alias::new("external_ref"))
                    .unique()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("ix_quota_grant_policy_id")
                    .table("quota_grant")
                    .col(Alias::new("policy_id"))
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("quota_grant").if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table("quota_policy").if_exists().to_owned())
            .await?;
        Ok(())
    }
}
