//! Persist the configured private control address separately from Web settings.
use relvo_schema::integer;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{string, text};

pub(super) struct M0049AgentControl;

impl MigrationName for M0049AgentControl {
    fn name(&self) -> &'static str {
        "m0049_agent_control"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for M0049AgentControl {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("agent_control")
                    .col(integer("id").primary_key().take())
                    .col(string("host"))
                    .col(integer("port"))
                    .col(text("alternates").default(Expr::val("[]")).take())
                    .check(Check::named(
                        "ck_agent_control_singleton",
                        Expr::col(Alias::new("id")).eq(1_i32),
                    ))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table("agent_control").to_owned())
            .await
    }
}
