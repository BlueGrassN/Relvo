//! `system_meta` singleton entity holding the system `cluster_epoch`
//! metadata (migration `m0001_workspace_user`).
//! The database enforces the singleton via `CHECK (id = 1)`
//! (`ck_system_meta_singleton`).

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "system_meta")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: i32,
    pub cluster_epoch: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
