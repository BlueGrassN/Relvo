//! `workspace` table entity (migration `m0001_workspace_user`).

use sea_orm::entity::prelude::*;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "workspace")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub status: String,
    #[sea_orm(unique)]
    pub external_ref: Option<String>,
    pub metadata: Option<Value>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::workspace_member::Entity")]
    WorkspaceMember,
    #[sea_orm(has_many = "super::route::Entity")]
    Route,
    #[sea_orm(has_many = "super::quota_grant::Entity")]
    QuotaGrant,
}

related!(workspace_member, WorkspaceMember);
related!(route, Route);
related!(quota_grant, QuotaGrant);

impl ActiveModelBehavior for ActiveModel {}
