//! `quota_grant` table entity (migration `m0002_quota`).

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "quota_grant")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub policy_id: Uuid,
    pub total_bytes: i64,
    pub used_bytes: i64,
    pub reset_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub read_only: bool,
    pub external_ref: Option<String>,
    pub metadata: Option<Value>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::workspace::Entity",
        from = "Column::WorkspaceId",
        to = "super::workspace::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Workspace,
    #[sea_orm(
        belongs_to = "super::quota_policy::Entity",
        from = "Column::PolicyId",
        to = "super::quota_policy::Column::Id",
        on_update = "Cascade",
        on_delete = "Restrict"
    )]
    QuotaPolicy,
}

related!(workspace, Workspace);
related!(quota_policy, QuotaPolicy);

impl ActiveModelBehavior for ActiveModel {}
