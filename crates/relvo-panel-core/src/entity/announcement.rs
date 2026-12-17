//! `announcement` table entity (migration `m0041_ops`).
//!
//! A nullable `workspace_id` controls visibility (`NULL` = global, visible
//! across tenants). Each announcement has
//! a severity string (`info|warning|critical`), a `pinned` flag, and a
//! `[publish_at, expires_at)` visibility window. `created_by` is the
//! admin user id stamped server-side at create time.

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "announcement")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub workspace_id: Option<Uuid>,
    pub title: String,
    pub body: String,
    pub severity: String,
    pub pinned: bool,
    pub publish_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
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
        belongs_to = "super::user::Entity",
        from = "Column::CreatedBy",
        to = "super::user::Column::Id",
        on_update = "Cascade",
        on_delete = "SetNull"
    )]
    Creator,
}

related!(workspace, Workspace);
related!(user, Creator);

impl ActiveModelBehavior for ActiveModel {}
