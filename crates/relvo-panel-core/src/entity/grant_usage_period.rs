//! Closed grant usage intervals. The live counter stays on the parent.
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "grant_usage_period")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub grant_id: Uuid,
    /// First whole sampling second of the following period.
    #[sea_orm(primary_key, auto_increment = false)]
    pub end_unix: i64,
    pub total_bytes: i64,
    pub used_bytes: i64,
    /// Expiry and allocation priority as they stood at the close of this
    /// interval. A later change to the live grant must not rewrite them.
    pub expires_at: Option<DateTimeUtc>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::quota_grant::Entity",
        from = "Column::GrantId",
        to = "super::quota_grant::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Owner,
}

related!(quota_grant, Owner);
impl ActiveModelBehavior for ActiveModel {}
