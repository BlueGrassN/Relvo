//! `traffic_rollup` table entity (migration `m0031_rollups`).
//! Composite PK `(route_id, bucket_type, bucket_start)`.

use chrono::DateTime;
use chrono::Utc;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "traffic_rollup")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub route_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub bucket_type: String,
    #[sea_orm(primary_key, auto_increment = false)]
    pub bucket_start: DateTime<Utc>,
    pub raw_in_bytes: i64,
    pub raw_out_bytes: i64,
    pub wire_bytes: i64,
    pub billed_bytes: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::route::Entity",
        from = "Column::RouteId",
        to = "super::route::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Route,
}

related!(route, Route);

impl ActiveModelBehavior for ActiveModel {}
