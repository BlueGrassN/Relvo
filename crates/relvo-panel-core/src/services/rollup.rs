//! Traffic rollup service: bucketed aggregates derived
//! at ingest time (never recomputed from `TRAFFIC_DELTA`, which
//! TTL-prunes at 7 days while hour/day rollups live on), read queries
//! for `routes/traffic.rs`, and the tiered TTL cleanup.
//!
//! Splits: `buckets` (pure bucket math), `store` (chunked multi-row
//! additive upserts), `prune` (TTL cleanup).

pub mod buckets;
pub(crate) mod interfaces;
pub mod prune;
pub mod store;

pub use buckets::{
    billing_period_bounds, bucket_type_str, local_bucket_start, local_midnight_utc,
    parse_bucket_type, utc_bucket_start,
};
pub use prune::TtlCleanupReport;
pub use store::{NodeRollupAgg, RouteRollupAgg};

use chrono::DateTime;
use chrono::Utc;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder};
use uuid::Uuid;

use crate::dto::billing::{NodeTrafficRollupResponse, TrafficRollupQuery, TrafficRollupResponse};
use crate::dto::enums::BucketType;
use crate::entity::{node, node_traffic_rollup, traffic_rollup};
use crate::error::ApiError;

#[derive(Debug, Clone)]
pub struct RollupService {
    db: DatabaseConnection,
}

impl RollupService {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// Tiered TTL cleanup as of `now` (see `prune`). Callable by the
    /// binary's periodic scheduler; no timer is started here.
    pub async fn run_ttl_cleanup(&self, now: DateTime<Utc>) -> Result<TtlCleanupReport, ApiError> {
        prune::run_ttl_cleanup(&self.db, now)
            .await
            .map_err(ApiError::from)
    }

    /// Route rollups for one route, optionally bounded by
    /// `bucket_type` and inclusive `from`/`to` bucket-start bounds.
    pub async fn route_rollups(
        &self,
        route_id: Uuid,
        query: &TrafficRollupQuery,
    ) -> Result<Vec<TrafficRollupResponse>, ApiError> {
        let mut select =
            traffic_rollup::Entity::find().filter(traffic_rollup::Column::RouteId.eq(route_id));
        if let Some(bucket) = query.bucket_type {
            select = select.filter(traffic_rollup::Column::BucketType.eq(bucket_type_str(bucket)));
        }
        if let Some(from) = query.from {
            select = select.filter(traffic_rollup::Column::BucketStart.gte(from));
        }
        if let Some(to) = query.to {
            select = select.filter(traffic_rollup::Column::BucketStart.lte(to));
        }
        let window = prune::RollupWindow::at(Utc::now());
        let rows = select
            .order_by_asc(traffic_rollup::Column::BucketStart)
            .order_by_asc(traffic_rollup::Column::BucketType)
            .all(&self.db)
            .await
            .map_err(ApiError::from)?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                parse_bucket_type(&row.bucket_type)
                    .filter(|kind| window.keeps(*kind, row.bucket_start))
                    .map(|bucket| TrafficRollupResponse {
                        route_id: row.route_id,
                        bucket_type: bucket,
                        bucket_start: row.bucket_start,
                        raw_in_bytes: row.raw_in_bytes,
                        raw_out_bytes: row.raw_out_bytes,
                        wire_bytes: row.wire_bytes,
                        billed_bytes: row.billed_bytes,
                    })
            })
            .collect())
    }

    /// Whether a route row exists (for 404 handling in routes).
    pub async fn route_exists(&self, route_id: Uuid) -> Result<bool, ApiError> {
        Ok(crate::entity::route::Entity::find_by_id(route_id)
            .one(&self.db)
            .await
            .map_err(ApiError::from)?
            .is_some())
    }

    /// Owning workspace of a route (`None` when the route is absent);
    /// used as the `owner_id` for `Billing/Read` authorization.
    pub async fn route_workspace_id(&self, route_id: Uuid) -> Result<Option<Uuid>, ApiError> {
        Ok(crate::entity::route::Entity::find_by_id(route_id)
            .one(&self.db)
            .await
            .map_err(ApiError::from)?
            .map(|row| row.workspace_id))
    }

    /// Per-minute, hourly and daily transfer totals for one node.
    pub async fn node_rollups(
        &self,
        node_id: Uuid,
        query: &TrafficRollupQuery,
    ) -> Result<Vec<NodeTrafficRollupResponse>, ApiError> {
        let mut select = node_traffic_rollup::Entity::find()
            .filter(node_traffic_rollup::Column::NodeId.eq(node_id));
        if let Some(bucket) = query.bucket_type {
            select =
                select.filter(node_traffic_rollup::Column::BucketType.eq(bucket_type_str(bucket)));
        }
        if let Some(from) = query.from {
            select = select.filter(node_traffic_rollup::Column::BucketStart.gte(from));
        }
        if let Some(to) = query.to {
            select = select.filter(node_traffic_rollup::Column::BucketStart.lte(to));
        }
        let window = prune::RollupWindow::at(Utc::now());
        let rows = select
            .order_by_asc(node_traffic_rollup::Column::BucketStart)
            .order_by_asc(node_traffic_rollup::Column::BucketType)
            .all(&self.db)
            .await
            .map_err(ApiError::from)?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                parse_bucket_type(&row.bucket_type)
                    .filter(|kind| window.keeps(*kind, row.bucket_start))
                    .map(|bucket| NodeTrafficRollupResponse {
                        node_id: row.node_id,
                        bucket_type: bucket,
                        bucket_start: row.bucket_start,
                        nic_rx_bytes: row.nic_rx_bytes,
                        nic_tx_bytes: row.nic_tx_bytes,
                        counted_quota_bytes: row.counted_quota_bytes,
                    })
            })
            .collect())
    }

    /// Whether a node row exists (for 404 handling in routes).
    pub async fn node_exists(&self, node_id: Uuid) -> Result<bool, ApiError> {
        Ok(node::Entity::find_by_id(node_id)
            .one(&self.db)
            .await
            .map_err(ApiError::from)?
            .is_some())
    }
}

/// Bucket-type string for a DTO enum (re-exported convenience).
#[must_use]
pub fn bucket_str(bucket: BucketType) -> &'static str {
    bucket_type_str(bucket)
}
