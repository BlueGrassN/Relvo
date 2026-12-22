//! Read all current month balances for a microbatch together. The billing
//! transaction already owns the corresponding node locks. A delayed sample
//! outside the current local billing month must never cause a new crossing.
use super::{meta::NodeMeta, settlement::NodeUsage};
use crate::{
    entity::node_traffic_rollup as rollup,
    error::ApiError,
    services::rollup::{NodeRollupAgg, buckets::billing_period_bounds},
};
use chrono::{DateTime, Utc};
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

struct Window {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    added: i128,
    total: i64,
    counted: i128,
}

pub(super) async fn current_usage(
    tx: &DatabaseTransaction,
    metadata: &HashMap<Uuid, NodeMeta>,
    reporters: &HashSet<Uuid>,
    deltas: &[NodeRollupAgg],
    at: DateTime<Utc>,
) -> Result<Vec<NodeUsage>, ApiError> {
    use rollup::Column as C;
    let mut windows = HashMap::new();
    for id in reporters {
        if let Some(m) = metadata.get(id)
            && let Some(total) = m.monthly_limit
        {
            let (start, end) = billing_period_bounds(m.tz, m.reset_day, at)?;
            windows.insert(
                *id,
                Window {
                    start,
                    end,
                    added: 0,
                    total,
                    counted: 0,
                },
            );
        }
    }
    for agg in deltas {
        if agg.bucket_type == "day"
            && let Some(w) = windows.get_mut(&agg.node_id)
            && (w.start..w.end).contains(&agg.bucket_start)
        {
            w.added += i128::from(agg.counted_quota_bytes);
        }
    }
    let ids = windows.keys().copied().collect::<Vec<_>>();
    for chunk in ids.chunks(400) {
        let (start, end) = chunk.iter().fold((at, at), |(lo, hi), id| {
            let w = &windows[id];
            (lo.min(w.start), hi.max(w.end))
        });
        let rows = rollup::Entity::find()
            .select_only()
            .columns([C::NodeId, C::BucketStart, C::CountedQuotaBytes])
            .filter(C::NodeId.is_in(chunk.iter().copied()))
            .filter(C::BucketType.eq("day"))
            .filter(C::BucketStart.gte(start))
            .filter(C::BucketStart.lt(end))
            .into_tuple::<(Uuid, DateTime<Utc>, i64)>()
            .all(tx)
            .await?;
        for (id, bucket, amount) in rows {
            if let Some(w) = windows.get_mut(&id)
                && (w.start..w.end).contains(&bucket)
            {
                w.counted += i128::from(amount);
            }
        }
    }
    Ok(windows
        .into_iter()
        .map(|(node_id, w)| NodeUsage {
            node_id,
            total_bytes: w.total,
            before_bytes: w.counted - w.added,
            after_bytes: w.counted,
        })
        .collect())
}
