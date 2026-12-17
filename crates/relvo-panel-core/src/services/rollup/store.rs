//! Additive multi-row rollup upserts (single statement per chunk).
//!
//! Rows are pre-aggregated by the caller (one row per bucket key), so
//! each chunk is a single `INSERT ... ON CONFLICT DO UPDATE SET
//! col = col + excluded.col` with bound parameters only. Chunk size
//! is capped at 500 rows per statement.

use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, DbBackend, DbErr, Statement, Value};
use uuid::Uuid;

pub const MAX_ROWS_PER_STMT: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRollupAgg {
    pub route_id: Uuid,
    pub bucket_type: String,
    pub bucket_start: DateTime<Utc>,
    pub raw_in_bytes: i64,
    pub raw_out_bytes: i64,
    pub wire_bytes: i64,
    pub billed_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRollupAgg {
    pub node_id: Uuid,
    pub bucket_type: String,
    pub bucket_start: DateTime<Utc>,
    pub nic_rx_bytes: i64,
    pub nic_tx_bytes: i64,
    pub counted_quota_bytes: i64,
}

fn placeholders(backend: DbBackend, rows: usize, cols: usize) -> String {
    if backend == DbBackend::Postgres {
        // Raw Statements preserve SQL verbatim. PostgreSQL parameters must
        // be numbered across (not within) tuples in the flat value vector.
        return (0..rows)
            .map(|row| {
                let args = (1..=cols)
                    .map(|col| format!("${}", row * cols + col))
                    .collect::<Vec<_>>();
                format!("({})", args.join(","))
            })
            .collect::<Vec<_>>()
            .join(",");
    }
    let tuple = format!("({})", vec!["?"; cols].join(","));
    vec![tuple; rows].join(",")
}

pub async fn upsert_route_rollups<C: ConnectionTrait>(
    db: &C,
    aggs: &[RouteRollupAgg],
) -> Result<(), DbErr> {
    for chunk in aggs.chunks(MAX_ROWS_PER_STMT) {
        if chunk.is_empty() {
            continue;
        }
        let sql = format!(
            "INSERT INTO traffic_rollup \
             (route_id, bucket_type, bucket_start, raw_in_bytes, raw_out_bytes, wire_bytes, billed_bytes) \
             VALUES {} \
             ON CONFLICT(route_id, bucket_type, bucket_start) DO UPDATE SET \
             raw_in_bytes = traffic_rollup.raw_in_bytes + excluded.raw_in_bytes, \
             raw_out_bytes = traffic_rollup.raw_out_bytes + excluded.raw_out_bytes, \
             wire_bytes = traffic_rollup.wire_bytes + excluded.wire_bytes, \
             billed_bytes = traffic_rollup.billed_bytes + excluded.billed_bytes",
            placeholders(db.get_database_backend(), chunk.len(), 7)
        );
        let mut vals = Vec::with_capacity(chunk.len() * 7);
        for agg in chunk {
            vals.push(Value::Uuid(Some(agg.route_id)));
            vals.push(Value::String(Some(agg.bucket_type.clone())));
            vals.push(Value::ChronoDateTimeUtc(Some(agg.bucket_start)));
            vals.push(Value::BigInt(Some(agg.raw_in_bytes)));
            vals.push(Value::BigInt(Some(agg.raw_out_bytes)));
            vals.push(Value::BigInt(Some(agg.wire_bytes)));
            vals.push(Value::BigInt(Some(agg.billed_bytes)));
        }
        db.execute_raw(Statement::from_sql_and_values(
            db.get_database_backend(),
            sql,
            vals,
        ))
        .await?;
    }
    Ok(())
}

pub async fn upsert_node_rollups<C: ConnectionTrait>(
    db: &C,
    aggs: &[NodeRollupAgg],
) -> Result<(), DbErr> {
    for chunk in aggs.chunks(MAX_ROWS_PER_STMT) {
        if chunk.is_empty() {
            continue;
        }
        let sql = format!(
            "INSERT INTO node_traffic_rollup \
             (node_id, bucket_type, bucket_start, nic_rx_bytes, nic_tx_bytes, counted_quota_bytes) \
             VALUES {} \
             ON CONFLICT(node_id, bucket_type, bucket_start) DO UPDATE SET \
             nic_rx_bytes = node_traffic_rollup.nic_rx_bytes + excluded.nic_rx_bytes, \
             nic_tx_bytes = node_traffic_rollup.nic_tx_bytes + excluded.nic_tx_bytes, \
             counted_quota_bytes = node_traffic_rollup.counted_quota_bytes + excluded.counted_quota_bytes",
            placeholders(db.get_database_backend(), chunk.len(), 6)
        );
        let mut vals = Vec::with_capacity(chunk.len() * 6);
        for agg in chunk {
            vals.push(Value::Uuid(Some(agg.node_id)));
            vals.push(Value::String(Some(agg.bucket_type.clone())));
            vals.push(Value::ChronoDateTimeUtc(Some(agg.bucket_start)));
            vals.push(Value::BigInt(Some(agg.nic_rx_bytes)));
            vals.push(Value::BigInt(Some(agg.nic_tx_bytes)));
            vals.push(Value::BigInt(Some(agg.counted_quota_bytes)));
        }
        db.execute_raw(Statement::from_sql_and_values(
            db.get_database_backend(),
            sql,
            vals,
        ))
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_upsert_placeholders_follow_backend_and_row_order() {
        assert_eq!(
            placeholders(DbBackend::Postgres, 2, 3),
            "($1,$2,$3),($4,$5,$6)"
        );
        assert_eq!(placeholders(DbBackend::Sqlite, 2, 3), "(?,?,?),(?,?,?)");
    }
}
