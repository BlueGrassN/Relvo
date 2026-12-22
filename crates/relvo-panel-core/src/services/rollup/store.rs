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

// Number parameters across tuples when binding multi-row statements.
#[must_use]
pub fn placeholders(backend: DbBackend, rows: usize, cols: usize) -> String {
    if backend == DbBackend::Postgres {
        use std::fmt::Write as _;
        // Raw Statements preserve SQL verbatim. PostgreSQL parameters must
        // be numbered across (not within) tuples in the flat value vector.
        let mut sql = String::with_capacity(rows * (cols * 6 + 2));
        for row in 0..rows {
            if row != 0 {
                sql.push(',');
            }
            sql.push('(');
            for col in 1..=cols {
                if col != 1 {
                    sql.push(',');
                }
                // Writing formatted integers to String is infallible.
                let _ = write!(sql, "${}", row * cols + col);
            }
            sql.push(')');
        }
        return sql;
    }
    let tuple = format!("({})", vec!["?"; cols].join(","));
    vec![tuple; rows].join(",")
}

/// Bind identical, fixed-width rows on either backend. PostgreSQL can
/// plan a large insert once per column shape, independent of the page
/// length. The array binding requires homogeneous non-null values.
/// A partial or mixed column falls back to ordinary positional tuples.
pub(crate) fn insert_source<T, const N: usize>(
    backend: DbBackend,
    rows: &[T],
    bind: impl Fn(&T) -> [Value; N],
) -> (String, Vec<Value>) {
    let values: Vec<_> = rows.iter().flat_map(bind).collect();
    #[cfg(feature = "postgres")]
    if backend == DbBackend::Postgres
        && rows.len() >= 32
        && values.as_chunks::<N>().0.iter().all(|row| {
            row.iter()
                .zip(&values[..N])
                .all(|(v, first)| v.is_some() && v.array_type() == first.array_type())
        })
    {
        let mut columns: [Vec<Value>; N] = std::array::from_fn(|_| Vec::with_capacity(rows.len()));
        for (idx, value) in values.into_iter().enumerate() {
            columns[idx % N].push(value);
        }
        let params = columns
            .into_iter()
            .map(|column| Value::Array(column[0].array_type(), Some(Box::new(column))))
            .collect();
        let args = placeholders(backend, 1, N);
        return (format!("SELECT * FROM unnest{args}"), params);
    }
    (
        format!("VALUES {}", placeholders(backend, rows.len(), N)),
        values,
    )
}

pub async fn upsert_route_rollups<C: ConnectionTrait>(
    db: &C,
    aggs: &[RouteRollupAgg],
) -> Result<(), DbErr> {
    for chunk in aggs.chunks(MAX_ROWS_PER_STMT) {
        let (source, vals) = insert_source(db.get_database_backend(), chunk, |agg| {
            [
                agg.route_id.into(),
                agg.bucket_type.clone().into(),
                agg.bucket_start.into(),
                agg.raw_in_bytes.into(),
                agg.raw_out_bytes.into(),
                agg.wire_bytes.into(),
                agg.billed_bytes.into(),
            ]
        });
        let sql = format!(
            "INSERT INTO traffic_rollup \
             (route_id, bucket_type, bucket_start, raw_in_bytes, raw_out_bytes, wire_bytes, billed_bytes) \
             {source} \
             ON CONFLICT(route_id, bucket_type, bucket_start) DO UPDATE SET \
             raw_in_bytes = traffic_rollup.raw_in_bytes + excluded.raw_in_bytes, \
             raw_out_bytes = traffic_rollup.raw_out_bytes + excluded.raw_out_bytes, \
             wire_bytes = traffic_rollup.wire_bytes + excluded.wire_bytes, \
             billed_bytes = traffic_rollup.billed_bytes + excluded.billed_bytes",
        );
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
        let (source, vals) = insert_source(db.get_database_backend(), chunk, |agg| {
            [
                agg.node_id.into(),
                agg.bucket_type.clone().into(),
                agg.bucket_start.into(),
                agg.nic_rx_bytes.into(),
                agg.nic_tx_bytes.into(),
                agg.counted_quota_bytes.into(),
            ]
        });
        let sql = format!(
            "INSERT INTO node_traffic_rollup \
             (node_id, bucket_type, bucket_start, nic_rx_bytes, nic_tx_bytes, counted_quota_bytes) \
             {source} \
             ON CONFLICT(node_id, bucket_type, bucket_start) DO UPDATE SET \
             nic_rx_bytes = node_traffic_rollup.nic_rx_bytes + excluded.nic_rx_bytes, \
             nic_tx_bytes = node_traffic_rollup.nic_tx_bytes + excluded.nic_tx_bytes, \
             counted_quota_bytes = node_traffic_rollup.counted_quota_bytes + excluded.counted_quota_bytes",
        );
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
