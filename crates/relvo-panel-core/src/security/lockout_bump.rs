//! Each upsert atomically increments the lockout counter. Parallel
//! failures can neither lose increments (the CASEs evaluate
//! against the row's current values inside a single statement)
//! nor surface a unique-constraint error (first-insert races
//! resolve via `ON CONFLICT`). Both backends evaluate
//! `DO UPDATE` RHS expressions against pre-update column
//! values (verified on SQLite), so one statement shape serves
//! both; only placeholder numbering differs (`?` vs `$n`).
//!
//! Trigger detection from RETURNING: a lock triggered by *this*
//! statement iff the returned counter was reset to 0 and
//! `locked_until` equals this call's candidate for the returned
//! tier. A failure while already locked keeps the earlier
//! `locked_until`, which differs from this call's candidate
//! whenever `now` has advanced (the norm for real clock calls);
//! with a frozen injected `now` a while-locked failure could
//! re-emit the audit row — audit-only effect, lock state
//! remains exact.

use chrono::{DateTime, Utc};
use sea_orm::{ConnectionTrait, DatabaseConnection, Statement, Value};
use uuid::Uuid;

use super::lockout::lockout_duration;
use crate::error::ApiError;

/// Atomically increment one subject's consecutive-failure
/// counter at `now`; returns `Some((tier, locked_until))` when
/// this call triggered a lock.
pub(crate) async fn bump_atomic(
    db: &DatabaseConnection,
    kind: &str,
    key: &str,
    threshold: i64,
    now: DateTime<Utc>,
) -> Result<Option<(i64, DateTime<Utc>)>, ApiError> {
    let backend = db.get_database_backend();
    let t15 = now + lockout_duration(1);
    let t1h = now + lockout_duration(2);
    let t6h = now + lockout_duration(3);
    let t24 = now + lockout_duration(4);
    let (ins_failures, ins_lockouts, ins_locked): (i64, i64, Option<DateTime<Utc>>) =
        if threshold <= 1 {
            (0, 1, Some(t15))
        } else {
            (1, 0, None)
        };
    let sql = "INSERT INTO login_lockout (id, subject_kind, subject_key, failure_count, lockout_count, locked_until, last_failure_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (subject_kind, subject_key) DO UPDATE SET lockout_count = CASE WHEN login_lockout.locked_until IS NOT NULL AND login_lockout.locked_until > ? THEN login_lockout.lockout_count WHEN login_lockout.failure_count + 1 >= ? THEN login_lockout.lockout_count + 1 ELSE login_lockout.lockout_count END, locked_until = CASE WHEN login_lockout.locked_until IS NOT NULL AND login_lockout.locked_until > ? THEN login_lockout.locked_until WHEN login_lockout.failure_count + 1 >= ? THEN CASE login_lockout.lockout_count WHEN 0 THEN ? WHEN 1 THEN ? WHEN 2 THEN ? ELSE ? END ELSE login_lockout.locked_until END, failure_count = CASE WHEN login_lockout.failure_count + 1 >= ? AND login_lockout.failure_count > 0 THEN 0 WHEN login_lockout.locked_until IS NOT NULL AND login_lockout.locked_until > ? THEN login_lockout.failure_count ELSE login_lockout.failure_count + 1 END, last_failure_at = EXCLUDED.last_failure_at, updated_at = EXCLUDED.updated_at RETURNING lockout_count, locked_until, failure_count";
    let dt = |t: DateTime<Utc>| Value::ChronoDateTimeUtc(Some(t));
    let values = vec![
        Value::Uuid(Some(Uuid::new_v4())),
        Value::String(Some(kind.to_owned())),
        Value::String(Some(key.to_owned())),
        Value::BigInt(Some(ins_failures)),
        Value::BigInt(Some(ins_lockouts)),
        Value::ChronoDateTimeUtc(ins_locked),
        dt(now),
        dt(now),
        dt(now),
        dt(now),
        Value::BigInt(Some(threshold)),
        dt(now),
        Value::BigInt(Some(threshold)),
        dt(t15),
        dt(t1h),
        dt(t6h),
        dt(t24),
        Value::BigInt(Some(threshold)),
        dt(now),
    ];
    let stmt = Statement::from_sql_and_values(backend, numbered_placeholders(sql, backend), values);
    let row = db
        .query_one_raw(stmt)
        .await?
        .ok_or_else(|| ApiError::internal("lockout bump returned no row"))?;
    let new_count: i64 = row.try_get_by_index(0)?;
    let new_locked: Option<DateTime<Utc>> = row.try_get_by_index(1)?;
    let new_failures: i64 = row.try_get_by_index(2)?;
    let triggered = match new_locked {
        Some(until)
            if new_count >= 1
                && new_failures == 0
                && until == now + lockout_duration(new_count) =>
        {
            Some((new_count, until))
        }
        _ => None,
    };
    Ok(triggered)
}

/// Rewrite `?` placeholders as `$1..$n` for Postgres; SQLite
/// keeps `?` (sea-orm passes the SQL through to sqlx).
fn numbered_placeholders(sql: &str, backend: sea_orm::DatabaseBackend) -> String {
    use std::fmt::Write as _;
    if backend != sea_orm::DatabaseBackend::Postgres {
        return sql.to_owned();
    }
    let mut out = String::with_capacity(sql.len() + 16);
    let mut n = 0usize;
    for (i, part) in sql.split('?').enumerate() {
        if i > 0 {
            n += 1;
            let _ = write!(out, "${n}");
        }
        out.push_str(part);
    }
    out
}
