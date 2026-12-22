//! Bucket-start math for traffic rollups.
//!
//! Route rollups (`TRAFFIC_ROLLUP`) bucket in UTC. Node rollups
//! (`NODE_TRAFFIC_ROLLUP`, hour/day only) bucket in the node's
//! `billing_timezone`: the stored `bucket_start` is the UTC instant of
//! the local bucket start, so a local day is not always 24h wide
//! across DST transitions. Event times are unix seconds from the
//! agent's `period_hour_unix` (panel receipt time is never used, so
//! late WAL replays land in their original bucket).

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Timelike, Utc};

use crate::dto::enums::BucketType;
use crate::error::{ApiError, ErrorCode};
use crate::services::rate_calculator::validate_billing_reset_day;

#[must_use]
pub fn bucket_type_str(bucket: BucketType) -> &'static str {
    match bucket {
        BucketType::Minute => "minute",
        BucketType::Hour => "hour",
        BucketType::Day => "day",
    }
}

#[must_use]
pub fn parse_bucket_type(raw: &str) -> Option<BucketType> {
    match raw {
        "minute" => Some(BucketType::Minute),
        "hour" => Some(BucketType::Hour),
        "day" => Some(BucketType::Day),
        _ => None,
    }
}

fn validation(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::ValidationFailed, message)
}

fn from_unix(secs: i64) -> Result<DateTime<Utc>, ApiError> {
    DateTime::from_timestamp(secs, 0)
        .ok_or_else(|| validation("timestamp out of representable range"))
}

/// UTC bucket start (`minute`/`hour`/`day`) containing `event_unix`.
pub fn utc_bucket_start(event_unix: i64, bucket: BucketType) -> Result<DateTime<Utc>, ApiError> {
    let width = match bucket {
        BucketType::Minute => 60_i64,
        BucketType::Hour => 3_600,
        BucketType::Day => 86_400,
    };
    let start = event_unix
        .div_euclid(width)
        .checked_mul(width)
        .ok_or_else(|| validation("timestamp overflow"))?;
    from_unix(start)
}

/// UTC instant of naive local midnight at the start of `date` in `tz`.
/// Ambiguous (fall-back) midnights resolve to the earlier instant;
/// nonexistent midnights (rare DST-at-midnight zones) fall back to the
/// UTC day start so behaviour stays total and deterministic.
#[must_use]
pub fn local_midnight_utc(tz: chrono_tz::Tz, date: NaiveDate) -> DateTime<Utc> {
    let naive = NaiveDateTime::new(date, NaiveTime::default());
    match tz.from_local_datetime(&naive) {
        chrono::LocalResult::Single(dt) | chrono::LocalResult::Ambiguous(dt, _) => {
            dt.with_timezone(&Utc)
        }
        chrono::LocalResult::None => utc_day_fallback(date),
    }
}

fn utc_day_fallback(date: NaiveDate) -> DateTime<Utc> {
    // Deterministic fallback: midnight UTC on the same calendar date.
    let naive = NaiveDateTime::new(date, NaiveTime::default());
    DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)
}

/// Local (`tz`) bucket start containing `event_unix`, returned in UTC.
/// `Minute` floors the local wall clock to the minute; DST repeated
/// hours key by their UTC instant, which stays injective.
pub fn local_bucket_start(
    event_unix: i64,
    bucket: BucketType,
    tz: chrono_tz::Tz,
) -> Result<DateTime<Utc>, ApiError> {
    // UTC has no offset transitions. Keep the representable-instant
    // check even at the upper boundary where flooring alone could mask
    // an out-of-range event.
    if matches!(tz, chrono_tz::UTC | chrono_tz::Etc::UTC) {
        from_unix(event_unix)?;
        return utc_bucket_start(event_unix, bucket);
    }
    let local = tz
        .timestamp_opt(event_unix, 0)
        .single()
        .ok_or_else(|| validation("timestamp out of representable range"))?;
    // Minute/hour truncation is offset-aware: subtract the local
    // minute/second fields from the event instant itself (chrono's
    // `with_*` refuses ambiguous fall-back times), so both
    // occurrences of a repeated hour key by their own UTC instant.
    match bucket {
        BucketType::Minute => from_unix(event_unix - i64::from(local.second())),
        BucketType::Hour => from_unix(event_unix - i64::from(local.minute() * 60 + local.second())),
        BucketType::Day => {
            let trunc = NaiveDateTime::new(local.naive_local().date(), NaiveTime::default());
            Ok(match tz.from_local_datetime(&trunc) {
                chrono::LocalResult::Single(dt) | chrono::LocalResult::Ambiguous(dt, _) => {
                    dt.with_timezone(&Utc)
                }
                chrono::LocalResult::None => local_midnight_utc(tz, local.naive_local().date()),
            })
        }
    }
}

/// `(year, month)` shifted by `delta` months (`delta` is -1, 0 or 1
/// in every caller; written generally for clarity).
fn shift_month(year: i32, month: u32, delta: i32) -> (i32, u32) {
    let total = year * 12 + i32::try_from(month).unwrap_or_default() - 1 + delta;
    let y = total.div_euclid(12);
    let m = u32::try_from(total.rem_euclid(12) + 1).unwrap_or_default();
    (y, m)
}

fn local_date_at(year: i32, month: u32, day: i32) -> NaiveDate {
    let day_u32 = u32::try_from(day).unwrap_or(1);
    // `day` is validated to 1..=28 upstream, so this always succeeds;
    // the fallback keeps the helper total without panicking.
    NaiveDate::from_ymd_opt(year, month, day_u32)
        .or_else(|| NaiveDate::from_ymd_opt(year, month, 1))
        .unwrap_or_default()
}

/// Current billing period `[start, end)` (UTC instants) for a node:
/// starts at `billing_reset_day` 00:00 in `tz`, ends the same local
/// day next month. The reset day is bounded 1..=28 so every month
/// has the day (no month-end ambiguity).
pub fn billing_period_bounds(
    tz: chrono_tz::Tz,
    reset_day: i32,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    validate_billing_reset_day(reset_day)
        .map_err(|err| validation(format!("invalid billing_reset_day: {err}")))?;
    let local_now = now.with_timezone(&tz);
    let (start_year, start_month) =
        if local_now.day() >= u32::try_from(reset_day).unwrap_or(u32::MAX) {
            (local_now.year(), local_now.month())
        } else {
            shift_month(local_now.year(), local_now.month(), -1)
        };
    let (end_year, end_month) = shift_month(start_year, start_month, 1);
    let start_date = local_date_at(start_year, start_month, reset_day);
    let end_date = local_date_at(end_year, end_month, reset_day);
    Ok((
        local_midnight_utc(tz, start_date),
        local_midnight_utc(tz, end_date),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("ts")
    }

    #[test]
    fn utc_buckets_floor() {
        // 2025-12-31T16:30:00Z = 1767198600; hour start 1767196800 (16:00Z).
        assert_eq!(
            utc_bucket_start(1_767_198_600, BucketType::Hour)
                .expect("h")
                .timestamp(),
            1_767_196_800
        );
        assert_eq!(
            utc_bucket_start(1_767_198_600, BucketType::Minute)
                .expect("m")
                .timestamp(),
            1_767_198_600
        );
        assert_eq!(
            utc_bucket_start(1_767_198_600, BucketType::Day)
                .expect("d")
                .timestamp(),
            1_767_139_200
        );
    }

    #[test]
    fn shanghai_day_boundary() {
        let tz: chrono_tz::Tz = "Asia/Shanghai".parse().expect("tz");
        // Dec 31 15:30Z = Dec 31 23:30 local -> day start Dec 30 16:00Z.
        let before = local_bucket_start(1_767_195_000, BucketType::Day, tz).expect("b");
        assert_eq!(before.timestamp(), 1_767_110_400);
        // Dec 31 16:30Z = Jan 1 00:30 local -> day start Dec 31 16:00Z.
        let after = local_bucket_start(1_767_198_600, BucketType::Day, tz).expect("a");
        assert_eq!(after.timestamp(), 1_767_196_800);
        assert_ne!(before, after);
    }

    #[test]
    fn period_bounds_reset_day_one_shanghai() {
        let tz: chrono_tz::Tz = "Asia/Shanghai".parse().expect("tz");
        let (start, end) = billing_period_bounds(tz, 1, ts(1_767_198_600)).expect("period");
        // Jan 1 00:00 Shanghai = Dec 31 16:00Z; Feb 1 00:00 = Jan 31 16:00Z.
        assert_eq!(start.timestamp(), 1_767_196_800);
        assert_eq!(end.timestamp(), 1_767_196_800 + 31 * 86_400);
    }

    #[test]
    fn dst_fallback_repeated_hour_keys_distinctly() {
        let tz: chrono_tz::Tz = "America/Los_Angeles".parse().expect("tz");
        // 2026-11-01 01:30 PDT (UTC-7) = 1793521800; 01:30 PST (UTC-8) = 1793525400.
        let first = local_bucket_start(1_793_521_800, BucketType::Hour, tz).expect("first");
        let second = local_bucket_start(1_793_525_400, BucketType::Hour, tz).expect("second");
        assert_eq!(first.timestamp(), 1_793_520_000);
        assert_eq!(second.timestamp(), 1_793_523_600);
        assert_ne!(first, second);
        // Both fall in the same local day bucket.
        let day_a = local_bucket_start(1_793_521_800, BucketType::Day, tz).expect("day");
        let day_b = local_bucket_start(1_793_525_400, BucketType::Day, tz).expect("day");
        assert_eq!(day_a, day_b);
    }
}
