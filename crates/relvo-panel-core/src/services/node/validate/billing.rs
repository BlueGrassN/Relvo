//! Node billing-field validation: IANA timezone (via `chrono_tz`),
//! reset day 1..=28, non-negative traffic limit / offline budget.

use super::validation_failed;
use crate::error::ApiError;
pub fn validate_billing_timezone(value: &str) -> Result<String, ApiError> {
    let trimmed = value.trim();
    if trimmed.parse::<chrono_tz::Tz>().is_err() {
        return Err(validation_failed(
            "billing_timezone",
            format!("unknown IANA timezone `{value}`"),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_billing_fields(
    reset_day: i32,
    timezone: &str,
    monthly_limit: Option<i64>,
    max_offline_secs: Option<i32>,
) -> Result<String, ApiError> {
    if !(1..=28).contains(&reset_day) {
        return Err(validation_failed(
            "billing_reset_day",
            "billing_reset_day must be in 1..=28",
        ));
    }
    if monthly_limit.is_some_and(|limit| limit < 0) {
        return Err(validation_failed(
            "monthly_traffic_limit_bytes",
            "monthly_traffic_limit_bytes must not be negative",
        ));
    }
    if max_offline_secs.is_some_and(|secs| secs < 0) {
        return Err(validation_failed(
            "max_offline_secs",
            "max_offline_secs must not be negative",
        ));
    }
    validate_billing_timezone(timezone)
}
