//! Node-group field validation (pure, no DB). Address validation is
//! shared with nodes via `services::node::validate` (single source).

use serde_json::Value;

use crate::error::ApiError;
use crate::services::node::validate::validation_failed;
/// Overhead is strictly positive. A zero traffic multiplier needs a
/// separate affirmative field on creation and on explicit rate changes.
pub fn validate_bps(
    multiplier_bps: i32,
    overhead_factor_bps: i32,
    confirm_free_rate: bool,
) -> Result<(), ApiError> {
    if multiplier_bps < 0 || (multiplier_bps == 0 && !confirm_free_rate) {
        return Err(validation_failed(
            "multiplier_bps",
            "Multiplier must be nonnegative and FREE 0x requires confirmation",
        ));
    }
    if overhead_factor_bps <= 0 {
        return Err(validation_failed(
            "overhead_factor_bps",
            "overhead_factor_bps must be > 0",
        ));
    }
    Ok(())
}

/// Membership weight must be positive (zero-weight members would be
/// silently unroutable); `priority` ordering direction is stored
/// only on the community edition and is not range-validated.
pub fn validate_member_weight(weight: i32) -> Result<(), ApiError> {
    if weight <= 0 {
        return Err(validation_failed("weight", "weight must be > 0"));
    }
    Ok(())
}

/// Validate/normalize optional group `public_addrs` (`GeoDNS` domains).
pub fn validate_group_public_addrs(value: &Option<Value>) -> Result<Option<Value>, ApiError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(inner) => Ok(Some(
            crate::services::node::validate::validate_public_addrs(inner, "public_addrs")?,
        )),
    }
}
