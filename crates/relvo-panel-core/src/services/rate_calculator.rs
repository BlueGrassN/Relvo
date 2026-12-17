//! Fixed-point rate calculation in basis points. These pure functions
//! use no database, I/O or shared state. The formula is
//! `billed_bytes = round_div(base * M_bps * K_bps, 100_000_000)` in
//! checked `u128` (half-up, zero floats). See `calc` for the per-delta
//! rounding and aggregation rules for route billing and rollups.

pub mod adapter;
pub mod calc;
pub mod types;

pub use adapter::{DefaultRateCalculator, billed_for_core_input};

pub use crate::dto::enums::NodeBillingDirection;
pub use calc::{
    BPS_DENOMINATOR, BPS_ONE_X, DEFAULT_OVERHEAD_BPS, apply_bps, base_bytes, billed_for_delta,
    billed_for_delta_i64, combine_multiplier_bps, counted_node_bytes, effective_multiplier,
    parse_billing_timezone, round_div_half_up, validate_billing_reset_day,
};
use thiserror::Error;
pub use types::{BillingDirection, MultiplierMode};

/// Public calculator APIs return typed errors. The calling services
/// map them to HTTP responses where needed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CalcError {
    /// A signed raw counter was negative (rejected server-side so a
    /// negative delta can never "refund" quota via wrap-around).
    #[error("negative input {field}={value}")]
    NegativeInput {
        /// Input name (`raw_in`/`raw_out`).
        field: &'static str,
        /// Offending value.
        value: i64,
    },
    /// A basis-points factor was negative.
    #[error("negative bps {field}={value}")]
    NegativeBps {
        /// Factor name.
        field: &'static str,
        /// Offending value.
        value: i64,
    },
    /// Checked `u128`/`u64` arithmetic overflowed; never saturated.
    #[error("arithmetic overflow")]
    Overflow,
    /// `round_div_half_up` denominator was zero.
    #[error("division by zero")]
    ZeroDenominator,
    /// No multiplier factors were supplied.
    #[error("empty multiplier factors")]
    EmptyFactors,
    /// `billing_reset_day` outside `1..=28`.
    #[error("invalid billing reset day {0} (expected 1..=28)")]
    InvalidResetDay(i32),
    /// `billing_timezone` did not parse as an IANA zone.
    #[error("unknown billing timezone {0:?}")]
    UnknownTimezone(String),
    /// Unrecognized enum string/proto value.
    #[error("unknown billing enum value {0:?}")]
    UnknownEnumValue(String),
}

/// Snapshot of one delta's billing outcome, mirroring the
/// `TRAFFIC_DELTA.applied_multiplier_bps/applied_overhead_bps` columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BilledDelta {
    /// Base bytes selected by the billing direction.
    pub base_bytes: u64,
    /// Combined multiplier actually applied (snapshot).
    pub applied_multiplier_bps: i64,
    /// Overhead factor actually applied (snapshot).
    pub applied_overhead_bps: i64,
    /// Billed bytes; `0` for every non-ingress leg and for FREE (`M=0`).
    pub billed_bytes: u64,
}
