//! Pure basis-points billing arithmetic (no I/O, no state, no floats).
//!
//! The formula is `billed = round_half_up(base * M_bps * K_bps
//! / 100_000_000)` in `u128`. Rounding is half-up: a remainder of
//! exactly half the denominator rounds away from zero
//! (`round_div(n, d) = (n + d/2) / d` for non-negative `n`); this is
//! the tie rule for every `round_div_half_up` use below, including the
//! `Product` multiplier combination.
//!
//! Rounding applies **per delta**.
//! Rollups must sum the per-delta `billed_bytes` / `counted_node_bytes`
//! results; they must not re-apply the formula (or `max`) to summed
//! raw counters, which would round/max at a different granularity.

use relvo_proto::v1::LegRole;

use super::{BilledDelta, BillingDirection, CalcError, MultiplierMode};
use crate::dto::enums::NodeBillingDirection;

/// Basis points in `1.00x`.
pub const BPS_ONE_X: i64 = 10_000;
/// Default packet-header calibration (`K`), `10000 = 1.00x`.
pub const DEFAULT_OVERHEAD_BPS: i64 = BPS_ONE_X;
/// Denominator of `base * M_bps * K_bps` (`10000 * 10000`).
pub const BPS_DENOMINATOR: u128 = 100_000_000;

/// `(numerator + denominator/2) / denominator`, half-up, checked.
///
/// Errors on a zero denominator or on overflow of the rounding add;
/// never wraps and never saturates silently.
pub fn round_div_half_up(numerator: u128, denominator: u128) -> Result<u128, CalcError> {
    if denominator == 0 {
        return Err(CalcError::ZeroDenominator);
    }
    Ok(numerator
        .checked_add(denominator / 2)
        .ok_or(CalcError::Overflow)?
        / denominator)
}

fn check_non_negative_bps(field: &'static str, value: i64) -> Result<(), CalcError> {
    if value < 0 {
        return Err(CalcError::NegativeBps { field, value });
    }
    Ok(())
}

/// Raw user bytes selected by `dir`, before multipliers. `BothSum`
/// uses checked addition (overflow is an error, never a wrap).
pub fn base_bytes(dir: BillingDirection, raw_in: u64, raw_out: u64) -> Result<u64, CalcError> {
    match dir {
        BillingDirection::BothSum => raw_in.checked_add(raw_out).ok_or(CalcError::Overflow),
        BillingDirection::MaxInout => Ok(raw_in.max(raw_out)),
        BillingDirection::EgressOnly => Ok(raw_out),
    }
}

/// Combine per-leg group multipliers (`factors_bps`, ingress first)
/// into one applied multiplier per `mode`:
///
/// - `IngressOnly`: `factors[0]` (trailing factors are still
///   validated non-negative, then ignored).
/// - `Sum`: checked sum of all factors.
/// - `Product`: `round_half_up(Π factors / 10000^(n-1))`, so
///   `2.00x * 2.00x = 4.00x` (`40000` bps).
///
/// An empty slice returns [`CalcError::EmptyFactors`] and any negative
/// factor returns [`CalcError::NegativeBps`]. The calculator accepts
/// `0` (free usage). Callers enforce any confirmation requirement.
pub fn combine_multiplier_bps(mode: MultiplierMode, factors_bps: &[i64]) -> Result<i64, CalcError> {
    let (first, rest) = factors_bps.split_first().ok_or(CalcError::EmptyFactors)?;
    for &factor in factors_bps {
        check_non_negative_bps("multiplier_factor_bps", factor)?;
    }
    match mode {
        MultiplierMode::IngressOnly => Ok(*first),
        MultiplierMode::Sum => {
            let mut sum: i64 = 0;
            for &factor in factors_bps {
                sum = sum.checked_add(factor).ok_or(CalcError::Overflow)?;
            }
            Ok(sum)
        }
        MultiplierMode::Product => {
            let mut product: u128 = 1;
            for &factor in factors_bps {
                product = product
                    .checked_mul(u128::try_from(factor).map_err(|_| CalcError::Overflow)?)
                    .ok_or(CalcError::Overflow)?;
            }
            let exponent = u32::try_from(rest.len()).map_err(|_| CalcError::Overflow)?;
            let denominator = 10_000u128
                .checked_pow(exponent)
                .ok_or(CalcError::Overflow)?;
            let combined = round_div_half_up(product, denominator)?;
            i64::try_from(combined).map_err(|_| CalcError::Overflow)
        }
    }
}

/// `round_half_up(base * multiplier_bps * overhead_bps / 100_000_000)`
/// in checked `u128`. A result above `u64::MAX` is
/// [`CalcError::Overflow`], not saturation. `multiplier_bps == 0`
/// (FREE) yields `0`.
pub fn apply_bps(base: u64, multiplier_bps: i64, overhead_bps: i64) -> Result<u64, CalcError> {
    check_non_negative_bps("multiplier_bps", multiplier_bps)?;
    check_non_negative_bps("overhead_bps", overhead_bps)?;
    let multiplier = u128::try_from(multiplier_bps).map_err(|_| CalcError::Overflow)?;
    let overhead = u128::try_from(overhead_bps).map_err(|_| CalcError::Overflow)?;
    let numerator = u128::from(base)
        .checked_mul(multiplier)
        .and_then(|n| n.checked_mul(overhead))
        .ok_or(CalcError::Overflow)?;
    let billed = round_div_half_up(numerator, BPS_DENOMINATOR)?;
    u64::try_from(billed).map_err(|_| CalcError::Overflow)
}

/// Per-delta billed bytes with snapshot fields for `TRAFFIC_DELTA`.
///
/// All inputs are validated first (negative bps/factors error even on
/// non-ingress legs). The `leg_role` gate then applies: only
/// `LegRole::Ingress` bills; `Relay`/`Egress`/`Diag`/`Unspecified`
/// return `billed_bytes = 0` (multi-hop double-billing is impossible
/// by construction, and `diag_bytes` are never part of the base).
/// `base_bytes` and the applied bps snapshots are still reported so
/// callers can audit non-billing legs.
pub fn billed_for_delta(
    dir: BillingDirection,
    factors_bps: &[i64],
    mode: MultiplierMode,
    overhead_bps: i64,
    leg_role: LegRole,
    raw_in: u64,
    raw_out: u64,
) -> Result<BilledDelta, CalcError> {
    check_non_negative_bps("overhead_bps", overhead_bps)?;
    let multiplier = combine_multiplier_bps(mode, factors_bps)?;
    let base = base_bytes(dir, raw_in, raw_out)?;
    let billed = if leg_role == LegRole::Ingress {
        apply_bps(base, multiplier, overhead_bps)?
    } else {
        0
    };
    Ok(BilledDelta {
        base_bytes: base,
        applied_multiplier_bps: multiplier,
        applied_overhead_bps: overhead_bps,
        billed_bytes: billed,
    })
}

/// [`billed_for_delta`] over signed ER `int64` raw counters. Any
/// negative counter is [`CalcError::NegativeInput`] (never wrapped).
#[allow(clippy::too_many_arguments)]
pub fn billed_for_delta_i64(
    dir: BillingDirection,
    factors_bps: &[i64],
    mode: MultiplierMode,
    overhead_bps: i64,
    leg_role: LegRole,
    raw_in: i64,
    raw_out: i64,
) -> Result<BilledDelta, CalcError> {
    let convert = |field: &'static str, value: i64| -> Result<u64, CalcError> {
        if value < 0 {
            return Err(CalcError::NegativeInput { field, value });
        }
        u64::try_from(value).map_err(|_| CalcError::Overflow)
    };
    billed_for_delta(
        dir,
        factors_bps,
        mode,
        overhead_bps,
        leg_role,
        convert("raw_in", raw_in)?,
        convert("raw_out", raw_out)?,
    )
}

/// Node NIC fuse bytes for one delta, per `NODE.node_billing_direction`:
/// `NicTxOnly` counts `wire_tx` only, `NicMaxRxTx` counts
/// `max(rx, tx)`, `NicBidirRxPlusTx` counts the checked sum. The
/// overhead factor `K` never applies here (physical wire bytes).
///
/// Apply **per delta, then sum**. For
/// `NicMaxRxTx` that is `Σ max(rx_i, tx_i)`, not `max(Σrx, Σtx)`.
pub fn counted_node_bytes(
    dir: NodeBillingDirection,
    wire_rx: u64,
    wire_tx: u64,
) -> Result<u64, CalcError> {
    match dir {
        NodeBillingDirection::NicTxOnly => Ok(wire_tx),
        NodeBillingDirection::NicMaxRxTx => Ok(wire_rx.max(wire_tx)),
        NodeBillingDirection::NicBidirRxPlusTx => {
            wire_rx.checked_add(wire_tx).ok_or(CalcError::Overflow)
        }
    }
}

/// A present `multiplier_override_bps`
/// **replaces** the combined group multiplier; `None` keeps it. Both
/// sides are validated non-negative; `0` is legal (FREE).
pub fn effective_multiplier(
    route_override_bps: Option<i64>,
    combined_bps: i64,
) -> Result<i64, CalcError> {
    check_non_negative_bps("combined_multiplier_bps", combined_bps)?;
    match route_override_bps {
        Some(override_bps) => {
            check_non_negative_bps("route_multiplier_override_bps", override_bps)?;
            Ok(override_bps)
        }
        None => Ok(combined_bps),
    }
}

/// `NODE.billing_reset_day` range check (`1..=28` per ER).
pub fn validate_billing_reset_day(day: i32) -> Result<(), CalcError> {
    if (1..=28).contains(&day) {
        Ok(())
    } else {
        Err(CalcError::InvalidResetDay(day))
    }
}

/// Parse `NODE.billing_timezone` (e.g. `UTC`, `Asia/Shanghai`).
/// This only validates the zone. Callers use it to calculate buckets
/// and reset times.
pub fn parse_billing_timezone(tz: &str) -> Result<chrono_tz::Tz, CalcError> {
    tz.parse::<chrono_tz::Tz>()
        .map_err(|_| CalcError::UnknownTimezone(tz.to_owned()))
}
