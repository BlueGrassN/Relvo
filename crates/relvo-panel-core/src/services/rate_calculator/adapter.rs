//! Adapter from the panel formula to the frozen core trait
//! (`relvo_core::traits::RateCalculator`, held by `AppState` as
//! `Option<Arc<dyn RateCalculator>>`).

use relvo_core::BillingUsageInput;
use relvo_proto::v1::LegRole;

use super::CalcError;
use super::calc::apply_bps;

/// Billed bytes for the frozen core [`BillingUsageInput`]: per-direction
/// `round(raw_in * rx_bps * K) + round(raw_out * tx_bps * K)`, ingress
/// legs only. The frozen input carries no `billing_direction`/mode, so
/// `max_inout`/`egress_only` collapsing is not expressible through it;
/// panel-native callers should prefer `billed_for_delta`.
pub fn billed_for_core_input(usage: &BillingUsageInput) -> Result<u64, CalcError> {
    if usage.leg_role != LegRole::Ingress {
        return Ok(0);
    }
    let header = i64::from(usage.header_calib_bps);
    let inbound = apply_bps(usage.raw_in, i64::from(usage.rx_multiplier_bps), header)?;
    let outbound = apply_bps(usage.raw_out, i64::from(usage.tx_multiplier_bps), header)?;
    inbound.checked_add(outbound).ok_or(CalcError::Overflow)
}

/// Default [`relvo_core::RateCalculator`] for `AppState.rate_calculator`
/// (`Option<Arc<dyn RateCalculator>>`; wire as `Some(Arc::new(..))`).
///
/// The frozen trait is infallible (`-> u64`), so its overflow policy
/// differs from the checked panel fns: on overflow this adapter
/// saturates to `u64::MAX` — fail-closed toward over-billing a quota,
/// never wrapping to a small (under-billed) value. Panel-native paths
/// that need the error should call [`billed_for_core_input`] instead.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultRateCalculator;

impl relvo_core::RateCalculator for DefaultRateCalculator {
    fn calculate_billable_bytes(&self, usage: &BillingUsageInput) -> u64 {
        billed_for_core_input(usage).unwrap_or(u64::MAX)
    }
}
