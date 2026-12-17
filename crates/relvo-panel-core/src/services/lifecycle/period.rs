//! Reset-advance math for routes and quota grants.
//!
//! `monthly`: advance `reset_at` by whole calendar months until it is
//! strictly after `now`. `rolling_30d` advances in whole 30-day
//! steps from the stored anchor and resets the counter to zero.
//! It does not compute a trailing 30-day sum.
//! Route resets run in UTC (routes carry no timezone/day fields;
//! node billing periods, which do, live in `rollup::buckets`).

use chrono::{DateTime, Duration, Months, Utc};

use crate::dto::enums::ResetCycle;

/// First reset instant strictly after `now`, advancing from `current`.
/// Non-advancing cycles (or overflow) return `current` unchanged so
/// callers never spin.
#[must_use]
pub fn advance_reset_at(
    cycle: ResetCycle,
    current: DateTime<Utc>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    let mut next = current;
    // Each step strictly increases `next`; the bound only guards
    // pathological anchors millennia in the past.
    for _ in 0..10_000 {
        if next > now {
            break;
        }
        let advanced = match cycle {
            ResetCycle::Monthly => next.checked_add_months(Months::new(1)),
            ResetCycle::Rolling30d => next.checked_add_signed(Duration::days(30)),
            ResetCycle::None => None,
        };
        match advanced {
            Some(candidate) if candidate > next => next = candidate,
            _ => break,
        }
    }
    next
}

/// Anchor for a freshly created (or newly-cycled) row: the first
/// reset instant strictly after `now`. `None` cycle has no anchor
/// (`None`); monthly/rolling rows get `advance_reset_at(cycle, now,
/// now)` so the sweep can find them once `reset_at <= now`.
#[must_use]
pub fn initial_reset_at(cycle: ResetCycle, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    match cycle {
        ResetCycle::None => None,
        ResetCycle::Monthly | ResetCycle::Rolling30d => Some(advance_reset_at(cycle, now, now)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("ts")
    }

    #[test]
    fn monthly_advances_until_future() {
        // Anchor Jan 15, now Mar 20 -> next Apr 15.
        let anchor = ts(1_736_899_200);
        let now = ts(1_742_428_800);
        let next = advance_reset_at(ResetCycle::Monthly, anchor, now);
        assert!(next > now);
        assert_eq!(next.timestamp(), 1_744_675_200);
    }

    #[test]
    fn rolling_advances_by_thirty_days() {
        let anchor = ts(1_700_000_000);
        let now = ts(1_700_000_000 + 65 * 86_400);
        let next = advance_reset_at(ResetCycle::Rolling30d, anchor, now);
        assert_eq!(next.timestamp(), 1_700_000_000 + 90 * 86_400);
    }

    #[test]
    fn none_never_advances() {
        let anchor = ts(1_700_000_000);
        assert_eq!(
            advance_reset_at(ResetCycle::None, anchor, ts(1_800_000_000)),
            anchor
        );
    }

    #[test]
    fn initial_anchor_is_strictly_future_for_cycling_cycles() {
        let now = ts(1_736_899_200);
        assert_eq!(initial_reset_at(ResetCycle::None, now), None);
        let monthly = initial_reset_at(ResetCycle::Monthly, now).expect("monthly anchor");
        assert!(monthly > now);
        assert_eq!(monthly.timestamp(), 1_739_577_600);
        let rolling = initial_reset_at(ResetCycle::Rolling30d, now).expect("rolling anchor");
        assert_eq!(rolling.timestamp(), now.timestamp() + 30 * 86_400);
    }
}
