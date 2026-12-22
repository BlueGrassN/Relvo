//! Pure quota-grant waterfall (no I/O).
//!
//! Apply expiring grants first, ordered by earliest expiry, then
//! periodic-reset grants and finally permanent grants. The sort key is
//! `(expires_at IS NULL, expires_at, reset_at IS NULL, reset_at)` and
//! then `id` for determinism. Expired grants (expiry at/before the
//! individual sample time) are excluded by the caller; this module
//! only orders and allocates.

use chrono::{DateTime, Utc};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantState {
    pub id: Uuid,
    pub policy_id: Uuid,
    pub total_bytes: i64,
    pub used_bytes: i64,
    pub reset_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl GrantState {
    #[must_use]
    pub fn remaining(&self) -> i64 {
        (self.total_bytes - self.used_bytes).max(0)
    }
}

/// Sort grants into waterfall order (in place, deterministic).
pub fn sort_waterfall(grants: &mut [GrantState]) {
    grants.sort_by(|a, b| {
        a.expires_at
            .is_none()
            .cmp(&b.expires_at.is_none())
            .then_with(|| a.expires_at.cmp(&b.expires_at))
            .then_with(|| a.reset_at.is_none().cmp(&b.reset_at.is_none()))
            .then_with(|| a.reset_at.cmp(&b.reset_at))
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Select the eligible suffix after sorting the balances for the sample.
pub(super) fn expired_prefix(grants: &[GrantState], at: DateTime<Utc>) -> usize {
    grants.partition_point(|grant| grant.expires_at.is_some_and(|end| end <= at))
}

/// Allocate `amount` across grants in their current (waterfall)
/// order, mutating `used_bytes`. Returns `(grant_id, allocated)`
/// pairs for grants that received bytes, plus the unallocatable
/// remainder (all grants full — counted on the route, allocated
/// nowhere; grants stay capped).
pub fn allocate(grants: &mut [GrantState], amount: i64) -> (Vec<(Uuid, i64)>, i64) {
    let mut allocations = Vec::new();
    let mut left = amount.max(0);
    for grant in grants.iter_mut() {
        if left == 0 {
            break;
        }
        let take = grant.remaining().min(left);
        if take > 0 {
            grant.used_bytes += take;
            left -= take;
            allocations.push((grant.id, take));
        }
    }
    (allocations, left)
}

/// Total unallocated capacity across grants.
#[must_use]
pub fn remaining_capacity(grants: &[GrantState]) -> i64 {
    grants
        .iter()
        .map(GrantState::remaining)
        .fold(0, i64::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("ts")
    }

    fn grant(
        id: u128,
        total: i64,
        used: i64,
        reset: Option<i64>,
        expires: Option<i64>,
    ) -> GrantState {
        GrantState {
            id: Uuid::from_u128(id),
            policy_id: Uuid::nil(),
            total_bytes: total,
            used_bytes: used,
            reset_at: reset.map(at),
            expires_at: expires.map(at),
        }
    }

    #[test]
    fn multiple_large_allocations_never_wrap_to_zero() {
        let mut grants = [
            grant(1, i64::MAX, 0, None, None),
            grant(2, 100, 0, None, None),
        ];
        assert_eq!(remaining_capacity(&grants), i64::MAX);
        let (allocated, remainder) = allocate(&mut grants, 101);
        assert_eq!(allocated, [(Uuid::from_u128(1), 101)]);
        assert_eq!(remainder, 0);
        assert_eq!(remaining_capacity(&grants), i64::MAX - 1);
    }

    #[test]
    fn waterfall_order_and_allocation() {
        // ids intentionally shuffled: order must be expiry-driven.
        let permanent = grant(3, 1_000, 0, None, None);
        let monthly = grant(2, 1_000, 0, Some(1_700_100_000), None);
        let expiring = grant(1, 300, 0, None, Some(1_700_050_000));
        let mut grants = vec![permanent, monthly, expiring];
        sort_waterfall(&mut grants);
        assert_eq!(grants[0].id, Uuid::from_u128(1)); // earliest expiry
        assert_eq!(grants[1].id, Uuid::from_u128(2)); // periodic before permanent
        assert_eq!(grants[2].id, Uuid::from_u128(3));

        let (allocs, remainder) = allocate(&mut grants, 1_500);
        assert_eq!(remainder, 0);
        assert_eq!(
            allocs,
            vec![
                (Uuid::from_u128(1), 300),
                (Uuid::from_u128(2), 1_000),
                (Uuid::from_u128(3), 200)
            ]
        );
        assert_eq!(grants[2].used_bytes, 200);
    }

    #[test]
    fn remainder_when_all_full() {
        let mut grants = vec![grant(1, 100, 100, None, None)];
        let (allocs, remainder) = allocate(&mut grants, 50);
        assert_eq!(allocs, [] as [(uuid::Uuid, i64); 0]);
        assert_eq!(remainder, 50);
        assert_eq!(remaining_capacity(&grants), 0);
    }
}
