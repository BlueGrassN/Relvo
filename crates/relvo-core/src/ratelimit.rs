use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use tokio::time::{Instant as TokioInstant, sleep_until};

/// Atomic token bucket with dynamic rate reconfiguration.
#[derive(Debug, Default)]
pub struct RateLimitModule;

const MIN_BURST_BYTES: usize = 256 * 1024;
const MAX_BURST_BYTES: usize = 1024 * 1024;
const DEBITS_PER_YIELD: usize = 32;
const CREDIT_PER_BYTE: u64 = 1_000_000_000;

#[derive(Clone, Debug)]
struct BucketState {
    bytes_per_sec: u64,
    burst_bytes: usize,
    ever_limited: bool,
    // One nanosecond at one byte per second earns one credit unit.
    credit: u64,
    // A newly published rate keeps its credit frozen until an observer dates it.
    refilled_at: Option<Instant>,
    // Bumped on every publish; a snapshot may only publish over its own generation.
    // This replaces the old `ArcSwap` compare-and-swap: the state lives inline in a
    // `Mutex`, so a debit no longer allocates a fresh `Arc<BucketState>` per grant.
    generation: u64,
}

impl BucketState {
    fn capacity(&self) -> u64 {
        self.burst_bytes as u64 * CREDIT_PER_BYTE
    }

    fn credit_at(&self, now: Instant) -> u64 {
        let Some(refilled_at) = self.refilled_at else {
            return self.credit;
        };
        let elapsed = now.saturating_duration_since(refilled_at).as_nanos();
        let elapsed = u64::try_from(elapsed).unwrap_or(u64::MAX);
        let earned = elapsed.saturating_mul(self.bytes_per_sec);
        self.credit.saturating_add(earned).min(self.capacity())
    }
}

/// A shared byte-rate limiter. Use one bucket for each independently paced direction.
#[derive(Debug)]
pub struct AtomicTokenBucket {
    overlay: Option<(Arc<dyn crate::guard::FlowPolicy>, bool)>,
    state: Mutex<BucketState>,
    // Updated under the state lock, so concurrent rate changes publish in order.
    // Unlimited relays can skip the lock and never create a refundable debit.
    unlimited: AtomicBool,
    queued: AtomicBool,
    queue: Mutex<Queue>,
}

#[derive(Debug)]
struct Waiter {
    minimum: usize,
    limit: usize,
    wake: Notify,
}

fn batch(rate: u64, minimum: usize, limit: usize) -> usize {
    usize::try_from(rate / 100)
        .unwrap_or(limit)
        .clamp(minimum, limit)
}

#[derive(Debug, Default)]
struct Queue {
    entries: BTreeMap<u128, Arc<Waiter>>,
    // Only uninvited followers participate in these two deadline bounds.
    minima: BTreeSet<(usize, u128)>,
    limits: BTreeSet<(usize, u128)>,
    // Each byte spent by a follower protects another byte for this head.
    protected: usize,
}

impl Queue {
    fn park(&mut self, id: u128, waiter: &Waiter) {
        self.minima.insert((waiter.minimum, id));
        self.limits.insert((waiter.limit, id));
    }

    fn unpark(&mut self, id: u128, waiter: &Waiter) {
        self.minima.remove(&(waiter.minimum, id));
        self.limits.remove(&(waiter.limit, id));
    }

    fn next_wake(
        &mut self,
        head: &Waiter,
        credit: u64,
        state: &BucketState,
    ) -> (Option<Arc<Waiter>>, Duration) {
        let rate = state.bytes_per_sec;
        let share = ((credit / CREDIT_PER_BYTE) as usize).saturating_sub(self.protected) / 2;
        let mut invite = None;
        if let Some(&(minimum, id)) = self.minima.first()
            && minimum <= share
        {
            let waiter = self.entries[&id].clone();
            self.unpark(id, &waiter);
            invite = Some(waiter);
        }
        let nanos_to = |bytes: usize| (bytes as u64 * CREDIT_PER_BYTE - credit).div_ceil(rate);
        let mut delay = nanos_to(batch(rate, head.minimum, head.limit).min(state.burst_bytes));
        if let (Some(&(minimum, _)), Some(&(limit, _))) = (self.minima.first(), self.limits.first())
        {
            // The smallest clamped batch uses the smallest minimum and smallest limit.
            delay = delay.min(if minimum <= share {
                1_000_000 // Stagger invitations even if their recipients stop polling.
            } else {
                nanos_to(self.protected + 2 * batch(rate, minimum, limit))
            });
        }
        (invite, Duration::from_nanos(delay))
    }
}

struct Ticket<'a>(&'a AtomicTokenBucket, u128);

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        let mut queue = self.0.queue();
        if let Some(waiter) = queue.entries.remove(&self.1) {
            queue.unpark(self.1, &waiter);
        }
        if let Some((&id, head)) = queue.entries.first_key_value() {
            let head = head.clone();
            if self.1 < id {
                queue.protected = 0;
                queue.unpark(id, &head);
            }
            drop(queue);
            head.wake.notify_one();
        } else {
            queue.protected = 0;
            self.0.queued.store(false, Ordering::Release);
        }
    }
}

impl AtomicTokenBucket {
    /// Starts with a full burst. A rate of zero means unlimited.
    #[must_use]
    pub fn new(bytes_per_sec: u64, burst_bytes: usize) -> Self {
        let burst_bytes = burst_bytes.clamp(MIN_BURST_BYTES, MAX_BURST_BYTES);
        Self {
            overlay: None,
            state: Mutex::new(BucketState {
                bytes_per_sec,
                burst_bytes,
                ever_limited: bytes_per_sec != 0,
                credit: burst_bytes as u64 * CREDIT_PER_BYTE,
                refilled_at: Some(Instant::now()),
                generation: 0,
            }),
            unlimited: AtomicBool::new(bytes_per_sec == 0),
            queued: AtomicBool::new(false),
            queue: Mutex::default(),
        }
    }

    pub(crate) fn is_unlimited(&self) -> bool {
        self.unlimited.load(Ordering::Acquire)
            && self
                .overlay
                .as_ref()
                .is_none_or(|(policy, upload)| policy.unlimited(*upload))
    }

    pub(crate) fn with_policy(
        mut self,
        policy: Arc<dyn crate::guard::FlowPolicy>,
        upload: bool,
    ) -> Self {
        self.overlay = Some((policy, upload));
        self
    }

    pub(crate) fn uses(&self, policy: Option<&Arc<dyn crate::guard::FlowPolicy>>) -> bool {
        match (&self.overlay, policy) {
            (Some((old, _)), Some(next)) => Arc::ptr_eq(old, next),
            (None, None) => true,
            _ => false,
        }
    }

    /// Maximum block size a connection can prefetch in a single debit.
    #[must_use]
    pub fn burst_bytes(&self) -> usize {
        self.lock_state().burst_bytes
    }

    /// Preserves accrued credit and wakes waiters after publishing the new rate.
    /// At zero rate, acquisitions bypass the bucket and its credit stays fixed.
    pub fn set_rate_bps(&self, bps: u64) {
        self.set_rate_with_clock(bps, None, Instant::now);
    }

    pub(crate) fn set_limits(&self, bps: u64, burst_bytes: usize) {
        let burst_bytes = burst_bytes.clamp(MIN_BURST_BYTES, MAX_BURST_BYTES);
        self.set_rate_with_clock(bps, Some(burst_bytes), Instant::now);
    }

    fn set_rate_with_clock(
        &self,
        bps: u64,
        burst: Option<usize>,
        mut clock: impl FnMut() -> Instant,
    ) {
        loop {
            let observed = self.load_active(&mut clock);
            let burst_bytes = burst.unwrap_or(observed.burst_bytes);
            if observed.bytes_per_sec == bps && observed.burst_bytes == burst_bytes {
                return;
            }

            let credit = observed.credit_at(clock());
            let Some(generation) = self.try_publish_rate(&observed, bps, burst_bytes, credit)
            else {
                continue;
            };
            let count = if bps == 0 { usize::MAX } else { 1 };
            let queue = self.queue();
            let wakes: Vec<_> = queue.entries.values().take(count).cloned().collect();
            drop(queue);
            for waiter in wakes {
                waiter.wake.notify_one();
            }
            // Date the frozen credit unless another observer already did (the
            // generation moved under `clock()`), mirroring the old CAS miss.
            let now = clock();
            let mut state = self.lock_state();
            if state.generation == generation && state.refilled_at.is_none() {
                state.refilled_at = Some(now);
                state.generation += 1;
            }
            return;
        }
    }

    /// Returns previously debited bytes, capped at the burst capacity, and wakes
    /// the queue head. Used to refund unused relay reservations promptly so a
    /// slow or downgraded direction cannot starve sibling connections.
    pub fn refund(&self, bytes: usize) {
        if bytes > 0
            && let Some((policy, upload)) = &self.overlay
        {
            policy.refund(*upload, bytes);
        }
        self.refund_local(bytes);
    }

    fn refund_local(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = Instant::now();
        {
            let mut state = self.lock_state();
            let credit = state
                .credit_at(now)
                .saturating_add((bytes as u64).saturating_mul(CREDIT_PER_BYTE))
                .min(state.capacity());
            state.credit = credit;
            state.refilled_at = Some(now);
            state.generation += 1;
        }
        let head = {
            let queue = self.queue();
            queue.entries.values().next().cloned()
        };
        if let Some(head) = head {
            head.wake.notify_one();
        }
    }

    /// Acquires exactly the requested bytes in blocks up to the burst capacity.
    ///
    /// Canceling a wait leaves the current block undebited. Earlier blocks of
    /// the same request may already have been charged.
    pub async fn acquire(&self, mut bytes: usize) {
        let mut debits = 0;
        while bytes > 0 && !self.is_unlimited() {
            bytes -= self.acquire_block(bytes, bytes).await;
            debits += 1;
            if debits == DEBITS_PER_YIELD && bytes > 0 {
                tokio::task::yield_now().await;
                debits = 0;
            }
        }
    }

    /// Grants and charges up to `max_bytes` in one debit. Zero returns zero immediately.
    /// For positive requests the grant is at least one byte and at most the burst capacity,
    /// including at the unlimited rate (zero bytes per second).
    ///
    /// With no queue, available whole bytes are granted immediately. Empty buckets wait for
    /// a rate-based batch (one byte at low rates). Queued grants share refill with the oldest
    /// block. Canceling a pending acquisition consumes no credit.
    pub async fn acquire_up_to(&self, max_bytes: usize) -> usize {
        if max_bytes == 0 {
            return 0;
        }
        self.acquire_block(max_bytes, 1).await
    }

    async fn acquire_block(&self, request: usize, minimum: usize) -> usize {
        struct Pending<'a>(&'a AtomicTokenBucket, usize);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                self.0.refund_local(self.1);
            }
        }
        let local = self.acquire_local(request, minimum).await;
        let Some((policy, upload)) = &self.overlay else {
            return local;
        };
        // The first reservation is refundable while the second limiter waits.
        // A cancelled copy must not starve other flows sharing the rule.
        let mut pending = Pending(self, local);
        let granted = policy.debit(*upload, local, minimum == request).await;
        assert!(
            granted > 0 && granted <= local,
            "invalid overlay token grant"
        );
        pending.1 -= granted;
        granted
    }

    async fn acquire_local(&self, request: usize, minimum: usize) -> usize {
        let (minimum, limit) = loop {
            let observed = self.load_active(Instant::now);
            let limit = request.min(observed.burst_bytes);
            if observed.bytes_per_sec == 0 {
                return limit;
            }
            let now = Instant::now();
            let credit = observed.credit_at(now);
            let grant = limit.min((credit / CREDIT_PER_BYTE) as usize);
            let minimum = minimum.min(limit);
            if grant < minimum || self.queued.load(Ordering::Acquire) {
                break (minimum, limit);
            }
            if self.publish_balance(&observed, credit - grant as u64 * CREDIT_PER_BYTE, now) {
                return grant;
            }
        };
        let waiter = Arc::new(Waiter {
            minimum,
            limit,
            wake: Notify::new(),
        });
        let (ticket, head) = {
            let mut queue = self.queue();
            let state = self.lock_state();
            if state.bytes_per_sec == 0 {
                return request.min(state.burst_bytes);
            }
            drop(state);
            let id = queue
                .entries
                .last_key_value()
                .map_or(0, |(&last, _)| last + 1);
            let head = if let Some((_, head)) = queue.entries.first_key_value() {
                let head = head.clone();
                queue.park(id, &waiter);
                head
            } else {
                self.queued.store(true, Ordering::Release);
                waiter.clone()
            };
            queue.entries.insert(id, waiter.clone());
            (Ticket(self, id), head)
        };
        head.wake.notify_one();
        waiter.wake.notified().await;
        loop {
            let (wake, deadline) = {
                let mut queue = self.queue();
                let observed = self.load_active(Instant::now);
                if observed.bytes_per_sec == 0 {
                    return request.min(observed.burst_bytes);
                }
                let now = Instant::now();
                let credit = observed.credit_at(now);
                let available = (credit / CREDIT_PER_BYTE) as usize;
                let head = queue.entries.values().next().unwrap_or(&waiter).clone();
                let is_head = Arc::ptr_eq(&head, &waiter);
                let share = available.saturating_sub(queue.protected) / 2;
                let grant = if is_head {
                    available
                } else if available < head.minimum.min(observed.burst_bytes) {
                    share
                } else {
                    0
                };
                let grant = grant.min(limit);
                // A shrink can make a queued exact block larger than any future
                // refill. Finish that block at the new cap and queue the rest.
                if grant >= minimum.min(observed.burst_bytes) {
                    let remaining = credit - grant as u64 * CREDIT_PER_BYTE;
                    if self.publish_balance(&observed, remaining, now) {
                        if !is_head {
                            queue.protected += grant;
                        }
                        return grant;
                    }
                    continue;
                }
                if is_head {
                    let (wake, delay) = queue.next_wake(&head, credit, &observed);
                    (wake, Some(TokioInstant::from_std(now) + delay))
                } else {
                    queue.park(ticket.1, &waiter);
                    (Some(head), None)
                }
            };
            if let Some(w) = wake {
                w.wake.notify_one();
            }
            if let Some(at) = deadline {
                tokio::select! { () = waiter.wake.notified() => {}, () = sleep_until(at) => {} }
            } else {
                waiter.wake.notified().await;
            }
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_state(&self) -> MutexGuard<'_, BucketState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn rate_for_test(&self) -> u64 {
        self.snapshot().bytes_per_sec
    }

    #[cfg(test)]
    fn snapshot(&self) -> BucketState {
        self.lock_state().clone()
    }

    fn load_active(&self, mut clock: impl FnMut() -> Instant) -> BucketState {
        loop {
            let observed = self.lock_state().clone();
            if observed.refilled_at.is_some() {
                return observed;
            }
            // Refill starts only after an observer sees the published rate.
            // The clock runs without the state lock held: test clocks re-enter
            // the bucket, and a plain `Mutex` is not reentrant.
            let now = clock();
            let mut state = self.lock_state();
            if state.refilled_at.is_none() {
                state.refilled_at = Some(now);
                state.generation += 1;
            }
        }
    }

    fn publish_balance(&self, observed: &BucketState, credit: u64, now: Instant) -> bool {
        let mut state = self.lock_state();
        if state.generation != observed.generation {
            return false;
        }
        state.credit = credit;
        state.refilled_at = Some(now);
        state.generation += 1;
        true
    }

    /// Publishes a new rate only if `observed` is still current; returns the new
    /// generation so the caller can date the frozen credit afterwards.
    fn try_publish_rate(
        &self,
        observed: &BucketState,
        bytes_per_sec: u64,
        burst_bytes: usize,
        credit: u64,
    ) -> Option<u64> {
        let mut state = self.lock_state();
        if state.generation != observed.generation {
            return None;
        }
        state.burst_bytes = burst_bytes;
        // An initially unlimited direction gets its full configured first burst.
        // Subsequent changes, even across a disabled period, preserve spent credit.
        state.credit = if !state.ever_limited && observed.burst_bytes != burst_bytes {
            state.capacity()
        } else {
            credit.min(state.capacity())
        };
        state.ever_limited |= bytes_per_sec != 0;
        state.bytes_per_sec = bytes_per_sec;
        self.unlimited.store(bytes_per_sec == 0, Ordering::Release);
        state.refilled_at = None;
        state.generation += 1;
        Some(state.generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_smaller_burst_allows_queued_exact_requests_to_finish_in_blocks() {
        let bucket = AtomicTokenBucket::new(1, MAX_BURST_BYTES);
        bucket.acquire(MAX_BURST_BYTES - MIN_BURST_BYTES).await;
        let request = bucket.acquire(2 * MIN_BURST_BYTES);
        tokio::pin!(request);
        tokio::select! {
            biased;
            () = &mut request => panic!("request should be waiting for credit"),
            () = std::future::ready(()) => {}
        }
        bucket.set_limits(1, 0);
        tokio::select! {
            biased;
            () = &mut request => panic!("the second block must still be charged"),
            () = std::future::ready(()) => {}
        }
        assert!(bucket.snapshot().credit < CREDIT_PER_BYTE);
        bucket.refund(MIN_BURST_BYTES);
        tokio::time::timeout(Duration::from_secs(1), request)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn burst_only_updates_clamp_credit_and_refunds_without_refilling() {
        let bucket = AtomicTokenBucket::new(1, MAX_BURST_BYTES);
        let old = bucket.snapshot();
        bucket.set_limits(1, 0);
        assert!(!bucket.publish_balance(&old, old.credit, Instant::now()));
        assert_eq!(
            bucket.snapshot().credit,
            MIN_BURST_BYTES as u64 * CREDIT_PER_BYTE
        );
        bucket.acquire(MIN_BURST_BYTES - 7).await;
        bucket.set_limits(1, usize::MAX);
        assert_eq!(bucket.acquire_up_to(usize::MAX).await, 7);
        bucket.refund(usize::MAX);
        assert_eq!(bucket.acquire_up_to(usize::MAX).await, MAX_BURST_BYTES);
    }

    #[test]
    fn a_paused_setter_cannot_refill_before_publication() {
        let bucket = AtomicTokenBucket::new(0, MIN_BURST_BYTES);
        let now = Instant::now();
        let initial = bucket.snapshot();
        assert!(bucket.publish_balance(&initial, 0, now));
        let published = now + Duration::from_secs(15);
        bucket.set_rate_with_clock(1, None, || {
            let state = bucket.snapshot();
            if state.bytes_per_sec == 0 {
                return now;
            }
            assert!(state.refilled_at.is_none());
            assert_eq!(state.credit_at(published), 0);
            bucket.load_active(|| published);
            published + Duration::from_secs(1)
        });
        let active = bucket.snapshot();
        assert_eq!(active.refilled_at, Some(published));
        let later = published + Duration::from_millis(500);
        assert_eq!(active.credit_at(later), CREDIT_PER_BYTE / 2);
    }

    #[test]
    fn affordable_stale_debit_cannot_consume_credit_after_reconfigure() {
        let bucket = AtomicTokenBucket::new(u64::MAX, MIN_BURST_BYTES);
        let now = Instant::now();
        let old = bucket.snapshot();
        bucket.set_rate_with_clock(1, None, || now);
        assert!(!bucket.publish_balance(&old, old.credit / 2, now));
        let current = bucket.snapshot();
        assert_eq!(current.credit, old.credit);
        assert!(bucket.publish_balance(&current, current.credit / 2, now));
        assert_eq!(bucket.snapshot().credit, old.credit / 2);
    }
}
