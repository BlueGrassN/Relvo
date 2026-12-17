use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use relvo_core::ratelimit::AtomicTokenBucket;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use tokio::time::timeout;

const BURST: usize = 256 * 1024;

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn poll_with<F: Future>(future: Pin<&mut F>, wakes: &Arc<Wakes>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(&Waker::from(wakes.clone())))
}

#[tokio::test]
async fn an_unpolled_invitation_does_not_block_the_next_short_waiter() {
    let bucket = AtomicTokenBucket::new(1, BURST);
    bucket.acquire(BURST - 64).await;
    let mut head = Box::pin(bucket.acquire(BURST));
    let mut first = Box::pin(bucket.acquire_up_to(8));
    let mut second = Box::pin(bucket.acquire(8));
    let first_wakes = Arc::<Wakes>::default();
    let second_wakes = Arc::<Wakes>::default();
    assert!(poll_with(head.as_mut(), &Arc::default()).is_pending());
    assert!(poll_with(first.as_mut(), &first_wakes).is_pending());
    // A second registration can leave an extra Notify permit for the head.
    let mut parked = Box::pin(bucket.acquire_up_to(8));
    assert!(poll_with(parked.as_mut(), &Arc::default()).is_pending());
    assert!(poll_with(second.as_mut(), &second_wakes).is_pending());
    assert!(poll_with(head.as_mut(), &Arc::default()).is_pending());
    assert_eq!(first_wakes.0.load(Ordering::Relaxed), 1);
    timeout(Duration::from_secs(2), async {
        tokio::select! {
            () = &mut head => panic!("large block completed"),
            () = &mut second => {},
        }
    })
    .await
    .unwrap();
    assert_eq!(poll_with(first.as_mut(), &first_wakes), Poll::Ready(8));
}

#[tokio::test]
async fn canceling_the_head_preserves_an_unpolled_followers_arrival_order() {
    let bucket = AtomicTokenBucket::new(1, BURST);
    bucket.acquire(BURST - 64).await;
    let wakes = Arc::<Wakes>::default();
    let mut head = Box::pin(bucket.acquire(BURST));
    let mut follower = Box::pin(bucket.acquire(32));
    assert!(poll_with(head.as_mut(), &Arc::default()).is_pending());
    assert!(poll_with(follower.as_mut(), &wakes).is_pending());
    assert!(poll_with(head.as_mut(), &Arc::default()).is_pending());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    drop(head);
    let mut newcomer = Box::pin(bucket.acquire(64));
    assert!(poll_with(newcomer.as_mut(), &Arc::default()).is_pending());
    assert!(poll_with(follower.as_mut(), &wakes).is_ready());
    assert!(poll_with(newcomer.as_mut(), &Arc::default()).is_pending());
    drop(newcomer);
    assert_eq!(bucket.acquire_up_to(BURST).await, 32);
}

#[tokio::test]
async fn a_late_invitation_requeues_when_its_share_has_been_spent() {
    let bucket = AtomicTokenBucket::new(1, BURST);
    bucket.acquire(BURST - 64).await;
    let wakes = Arc::default();
    let mut head = Box::pin(bucket.acquire(BURST));
    let mut first = Box::pin(bucket.acquire(32));
    let mut second = Box::pin(bucket.acquire(32));
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    assert!(poll_with(first.as_mut(), &wakes).is_pending());
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    assert!(poll_with(second.as_mut(), &wakes).is_pending());
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    assert!(poll_with(second.as_mut(), &wakes).is_ready());
    assert!(poll_with(first.as_mut(), &wakes).is_pending());
    drop(head);
    assert!(poll_with(first.as_mut(), &wakes).is_ready());
}

#[tokio::test]
async fn canceling_the_head_releases_protected_credit_and_hands_off() {
    let bucket = AtomicTokenBucket::new(1, BURST);
    bucket.acquire(BURST - 64).await;
    let wakes = Arc::default();
    let mut head = Box::pin(bucket.acquire(BURST));
    let mut short = Box::pin(bucket.acquire_up_to(64));
    let mut successor = Box::pin(bucket.acquire(32));
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    assert!(poll_with(short.as_mut(), &wakes).is_pending());
    assert!(poll_with(successor.as_mut(), &wakes).is_pending());
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    assert_eq!(poll_with(short.as_mut(), &wakes), Poll::Ready(32));
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    drop(head);
    assert!(poll_with(successor.as_mut(), &wakes).is_ready());
    assert!(poll_with(Box::pin(bucket.acquire(1)).as_mut(), &wakes).is_pending());
}

#[tokio::test]
async fn ordinary_refill_wakes_one_and_unlimited_wakes_every_waiter() {
    let bucket = AtomicTokenBucket::new(1, BURST);
    bucket.acquire(BURST).await;
    let mut waiters = Vec::new();
    for _ in 0..16 {
        let wakes = Arc::<Wakes>::default();
        let mut future = Box::pin(bucket.acquire(1));
        assert!(poll_with(future.as_mut(), &wakes).is_pending());
        waiters.push((future, wakes));
    }
    let (head, followers) = waiters.split_first_mut().unwrap();
    assert!(poll_with(head.0.as_mut(), &head.1).is_pending());
    head.1.0.store(0, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(head.1.0.swap(0, Ordering::Relaxed) > 0);
    for (_, wakes) in followers {
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    }
    // A fresh timer for a still-unaffordable head distinguishes publication
    // from the prior refill. Cancel this cohort and register the long blocks.
    drop(waiters);
    let mut head = Box::pin(bucket.acquire(BURST));
    let mut next = Box::pin(bucket.acquire(BURST));
    let head_wakes = Arc::<Wakes>::default();
    let next_wakes = Arc::<Wakes>::default();
    assert!(poll_with(head.as_mut(), &head_wakes).is_pending());
    assert!(poll_with(next.as_mut(), &next_wakes).is_pending());
    assert!(poll_with(head.as_mut(), &head_wakes).is_pending());
    head_wakes.0.store(0, Ordering::Relaxed);
    bucket.set_rate_bps(2);
    assert!(head_wakes.0.load(Ordering::Relaxed) > 0);
    assert_eq!(next_wakes.0.load(Ordering::Relaxed), 0);
    assert!(poll_with(head.as_mut(), &head_wakes).is_pending());
    head_wakes.0.store(0, Ordering::Relaxed);
    bucket.set_rate_bps(0);
    assert!(head_wakes.0.load(Ordering::Relaxed) > 0);
    assert!(next_wakes.0.load(Ordering::Relaxed) > 0);
    assert!(poll_with(next.as_mut(), &next_wakes).is_ready());
    assert!(poll_with(head.as_mut(), &head_wakes).is_ready());
}

#[derive(Default)]
struct TimerWake(tokio::sync::Notify);

impl Wake for TimerWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

#[tokio::test]
async fn head_timer_waits_for_the_followers_share_and_preserves_credit() {
    let bucket = AtomicTokenBucket::new(1, BURST);
    bucket.acquire(BURST).await;
    let wakes = Arc::default();
    let mut head = Box::pin(bucket.acquire(64));
    let mut follower = Box::pin(bucket.acquire(16));
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    assert!(poll_with(follower.as_mut(), &wakes).is_pending());
    let start = Instant::now();
    bucket.set_rate_bps(64);
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    let timer = Arc::<TimerWake>::default();
    let timer_waker = Waker::from(timer.clone());
    let mut cx = Context::from_waker(&timer_waker);
    assert!(head.as_mut().poll(&mut cx).is_pending());
    timeout(Duration::from_secs(2), timer.0.notified())
        .await
        .unwrap();
    assert!(start.elapsed() >= Duration::from_millis(450));
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    assert!(poll_with(follower.as_mut(), &wakes).is_ready());
    let mut stream = Box::pin(async {
        loop {
            bucket.acquire_up_to(64).await;
        }
    });
    timeout(Duration::from_secs(3), async {
        tokio::select! { () = &mut head => {}, () = &mut stream => unreachable!() }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn affordable_cohort_progresses_past_large_waiters_and_cleans_up_in_reverse() {
    const COUNT: usize = 4096;
    let bucket = AtomicTokenBucket::new(1, BURST);
    bucket.acquire(BURST - 2 * COUNT).await;
    let wakes = Arc::default();
    let mut head = Box::pin(bucket.acquire(BURST));
    assert!(poll_with(head.as_mut(), &wakes).is_pending());
    let mut large = Vec::new();
    let mut small = Vec::new();
    for _ in 0..COUNT {
        let mut blocked = Box::pin(bucket.acquire(BURST));
        let mut affordable = Box::pin(bucket.acquire(1));
        let blocked_wakes = Arc::<Wakes>::default();
        assert!(poll_with(blocked.as_mut(), &blocked_wakes).is_pending());
        assert!(poll_with(affordable.as_mut(), &wakes).is_pending());
        large.push((blocked, blocked_wakes));
        small.push(affordable);
    }
    for mut affordable in small {
        assert!(poll_with(head.as_mut(), &wakes).is_pending());
        assert!(poll_with(affordable.as_mut(), &wakes).is_ready());
    }
    assert!(large.iter().all(|(_, w)| w.0.load(Ordering::Relaxed) == 0));
    bucket.set_rate_bps(0);
    for (mut blocked, w) in large.into_iter().rev() {
        assert_eq!(w.0.load(Ordering::Relaxed), 1);
        assert!(poll_with(blocked.as_mut(), &w).is_ready());
    }
    assert!(poll_with(head.as_mut(), &wakes).is_ready());
}

struct Reenter {
    bucket: Arc<AtomicTokenBucket>,
    rate: AtomicUsize,
}

impl Wake for Reenter {
    fn wake(self: Arc<Self>) {
        let rate = self.rate.swap(0, Ordering::Relaxed);
        if rate != 0 {
            self.bucket.set_rate_bps(rate as u64);
        }
    }
}

#[test]
fn notifications_allow_synchronous_reconfiguration() {
    let (finished, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let bucket = Arc::new(AtomicTokenBucket::new(1, BURST));
            bucket.acquire(BURST - 64).await;
            let probe = Arc::new(Reenter {
                bucket: bucket.clone(),
                rate: AtomicUsize::new(0),
            });
            let waker = Waker::from(probe.clone());
            let mut cx = Context::from_waker(&waker);
            let mut head = Box::pin(bucket.acquire(BURST));
            assert!(head.as_mut().poll(&mut cx).is_pending());
            probe.rate.store(2, Ordering::Relaxed);
            let mut next = Box::pin(bucket.acquire(BURST));
            assert!(poll_with(next.as_mut(), &Arc::default()).is_pending());
            assert_eq!(probe.rate.load(Ordering::Relaxed), 0);
            assert!(head.as_mut().poll(&mut cx).is_pending());
            probe.rate.store(3, Ordering::Relaxed);
            drop(next);
            assert_eq!(probe.rate.load(Ordering::Relaxed), 0);
            let mut short = Box::pin(bucket.acquire(1));
            assert!(short.as_mut().poll(&mut cx).is_pending());
            probe.rate.store(4, Ordering::Relaxed);
            assert!(head.as_mut().poll(&mut cx).is_pending());
            assert_eq!(probe.rate.load(Ordering::Relaxed), 0);
            assert!(short.as_mut().poll(&mut cx).is_ready());
            assert!(head.as_mut().poll(&mut cx).is_pending());
            probe.rate.store(5, Ordering::Relaxed);
            bucket.set_rate_bps(6);
            assert_eq!(probe.rate.load(Ordering::Relaxed), 0);
            assert!(head.as_mut().poll(&mut cx).is_pending());
            probe.rate.store(7, Ordering::Relaxed);
            bucket.set_rate_bps(0);
            assert_eq!(probe.rate.load(Ordering::Relaxed), 0);
        });
        finished.send(()).unwrap();
    });
    result.recv_timeout(Duration::from_secs(5)).unwrap();
}

#[tokio::test]
async fn bounded_grants_handle_zero_extremes_and_residual_credit() {
    let bucket = AtomicTokenBucket::new(1, BURST);
    assert_eq!(bucket.acquire_up_to(0).await, 0);
    bucket.acquire(BURST - 7).await;
    assert_eq!(bucket.acquire_up_to(3).await, 3);
    assert_eq!(bucket.acquire_up_to(usize::MAX).await, 4);
    assert_eq!(bucket.acquire_up_to(0).await, 0);

    let bucket = AtomicTokenBucket::new(u64::MAX, usize::MAX);
    assert_eq!(bucket.acquire_up_to(usize::MAX).await, bucket.burst_bytes());
    bucket.set_rate_bps(0);
    assert_eq!(bucket.acquire_up_to(usize::MAX).await, bucket.burst_bytes());
    assert_eq!(bucket.acquire_up_to(1).await, 1);
}

#[tokio::test]
async fn low_rate_delivers_the_first_byte_for_a_large_request() {
    let bucket = AtomicTokenBucket::new(4, BURST);
    let start = Instant::now();
    bucket.acquire(BURST).await;
    let granted = timeout(Duration::from_secs(2), bucket.acquire_up_to(BURST))
        .await
        .unwrap();
    assert!(granted > 0);
    assert!(granted as u128 <= start.elapsed().as_nanos() * 4 / 1_000_000_000);
}

#[tokio::test]
async fn empty_fast_bucket_wakes_for_a_batch() {
    let bucket = AtomicTokenBucket::new(4_000, BURST);
    bucket.acquire(BURST).await;
    // A preempted task may find whole bytes already available. Measure the
    // first grant that actually has to wait for a timer.
    for _ in 0..32 {
        let pending = bucket.acquire_up_to(BURST);
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => continue,
            () = std::future::ready(()) => {},
        }
        let grant = timeout(Duration::from_secs(1), pending).await.unwrap();
        assert!(grant >= 40);
        return;
    }
    panic!("bucket never waited for refill");
}

#[tokio::test]
async fn hot_change_to_unlimited_wakes_a_bounded_waiter() {
    let bucket = Arc::new(AtomicTokenBucket::new(1, BURST));
    bucket.acquire(BURST).await;
    let setter = Arc::clone(&bucket);
    let change = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        setter.set_rate_bps(0);
    });
    let start = Instant::now();
    assert_eq!(
        timeout(Duration::from_secs(2), bucket.acquire_up_to(usize::MAX))
            .await
            .unwrap(),
        BURST
    );
    assert!(start.elapsed() < Duration::from_millis(750));
    change.await.unwrap();
    bucket.set_rate_bps(1);
    assert!(
        timeout(Duration::from_millis(10), bucket.acquire_up_to(1))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn canceling_a_bounded_wait_leaves_the_next_refill_available() {
    let bucket = AtomicTokenBucket::new(4, BURST);
    bucket.acquire(BURST).await;
    for _ in 0..8 {
        let pending = bucket.acquire_up_to(BURST);
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => panic!("empty bucket granted a byte"),
            () = std::future::ready(()) => {},
        }
    }
    timeout(Duration::from_secs(1), bucket.acquire(1))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_exact_and_bounded_grants_share_one_balance() {
    let bucket = Arc::new(AtomicTokenBucket::new(1, BURST));
    let barrier = Arc::new(Barrier::new(8));
    let mut workers = JoinSet::new();
    for i in 0..8 {
        let bucket = Arc::clone(&bucket);
        let barrier = Arc::clone(&barrier);
        workers.spawn(async move {
            barrier.wait().await;
            if i % 2 == 0 {
                bucket.acquire(BURST / 8).await;
                BURST / 8
            } else {
                bucket.acquire_up_to(BURST / 8).await
            }
        });
    }
    let grants = timeout(Duration::from_secs(2), workers.join_all())
        .await
        .unwrap();
    assert_eq!(grants.iter().sum::<usize>(), BURST);
    assert!(
        timeout(Duration::from_millis(20), bucket.acquire_up_to(1))
            .await
            .is_err()
    );
}
