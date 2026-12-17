use std::sync::Arc;
use std::time::Duration;

use relvo_core::ratelimit::AtomicTokenBucket;
use relvo_sys_io::RelayGrant;
use tokio::time::timeout;

#[cfg(target_os = "linux")]
#[path = "ratelimit_cutoff/accuracy.rs"]
mod accuracy;

const BURST: usize = 256 * 1024;

#[tokio::test]
async fn refunded_credit_is_available_without_waiting() {
    let bucket = Arc::new(AtomicTokenBucket::new(1, BURST));
    bucket.acquire(BURST).await;
    assert!(
        timeout(Duration::from_millis(20), bucket.acquire_up_to(1))
            .await
            .is_err(),
        "exhausted bucket granted a byte"
    );
    bucket.refund(64);
    assert_eq!(
        timeout(Duration::from_millis(50), bucket.acquire_up_to(64))
            .await
            .unwrap(),
        64
    );
}

#[tokio::test]
async fn dropped_relay_grant_refunds_unused_bytes() {
    let bucket = Arc::new(AtomicTokenBucket::new(1, BURST));
    bucket.acquire(BURST).await;
    let refund_bucket = bucket.clone();
    {
        let _grant = RelayGrant::new(32, Some(move |unused| refund_bucket.refund(unused)));
    }
    assert_eq!(
        timeout(Duration::from_millis(50), bucket.acquire_up_to(32))
            .await
            .unwrap(),
        32
    );
}

#[tokio::test]
async fn refund_is_capped_at_burst_and_safe_when_unlimited() {
    let bucket = Arc::new(AtomicTokenBucket::new(1, BURST));
    bucket.acquire(BURST).await;
    bucket.refund(usize::MAX);
    assert_eq!(
        timeout(Duration::from_secs(2), bucket.acquire_up_to(BURST))
            .await
            .unwrap(),
        BURST
    );

    let unlimited = AtomicTokenBucket::new(0, BURST);
    unlimited.refund(128);
    assert_eq!(unlimited.acquire_up_to(128).await, 128);
    unlimited.refund(0);
}
