//! Native ACME renewal timing and cancellation. At most one live order per
//! process. Attempts have a cumulative I/O deadline in `provision_acme_material`.
use std::time::Duration;

use tokio::sync::watch;

use super::{Renewal, provision_acme_material};
use crate::acme;

const RETRY_BASE: Duration = Duration::from_secs(60);
const RETRY_CAP: Duration = Duration::from_secs(3600);
const WALL_RECHECK: u64 = 300;

pub(super) async fn run<Fut: Future<Output = bool>>(
    renewal: Renewal,
    mut shutdown: watch::Receiver<bool>,
    permit_renewal: impl Fn() -> Fut,
) {
    loop {
        // Drop this reference before awaiting. The serving state alone owns
        // the current generation; retired material is retained by old streams.
        let (renew_at, expires_at) = {
            let current = renewal.live.snapshot();
            (acme::renewal_at(&current), current.not_after)
        };
        let spread = ((expires_at - renew_at) / 20).clamp(0, 300);
        let due = renew_at + i64::try_from(jitter(u64::try_from(spread).unwrap_or(0))).unwrap_or(0);
        if !wait_until(due, &mut shutdown).await {
            return;
        }

        let mut backoff = RETRY_BASE;
        loop {
            let next = tokio::select! {
                biased;
                _ = shutdown.wait_for(|stop| *stop) => return,
                next = async {
                    if !permit_renewal().await {
                        anyhow::bail!("domain binding does not currently permit an automatic order");
                    }
                    provision_acme_material(
                        &renewal.config, &renewal.dir, &renewal.challenges, Some(expires_at),
                    ).await
                } => next,
            };
            match next {
                Ok(identity) => {
                    let new_expiry = identity.not_after;
                    renewal.live.publish(identity);
                    tracing::info!(not_after_unix = new_expiry, "renewed live HTTPS identity");
                    // Even a CA returning unusually short-lived certificates
                    // cannot induce a tight success/reorder loop.
                    if !wait_for(RETRY_BASE, &mut shutdown).await {
                        return;
                    }
                    break;
                }
                Err(err) => {
                    let delay = delayed_retry(backoff);
                    tracing::warn!(
                        error = %err,
                        retry_in_secs = delay.as_secs(),
                        installed_expiry_unix = expires_at,
                        "HTTPS renewal failed; keeping the installed identity only while valid"
                    );
                    if !wait_for(delay, &mut shutdown).await {
                        return;
                    }
                    backoff = (backoff * 2).min(RETRY_CAP);
                }
            }
        }
    }
}

async fn wait_until(due: i64, rx: &mut watch::Receiver<bool>) -> bool {
    loop {
        if *rx.borrow() {
            return false;
        }
        let delta = due - chrono::Utc::now().timestamp();
        let Ok(secs) = u64::try_from(delta) else {
            return true;
        };
        if secs == 0 {
            return true;
        }
        // Tokio sleep is monotonic; periodically read actual UTC to account
        // for wall-clock steps without waking each handshake or second.
        if !wait_for(Duration::from_secs(secs.min(WALL_RECHECK)), rx).await {
            return false;
        }
    }
}

async fn wait_for(delay: Duration, rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        biased;
        _ = rx.wait_for(|stop| *stop) => false,
        () = tokio::time::sleep(delay) => true,
    }
}

fn jitter(max: u64) -> u64 {
    let random = uuid::Uuid::new_v4().as_u128();
    u64::try_from(random % (u128::from(max) + 1)).unwrap_or(0)
}

fn delayed_retry(base: Duration) -> Duration {
    // Randomize the upper half of bounded exponential backoff (30s..1h).
    let half = base.as_secs() / 2;
    Duration::from_secs(half + jitter(half))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_within_the_renewal_retry_band() {
        for attempt in [RETRY_BASE, RETRY_BASE * 2, RETRY_CAP] {
            for _ in 0..128 {
                let actual = delayed_retry(attempt);
                assert!(actual >= attempt / 2 && actual <= attempt);
            }
        }
    }

    #[tokio::test]
    async fn cancellation_cuts_off_a_long_retry_delay() {
        let (tx, mut rx) = watch::channel(false);
        tx.send_replace(true);
        assert!(!wait_for(RETRY_CAP, &mut rx).await);
    }
}
