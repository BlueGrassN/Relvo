//! Builds the shared per-direction rate buckets for a rule from its
//! `TcpConfig` bps fields.
//!
//! Wiring chain: `Rule.tcp.rate_up_bytes_per_sec` / `rate_down_bytes_per_sec` (operator config,
//! `0` = unlimited) -> [`stage`] (per `Active`
//! rule generation in `RuleManager::apply`; a replacement generation reuses
//! the previous owned pair; rate and burst changes happen only at commit)
//! -> `TcpConfig::rate_buckets` on the handler's `TcpModule` ->
//! `TcpModule::relay_direct` hands the pair to
//! `splice_bidirectional_tcp_paced`. A preset `rate_buckets` on the rule
//! config always wins, so callers can share one bucket pair across rules.

use std::sync::Arc;

use super::Active;
use crate::tcp::TcpConfig;
use crate::tcp::pacing::RateBuckets;

/// TCP relays keep their pair for their entire lifetime. Even an initially
/// unlimited rule needs one so the first limit reaches existing connections.
fn buckets_for(config: &TcpConfig) -> Arc<RateBuckets> {
    config.rate_buckets.clone().unwrap_or_else(|| {
        Arc::new(RateBuckets::new(
            config.rate_up_bytes_per_sec,
            config.rate_down_bytes_per_sec,
            config.rate_burst_bytes,
        ))
    })
}

/// Arc ownership is derived from the rule's source, not from pointer
/// identity against a preset. Never hand a caller-owned pair to the retuner.
pub(super) fn managed_pair(active: &Active) -> Option<&Arc<RateBuckets>> {
    if active.rule.tcp.rate_buckets.is_none() {
        active.rates.as_ref()
    } else {
        None
    }
}

pub(super) struct RateUpdate {
    pair: Arc<RateBuckets>,
    upload_bps: u64,
    download_bps: u64,
    burst_bytes: usize,
}

impl RateUpdate {
    pub(super) fn publish(self) {
        self.pair
            .upload
            .set_limits(self.upload_bps, self.burst_bytes);
        self.pair
            .download
            .set_limits(self.download_bps, self.burst_bytes);
    }
}

/// Select the pair without mutating it, and describe any pending rate change.
/// A caller preset always wins; a shared managed pair preserves live credit.
pub(super) fn stage(
    previous: Option<&Arc<RateBuckets>>,
    config: &TcpConfig,
    policy: Option<&Arc<dyn crate::guard::FlowPolicy>>,
) -> (Option<Arc<RateBuckets>>, Option<RateUpdate>) {
    if config.rate_buckets.is_none()
        && let Some(pair) = previous
        && pair.upload.uses(policy)
    {
        return (
            Some(pair.clone()),
            Some(RateUpdate {
                pair: pair.clone(),
                upload_bps: config.rate_up_bytes_per_sec,
                download_bps: config.rate_down_bytes_per_sec,
                burst_bytes: config.rate_burst_bytes,
            }),
        );
    }
    if let Some(policy) = policy {
        let bucket = |rate, upload| {
            Arc::new(
                crate::ratelimit::AtomicTokenBucket::new(rate, config.rate_burst_bytes)
                    .with_policy(policy.clone(), upload),
            )
        };
        return (
            Some(Arc::new(RateBuckets {
                upload: bucket(config.rate_up_bytes_per_sec, true),
                download: bucket(config.rate_down_bytes_per_sec, false),
            })),
            None,
        );
    }
    (Some(buckets_for(config)), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_reuses_the_original_pair_without_publishing_rates() {
        let first = TcpConfig {
            rate_up_bytes_per_sec: 1_000,
            rate_down_bytes_per_sec: 2_000,
            ..TcpConfig::default()
        };
        let buckets = buckets_for(&first);
        let second = TcpConfig {
            rate_up_bytes_per_sec: 0,
            rate_down_bytes_per_sec: 500,
            ..TcpConfig::default()
        };
        let (reused, pending) = stage(Some(&buckets), &second, None);
        let reused = reused.unwrap();
        assert!(Arc::ptr_eq(&buckets, &reused));
        assert!(Arc::ptr_eq(&buckets.upload, &reused.upload));
        assert!(Arc::ptr_eq(&buckets.download, &reused.download));
        assert_eq!(reused.upload.rate_for_test(), 1_000);
        assert_eq!(reused.download.rate_for_test(), 2_000);
        pending.unwrap().publish();
        assert_eq!(reused.upload.rate_for_test(), 0);
        assert_eq!(reused.download.rate_for_test(), 500);
    }

    #[test]
    fn first_limit_and_later_updates_reach_the_initially_unlimited_pair() {
        let unlimited = TcpConfig::default();
        let (pair, pending) = stage(None, &unlimited, None);
        let live = pair.unwrap();
        assert!(pending.is_none());
        assert!(live.upload.is_unlimited() && live.download.is_unlimited());
        let limited = TcpConfig {
            rate_up_bytes_per_sec: 100,
            rate_burst_bytes: 1024 * 1024,
            ..TcpConfig::default()
        };
        for config in [&limited, &unlimited, &limited] {
            let before = live.upload.burst_bytes();
            let (next, change) = stage(Some(&live), config, None);
            assert!(Arc::ptr_eq(&live, &next.unwrap()));
            assert_ne!(live.upload.rate_for_test(), config.rate_up_bytes_per_sec);
            assert_eq!(live.upload.burst_bytes(), before);
            assert_eq!(live.download.burst_bytes(), before);
            change.unwrap().publish();
            let burst = config.rate_burst_bytes.max(256 * 1024);
            assert_eq!(live.upload.burst_bytes(), burst);
            assert_eq!(live.download.burst_bytes(), burst);
            assert_eq!(live.upload.rate_for_test(), config.rate_up_bytes_per_sec);
            assert_eq!(
                live.upload.is_unlimited(),
                config.rate_up_bytes_per_sec == 0
            );
            assert!(live.download.is_unlimited());
        }
    }
}
