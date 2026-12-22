//! One independently retuned bucket pair per signed user at this node.
//! Weak references preserve credit across rule churn as long as any old
//! session can still consume the budget.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Weak},
};

use super::FlowPolicy;
use crate::{ConnPermit, CoreError, ratelimit::AtomicTokenBucket, tcp::pacing::RateBuckets};
use async_trait::async_trait;
use uuid::Uuid;

#[derive(Default)]
pub struct UserBudgets {
    users: HashMap<Uuid, Weak<RateBuckets>>,
    policies: HashMap<Uuid, Weak<Layer>>,
}

impl UserBudgets {
    pub fn prune(&mut self) {
        self.users.retain(|_, v| v.strong_count() > 0);
        self.policies.retain(|_, v| v.strong_count() > 0);
    }

    pub fn policy(
        &mut self,
        user: Uuid,
        rule: Uuid,
        rates: [u64; 2],
        extra: Option<Arc<dyn FlowPolicy>>,
    ) -> Arc<dyn FlowPolicy> {
        let buckets = self.users.get(&user).and_then(Weak::upgrade).map_or_else(
            || {
                let pair = Arc::new(RateBuckets::new(rates[0], rates[1], 262_144));
                self.users.insert(user, Arc::downgrade(&pair));
                pair
            },
            |pair| {
                pair.upload.set_rate_bps(rates[0]);
                pair.download.set_rate_bps(rates[1]);
                pair
            },
        );
        if let Some(old) = self.policies.get(&rule).and_then(Weak::upgrade)
            && Arc::ptr_eq(&old.buckets, &buckets)
            && match (&old.extra, &extra) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
        {
            return old;
        }
        let layer = Arc::new(Layer { buckets, extra });
        self.policies.insert(rule, Arc::downgrade(&layer));
        layer
    }
}

struct Slot;
impl ConnPermit for Slot {}

#[derive(Debug)]
struct Layer {
    buckets: Arc<RateBuckets>,
    extra: Option<Arc<dyn FlowPolicy>>,
}
impl Layer {
    fn bucket(&self, upload: bool) -> &AtomicTokenBucket {
        if upload {
            &self.buckets.upload
        } else {
            &self.buckets.download
        }
    }
}

#[async_trait]
impl FlowPolicy for Layer {
    async fn admit(&self, ip: IpAddr, datagram: bool) -> Result<Box<dyn ConnPermit>, CoreError> {
        if let Some(hook) = &self.extra {
            hook.admit(ip, datagram).await
        } else {
            Ok(Box::new(Slot))
        }
    }

    fn unlimited(&self, upload: bool) -> bool {
        self.extra.is_none() && self.bucket(upload).is_unlimited()
    }

    fn allows_udp_batch(&self) -> bool {
        // The built-in Slot has no hooks. Never extend that guarantee to
        // additional policies, even if their own rates are unlimited.
        self.extra.is_none() && self.unlimited(true) && self.unlimited(false)
    }

    async fn debit(&self, upload: bool, bytes: usize, exact: bool) -> usize {
        struct Pending<'a>(&'a AtomicTokenBucket, usize);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                self.0.refund(self.1);
            }
        }
        let local = self.bucket(upload);
        let n = if exact {
            local.acquire(bytes).await;
            bytes
        } else {
            local.acquire_up_to(bytes).await
        };
        let Some(hook) = &self.extra else { return n };
        let mut refund = Pending(local, n);
        let count = hook.debit(upload, n, exact).await;
        refund.1 -= count;
        count
    }

    fn refund(&self, upload: bool, bytes: usize) {
        self.bucket(upload).refund(bytes);
        if let Some(hook) = &self.extra {
            hook.refund(upload, bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn shared_hot_user_budget_is_per_node_and_direction() {
        let user = Uuid::new_v4();
        let rule = Uuid::new_v4();
        let mut node = UserBudgets::default();
        let first = node.policy(user, rule, [0, 0], None);
        assert!(first.unlimited(true));
        let peer = node.policy(user, Uuid::new_v4(), [1, 1], None);
        assert!(!first.unlimited(true));
        let audit = node.policy(user, rule, [1, 1], None);
        assert!(Arc::ptr_eq(&audit, &first));
        assert_eq!(first.debit(true, 262_144, true).await, 262_144);
        assert!(
            timeout(Duration::from_millis(20), peer.debit(true, 1, false))
                .await
                .is_err()
        );
        let independent = UserBudgets::default().policy(user, rule, [1, 1], None);
        let unrelated = node.policy(Uuid::new_v4(), Uuid::new_v4(), [1, 1], None);
        timeout(Duration::from_millis(200), async {
            assert_eq!(independent.debit(true, 1, false).await, 1);
            assert_eq!(unrelated.debit(true, 1, false).await, 1);
            assert_eq!(peer.debit(false, 1, false).await, 1);
            first.refund(true, 1);
            assert_eq!(peer.debit(true, 1, false).await, 1);
            let restored = node.policy(user, rule, [0, 0], None);
            assert!(Arc::ptr_eq(&first, &restored));
            assert!(peer.unlimited(true));
        })
        .await
        .unwrap();
    }
}
