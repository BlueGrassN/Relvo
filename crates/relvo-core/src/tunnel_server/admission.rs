//! Snapshot admission boundary for incoming tunnels. The generation is minted by
//! the local runtime, never by a frame. Already admitted flows retain their rule's
//! cutoff signal across unrelated rotations; a pending handshake has no such lease.
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{CoreError, denied};

struct Entry {
    signal: Arc<CancellationToken>,
    leases: usize,
}

type Live = Arc<Mutex<HashMap<Uuid, Entry>>>;

/// Single owner of the admission clock. Give each immutable server a stamp, then
/// retire it synchronously when a verified replacement is committed.
#[derive(Default)]
pub struct TunnelAdmissionControl {
    epoch: AdmissionEpoch,
}

impl TunnelAdmissionControl {
    #[must_use]
    pub fn stamp(&self) -> AdmissionEpoch {
        self.epoch.clone()
    }

    /// Close old admissions and cancel only the selected already-admitted flows.
    /// Removing the entry before releasing the lock gives new arrivals a fresh signal.
    pub fn advance(&mut self, terminate: impl Fn(Uuid) -> bool) {
        let mut live = self
            .epoch
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.epoch.closed.cancel();
        live.retain(|id, entry| {
            if terminate(*id) {
                entry.signal.cancel();
                false
            } else {
                true
            }
        });
        self.epoch.closed = CancellationToken::new();
    }

    pub fn shutdown(&mut self) {
        self.advance(|_| true);
        self.epoch.closed.cancel();
    }
}

// If an embedding application drops its runtime without an explicit async shutdown,
// do not leave detached connection tasks serving abandoned authorization.
impl Drop for TunnelAdmissionControl {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Generation-specific handle coupled to an immutable policy by the caller.
#[derive(Clone, Default)]
pub struct AdmissionEpoch {
    closed: CancellationToken,
    live: Live,
}

impl AdmissionEpoch {
    pub(super) async fn while_current<F, T>(&self, pending: F) -> Result<T, CoreError>
    where
        F: Future<Output = Result<T, CoreError>>,
    {
        tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(denied("superseded tunnel admission")),
            result = pending => result,
        }
    }

    fn enter(&self, rule: Uuid) -> Result<Lease, CoreError> {
        let mut live = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.closed.is_cancelled() {
            return Err(denied("superseded tunnel admission"));
        }
        let entry = live.entry(rule).or_insert_with(|| Entry {
            signal: Arc::new(CancellationToken::new()),
            leases: 0,
        });
        entry.leases += 1;
        Ok(Lease {
            live: self.live.clone(),
            rule,
            signal: entry.signal.clone(),
        })
    }

    pub(super) async fn run<F>(&self, rule: Uuid, flow: F) -> Result<(), CoreError>
    where
        F: Future<Output = Result<(), CoreError>>,
    {
        let lease = self.enter(rule)?;
        tokio::select! {
            biased;
            () = lease.signal.cancelled() => Err(denied("tunnel rule force-terminated")),
            result = flow => result,
        }
    }
}

// Map lifetime is tied to the number of live server permits, not accumulated
// UUIDs. A retired lease cannot remove the entry allocated for a later generation.
struct Lease {
    live: Live,
    rule: Uuid,
    signal: Arc<CancellationToken>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut live = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = live.get_mut(&self.rule)
            && Arc::ptr_eq(&entry.signal, &self.signal)
        {
            entry.leases -= 1;
            if entry.leases == 0 {
                live.remove(&self.rule);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rotation_closes_old_admissions_but_only_force_cuts_existing_rules() {
        let mut control = TunnelAdmissionControl::default();
        let first = control.stamp();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let admitted_a = first.enter(a).unwrap();
        let admitted_b = first.enter(b).unwrap();
        control.advance(|_| false);
        let second = control.stamp();
        assert!(
            first
                .while_current(std::future::pending::<Result<(), CoreError>>())
                .await
                .is_err()
        );
        assert!(first.enter(a).is_err());
        assert!(!admitted_a.signal.is_cancelled());
        let later_a = second.enter(a).unwrap();
        control.advance(|rule| rule == a);
        assert!(admitted_a.signal.is_cancelled() && later_a.signal.is_cancelled());
        assert!(!admitted_b.signal.is_cancelled());
        let replacement = control.stamp().enter(a).unwrap();
        drop(admitted_a);
        drop(later_a);
        assert_eq!(first.live.lock().unwrap().len(), 2);
        assert!(!replacement.signal.is_cancelled());
        drop(replacement);
        drop(admitted_b);
        assert!(first.live.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn committed_force_cutoff_interrupts_an_admitted_future_without_more_io() {
        let mut control = TunnelAdmissionControl::default();
        let first = control.stamp();
        let rule = Uuid::new_v4();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            first
                .run(rule, async {
                    tx.send(()).unwrap();
                    std::future::pending().await
                })
                .await
        });
        rx.await.unwrap();
        control.advance(|id| id == rule);
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), worker)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(CoreError::PolicyDenied(_))));
    }
}
