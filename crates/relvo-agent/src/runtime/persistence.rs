//! Persist verified wire messages in acceptance order. A full checkpoint
//! can close a gap, so a failed append must never stall the queue forever.
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::warn;

use super::AgentRuntime;
use crate::snapshot::{PersistRequest, SnapshotStore, SnapshotStoreError};

struct Pump {
    sender: mpsc::Sender<Arc<PersistRequest>>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
pub(super) struct Persistence {
    pump: Mutex<Option<Pump>>,
    checkpoint: Arc<AtomicBool>,
}

impl Persistence {
    pub(super) fn enqueue(&self, store: &Arc<SnapshotStore>, request: &PersistRequest) {
        if matches!(request, PersistRequest::None) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            warn!("persist requested outside a Tokio runtime; use persist_report_sync");
            return;
        };
        let mut guard = self
            .pump
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pump = guard.get_or_insert_with(|| {
            let (sender, mut receiver) = mpsc::channel(32);
            let store = store.clone();
            let checkpoint = self.checkpoint.clone();
            let task = handle.spawn(async move {
                while let Some(request) = receiver.recv().await {
                    if !persist_ordered(&store, &request).await {
                        checkpoint.store(true, Ordering::Release);
                    }
                }
            });
            Pump { sender, task }
        });
        // Bound retained signed payloads even during a prolonged disk outage.
        if pump.sender.try_send(Arc::new(request.clone())).is_err() {
            warn!("snapshot persistence queue unavailable; requesting a signed checkpoint");
            self.checkpoint.store(true, Ordering::Release);
        }
    }

    pub(super) async fn drain(&mut self, store: &SnapshotStore) -> io::Result<()> {
        let pump = self
            .pump
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(Pump { sender, mut task }) = pump {
            drop(sender);
            tokio::time::timeout(Duration::from_secs(5), &mut task)
                .await
                .map_err(|_| {
                    task.abort();
                    io::Error::new(io::ErrorKind::TimedOut, "snapshot persistence timed out")
                })?
                .map_err(io::Error::other)?;
        }
        if store.current().is_some_and(|s| !store.is_durable(&s)) {
            return Err(io::Error::other("current signed snapshot is not durable"));
        }
        Ok(())
    }
}

async fn persist_ordered(store: &Arc<SnapshotStore>, request: &Arc<PersistRequest>) -> bool {
    for delay in [0, 100, 400, 1000] {
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let store = store.clone();
        let request = request.clone();
        match tokio::task::spawn_blocking(move || store.persist(&request)).await {
            Ok(Ok(())) => return true,
            Ok(Err(error)) => {
                warn!(%error, "snapshot persist failed");
                if !matches!(error, SnapshotStoreError::Io(_)) {
                    break;
                }
            }
            Err(error) => {
                warn!(%error, "snapshot persistence task failed");
                break;
            }
        }
    }
    false
}

impl AgentRuntime {
    /// Called after traffic ACKs and on a periodic tick. The panel may have
    /// sent further deltas while our outgoing sample was blocked. Ask for
    /// its latest signed full instead of retaining an obsolete wire batch.
    pub fn snapshot_resync_due(&mut self) -> bool {
        let now = Instant::now();
        let udp_rebind = self
            .manager
            .as_ref()
            .is_some_and(relvo_core::engine::RuleManager::udp_rebind_due);
        if !self.link.is_connected()
            || (!udp_rebind
                && !self.retry_snapshot
                && !self.persistence.checkpoint.load(Ordering::Acquire))
            || self.next_snapshot_request.is_some_and(|at| now < at)
            || self.wal.pending_count() >= self.config.wal_config.max_pending_batches
        {
            return false;
        }
        if self.persistence.checkpoint.swap(false, Ordering::AcqRel)
            && self
                .store
                .current()
                .is_some_and(|s| !self.store.is_durable(&s))
        {
            self.retry_snapshot = true;
        }
        if !self.retry_snapshot && !udp_rebind {
            return false;
        }
        self.next_snapshot_request = Some(now + Duration::from_secs(5));
        true
    }
}
