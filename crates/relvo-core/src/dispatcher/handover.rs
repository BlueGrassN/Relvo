//! Preserve the kernel listener across a direct / tunnel change. Only the
//! staging path upgrades this weak reference. Packet handling never locks it.
use std::io;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use socket2::SockRef;
use tokio::{net::UdpSocket, sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{ListenerKey, PortDispatcher, RuleManager};
use crate::engine::udp_queues::Lease;

pub(crate) type Ready = oneshot::Receiver<()>;

type Start =
    Box<dyn FnOnce(&TaskTracker, Option<JoinHandle<()>>) -> (PortDispatcher, Option<Ready>) + Send>;

pub(crate) enum Change {
    Update(Box<dyn FnOnce() + Send>),
    Start(Start),
}

#[derive(Clone)]
pub(super) struct Binding {
    queue: Arc<Mutex<Weak<UdpSocket>>>,
    pub(super) stop: CancellationToken,
    // An inherited listener retains its increased receive buffer even
    // after its siblings stop, so keep exactly its own queue permit.
    pub(super) credit: Option<Arc<Lease>>,
}

impl Binding {
    pub(super) fn new(
        queue: Weak<UdpSocket>,
        stop: CancellationToken,
        credit: Option<Arc<Lease>>,
    ) -> Self {
        Self {
            queue: Arc::new(Mutex::new(queue)),
            stop,
            credit,
        }
    }

    pub(super) fn restart(&self, listener: Weak<UdpSocket>) {
        *self.queue.lock().unwrap_or_else(PoisonError::into_inner) = listener;
    }

    fn duplicate(&self) -> io::Result<std::net::UdpSocket> {
        let live = self
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade()
            .ok_or_else(|| io::Error::other("UDP listener unavailable during restart"))?;
        SockRef::from(live.as_ref()).try_clone().map(Into::into)
    }
}

impl RuleManager {
    pub(super) fn prior_binding(&self, key: ListenerKey) -> Option<&Binding> {
        self.listeners
            .get(&key)
            .filter(|listener| listener.is_serving())
            .and_then(|listener| listener.binding.as_ref())
    }

    pub(super) fn prior_socket(&self, key: ListenerKey) -> io::Result<Option<std::net::UdpSocket>> {
        self.prior_binding(key).map(Binding::duplicate).transpose()
    }

    pub(crate) fn install(&mut self, key: ListenerKey, change: Change) -> Option<Ready> {
        match change {
            Change::Update(update) => {
                update();
                None
            }
            Change::Start(start) => {
                let prior = self.listeners.remove(&key).map(|old| {
                    // A mode change revokes the old path. Retiring a removed
                    // key still uses the usual graceful UDP drain.
                    let stop = old.binding.as_ref().map(|binding| binding.stop.clone());
                    let task = old.retire();
                    if let Some(stop) = stop {
                        stop.cancel();
                    }
                    task
                });
                let (next, ready) = start(&self.tasks, prior);
                self.listeners.insert(key, next);
                ready
            }
        }
    }
}

/// The successor owns this wait. Cancelling an apply caller cannot leave a
/// former listener detached or allow two generations to read simultaneously.
pub(super) async fn wait_for_prior(mut task: JoinHandle<()>) {
    match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error,"outgoing dispatcher failed"),
        Err(error) => {
            tracing::error!(%error,"outgoing dispatcher exceeded its handover budget");
            task.abort();
            if let Err(error) = task.await
                && !error.is_cancelled()
            {
                tracing::error!(%error,"could not stop outgoing dispatcher");
            }
        }
    }
}
