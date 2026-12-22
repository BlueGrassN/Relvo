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

pub(crate) struct Prior {
    task: JoinHandle<()>,
    from_drain: bool,
}

type Start = Box<dyn FnOnce(&TaskTracker, Option<Prior>) -> (PortDispatcher, Option<Ready>) + Send>;

pub(crate) enum Change {
    Update(Box<dyn FnOnce() + Send>),
    Start(Start),
}

pub(crate) struct Binding {
    queue: Mutex<Weak<UdpSocket>>,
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
    ) -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(queue),
            stop,
            credit,
        })
    }

    pub(super) fn restart(&self, listener: Weak<UdpSocket>) {
        *self.queue.lock().unwrap_or_else(PoisonError::into_inner) = listener;
    }

    /// Pin the primary socket until its siblings have all closed. Serialize
    /// its final close with `duplicate()` so a concurrent handover either
    /// inherits a live socket or finds the address free to bind.
    pub(super) async fn run_direct(
        &self,
        group: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        let primary = self.listener();
        let result = group.await;
        let _guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        drop(primary);
        result
    }

    fn listener(&self) -> Option<Arc<UdpSocket>> {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade()
    }

    fn duplicate(&self) -> io::Result<Option<std::net::UdpSocket>> {
        self.listener()
            .map(|live| SockRef::from(live.as_ref()).try_clone().map(Into::into))
            .transpose()
    }

    /// An empty worker can stop reading its queue while other workers drain
    /// existing clients. Discard those unadmitted datagrams before reporting
    /// the new route ready. The new Tokio registration may not be readable
    /// yet, so read the nonblocking socket directly.
    async fn discard_pending(&self) {
        let Some(listener) = self.listener() else {
            return;
        };
        let socket = SockRef::from(listener.as_ref());
        let mut byte = [std::mem::MaybeUninit::uninit()];
        // Bound work under continuous traffic. Linux charges each datagram
        // at least one cache line, even for an empty payload.
        let limit = socket.recv_buffer_size().unwrap_or(512 * 1024) / 64 + 1;
        for i in 1..=limit {
            match socket.recv(&mut byte) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    tracing::warn!(%error, "could not clear the retiring UDP queue");
                    break;
                }
            }
            if i.is_multiple_of(128) {
                tokio::task::yield_now().await;
            }
        }
    }
}

impl PortDispatcher {
    // The direct worker group holds its binding through drain. Retaining only a
    // weak reference here lets the last queue permit expire with the worker.
    pub(crate) fn draining_direct(&self) -> Option<Weak<Binding>> {
        if matches!(self.slot, super::Publication::Udp(_)) {
            self.binding.as_ref().map(Arc::downgrade)
        } else {
            None
        }
    }
}

impl RuleManager {
    pub(super) fn prior_binding(&self, key: ListenerKey) -> Option<&Binding> {
        self.listeners
            .get(&key)
            .filter(|listener| listener.is_serving())
            .and_then(|listener| listener.binding.as_deref())
    }

    pub(super) fn prior_socket(&self, key: ListenerKey) -> io::Result<Option<std::net::UdpSocket>> {
        let Some(binding) = self.prior_binding(key) else {
            return Ok(None);
        };
        binding
            .duplicate()?
            .map(Some)
            .ok_or_else(|| io::Error::other("UDP listener unavailable during restart"))
    }

    pub(super) fn tunnel_socket(
        &self,
        key: ListenerKey,
    ) -> io::Result<(Option<std::net::UdpSocket>, Option<Arc<Lease>>)> {
        // An admitted handover can race the natural end of a drain. If the
        // socket has gone away, bind normally without inheriting its credit.
        if let Some(old) = self.draining_udp(key) {
            let socket = old.duplicate()?;
            let credit = socket.as_ref().and_then(|_| old.credit.clone());
            return Ok((socket, credit));
        }
        Ok((
            self.prior_socket(key)?,
            self.prior_binding(key).and_then(|b| b.credit.clone()),
        ))
    }

    pub(crate) fn install(
        &mut self,
        key: ListenerKey,
        change: Change,
        draining: Option<JoinHandle<()>>,
    ) -> Option<Ready> {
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
                let from_drain = draining.is_some();
                let prior = prior.or(draining).map(|task| Prior { task, from_drain });
                let (next, ready) = start(&self.tasks, prior);
                self.listeners.insert(key, next);
                ready
            }
        }
    }
}

/// The successor owns this wait. Cancelling an apply caller cannot leave a
/// former listener detached or allow two generations to read simultaneously.
pub(super) async fn wait_for_prior(prior: Prior, next: Option<&Binding>) {
    let mut task = prior.task;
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
    if prior.from_drain
        && let Some(binding) = next
    {
        binding.discard_pending().await;
    }
}
