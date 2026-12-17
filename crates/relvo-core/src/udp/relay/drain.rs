use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::{Id, JoinSet};
use tokio::time::{Instant, Interval, MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;

use super::{DirectSessions, UdpRelay, UdpReloadHandle};

impl UdpRelay {
    /// Registers every receive queue on the current Tokio runtime (I/O and time required).
    /// On error, the entire bound group is released before this call returns. On success,
    /// the future owns the group, but no worker starts or handles traffic until it is polled.
    /// Drop it unpolled to roll back, or spawn it on the same runtime to serve.
    pub fn prepare_with_drain(
        self,
        stop: CancellationToken,
        retire: CancellationToken,
    ) -> io::Result<impl Future<Output = io::Result<()>> + Send + 'static> {
        self.prepare_with_buffers(stop, retire, None, None)
            .map(|(_, run)| run)
    }

    pub(crate) fn prepare_with_buffers(
        self,
        stop: CancellationToken,
        retire: CancellationToken,
        session_buffer: Option<usize>,
        listener_rx: Option<usize>,
    ) -> io::Result<(
        std::sync::Weak<UdpSocket>,
        impl Future<Output = io::Result<()>> + Send + 'static,
    )> {
        Handle::try_current().map_err(io::Error::other)?;
        let queues = prepare_queues(self.sockets, self.capacity, |socket, cap| {
            // Respect an already large system default. Only the automatic
            // listener plan requests an increase, never connected sessions.
            if let Some(bytes) = listener_rx {
                let view = socket2::SockRef::from(&socket);
                if view.recv_buffer_size()? < bytes {
                    view.set_recv_buffer_size(bytes)?;
                }
            }
            PreparedQueue::new(socket, cap, session_buffer)
        })?;
        let primary = queues
            .first()
            .ok_or_else(|| io::Error::other("empty UDP queue group"))?;
        Ok((
            Arc::downgrade(&primary.listener),
            run_prepared(
                queues,
                self.routes,
                self.idle,
                stop,
                retire,
                self.drain_timeout,
            ),
        ))
    }

    /// Cancelling `retire` closes admission for new (peer, local address) associations.
    /// A first packet that passed the cancellation check may finish opening its session.
    /// Existing sessions keep forwarding under their original routes until idle
    /// expiry. If draining exceeds the drain timeout (default 30s), the supplied
    /// `stop` token is cancelled — pass a dedicated per-listener child token.
    ///
    /// Cancelling `stop` closes every session immediately. A fatal worker
    /// failure is recorded (siblings keep serving) and returned when the
    /// group exits. On return, reply tasks have exited and sockets are freed.
    pub async fn run_with_drain(
        self,
        stop: CancellationToken,
        retire: CancellationToken,
    ) -> io::Result<()> {
        if stop.is_cancelled() || retire.is_cancelled() {
            return Ok(());
        }
        self.prepare_with_drain(stop, retire)?.await
    }
}

struct PreparedQueue {
    listener: Arc<UdpSocket>,
    local: SocketAddr,
    ticks: Interval,
    sessions: DirectSessions,
}

impl PreparedQueue {
    fn new(
        socket: StdUdpSocket,
        capacity: NonZeroUsize,
        session_buffer: Option<usize>,
    ) -> io::Result<Self> {
        // Tokio panics rather than returning an error if a driver was not enabled.
        let (listener, mut ticks) = std::panic::catch_unwind(|| {
            let listener = UdpSocket::from_std(socket)?;
            Ok::<_, io::Error>((listener, interval(Duration::from_secs(1))))
        })
        .map_err(|_| io::Error::other("UDP relay requires Tokio I/O and time drivers"))??;
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let local = listener.local_addr()?;
        Ok(Self {
            listener: Arc::new(listener),
            local,
            ticks,
            sessions: DirectSessions::new(capacity, session_buffer),
        })
    }
}

fn prepare_queues(
    sockets: Vec<StdUdpSocket>,
    capacity: NonZeroUsize,
    mut prepare: impl FnMut(StdUdpSocket, NonZeroUsize) -> io::Result<PreparedQueue>,
) -> io::Result<Vec<PreparedQueue>> {
    let count = sockets.len();
    let cap = capacity.get();
    sockets
        .into_iter()
        .enumerate()
        .map(|(index, socket)| {
            let capacity = NonZeroUsize::new(cap / count + usize::from(index < cap % count))
                .ok_or(io::ErrorKind::InvalidInput)?;
            prepare(socket, capacity)
        })
        .collect()
}

async fn run_prepared(
    queues: Vec<PreparedQueue>,
    routes: UdpReloadHandle,
    idle: NonZeroU64,
    stop: CancellationToken,
    retire: CancellationToken,
    drain_timeout: Duration,
) -> io::Result<()> {
    // Cancellation may have happened after preparation but before the first poll.
    if stop.is_cancelled() || retire.is_cancelled() {
        return Ok(());
    }
    let mut workers = JoinSet::new();
    // One control slot per worker, addressed by spawn order, so a dead
    // worker loses only its own slot instead of closing every sibling.
    let mut controls: Vec<Option<mpsc::Sender<()>>> = Vec::new();
    let mut control_slots: HashMap<Id, usize> = HashMap::new();
    let mut reply_exits = Vec::new();
    // Keep even empty queues in the reuseport group until every worker exits.
    // Removing one socket can change the kernel's hash mapping for live peers.
    let mut listeners = Vec::with_capacity(queues.len());
    for queue in queues {
        listeners.push(queue.listener.clone());
        reply_exits.push(queue.sessions.reply_exits.clone());
        // Each worker receives at most one retirement message. Closing its channel
        // requests immediate cleanup, including while it is already draining.
        let (control, changes) = mpsc::channel(1);
        let spawned = workers.spawn(run_udp_worker(
            queue,
            routes.clone(),
            idle,
            changes,
            retire.clone(),
            stop.clone(),
        ));
        control_slots.insert(spawned.id(), controls.len());
        controls.push(Some(control));
    }
    let mut outcome = Ok(());
    let mut retiring = false;
    let mut drain_deadline: Option<Instant> = None;
    while !workers.is_empty() {
        tokio::select! {
            biased;
            () = stop.cancelled(), if controls.iter().any(Option::is_some) =>
                {
                    for control in &mut controls {
                        *control = None;
                    }
                }
            () = retire.cancelled(), if !retiring && controls.iter().any(Option::is_some) => {
                retiring = true;
                drain_deadline = Some(Instant::now() + drain_timeout);
                for control in controls.iter_mut().flatten() {
                    let _ = control.try_send(());
                }
            }
            () = async {
                match drain_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            }, if drain_deadline.is_some() => {
                // Bounded drain expired: cancel this listener's own hard-stop
                // token so workers, port, permits and FDs are released.
                tracing::warn!(
                    ?drain_timeout,
                    "UDP retire drain deadline exceeded; hard-stopping listener"
                );
                stop.cancel();
                drain_deadline = None;
                for control in &mut controls {
                    *control = None;
                }
            }
            Some(result) = workers.join_next_with_id() => {
                let (id, result) = match result {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::error!(%error, "UDP worker panicked; sibling workers continue");
                        outcome = outcome.and(Err(io::Error::other(error)));
                        continue;
                    }
                };
                if let Some(slot) = control_slots
                    .get(&id)
                    .and_then(|index| controls.get_mut(*index))
                {
                    *slot = None;
                }
                // Record the failure; siblings keep serving at reduced
                // capacity. The dispatcher rebinds a fresh group when this
                // returned error surfaces (see dispatcher restart loop).
                if let Err(error) = result {
                    tracing::error!(%error, "UDP worker failed; sibling workers continue");
                    outcome = outcome.and(Err(error));
                }
            }
        }
    }
    // A panicking worker drops its JoinSet, which aborts but does not join replies.
    // Wait for their destructors too before promising the address is free to bind.
    for exits in reply_exits {
        exits.close();
        exits.wait().await;
    }
    drop(listeners);
    outcome
}

fn start_worker_clock(ticks: &mut Interval) -> Instant {
    // The driver was checked at prepare time, but idle ages are whole seconds
    // since this worker started. Keep expiry ticks on those same boundaries.
    let start = Instant::now();
    ticks.reset_at(start);
    start
}

#[cfg(target_os = "linux")]
mod batch;
mod forward;
mod worker;
use worker::run_udp_worker;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn expiry_ticks_align_with_worker_start_not_preparation() {
        let period = Duration::from_secs(1);
        let prepared = Instant::now() - period / 2;
        let mut ticks = tokio::time::interval_at(prepared, period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let start = start_worker_clock(&mut ticks);
        assert_eq!(ticks.tick().await, start);
        // A busy runtime may skip periods, but each deadline must still fall
        // exactly on a whole second of the worker's activity clock.
        let next = ticks.tick().await;
        let seconds = (next - start).as_secs();
        assert!(seconds >= 1);
        assert_eq!(next, start + Duration::from_secs(seconds));
    }

    #[tokio::test]
    async fn later_registration_error_releases_prepared_and_unvisited_queues() {
        // Distinct ports let us check all three owners: registered, failing, unvisited.
        let sockets: Vec<_> = (0..3)
            .map(|_| {
                let socket = StdUdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
                socket.set_nonblocking(true).unwrap();
                socket
            })
            .collect();
        let addresses: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
        let mut attempts = 0;
        let result = prepare_queues(sockets, NonZeroUsize::new(4).unwrap(), |socket, cap| {
            attempts += 1;
            if attempts == 2 {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                assert_eq!(cap.get(), 2);
                PreparedQueue::new(socket, cap, None)
            }
        });
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(attempts, 2);
        for address in addresses {
            let _rebound = StdUdpSocket::bind(address).unwrap();
        }
    }
}
