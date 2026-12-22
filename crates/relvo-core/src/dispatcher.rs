//! One community listener per configured key. Staged binds own their sockets until publication.
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwap;
use relvo_proto::v1::Protocol;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::CoreError;
use crate::engine::RuleManager;
use crate::metrics::UdpListenerGauge;
use crate::ringlog::RuleErrorLog;
use crate::sockopt::{SocketOptions, bind_tcp_listener};
use crate::tcp::TcpModule;
use crate::udp::{UdpReloadHandle, UdpRouteConfig};

mod handover;
pub(crate) use handover::{Binding, Change};
mod sni;
pub(crate) use sni::{TcpBind, TcpRoutes};
mod udp_direct;
#[cfg(target_os = "linux")]
mod udp_options;
mod udp_tunnel;

/// Community port/protocol dispatcher and `PortMapMode` 1:1 port range handler.
#[derive(Debug, Default)]
pub struct DispatcherModule;

pub type ListenerKey = (SocketAddr, Protocol);
pub(crate) type Log = Arc<Mutex<RuleErrorLog>>;

pub(crate) struct Handler {
    pub tcp: TcpModule,
    pub udp_proxy: crate::udp::UdpProxyConfig,
    pub udp_idle_override: Option<Duration>,
    pub sessions: Arc<CancellationToken>,
    pub log: Log,
}

fn record(log: &Log, label: &'static str) {
    let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
    log.record(label);
}

/// Accept-error disposition mirroring `TcpModule::run`: transient errors
/// retry immediately (a RST flood must not throttle accept to ~10 conn/s),
/// file-descriptor exhaustion backs off briefly, anything else stops the
/// listener so the engine can re-plan it instead of spinning on it.
#[derive(Debug, PartialEq, Eq)]
enum AcceptAction {
    Retry,
    #[cfg(target_os = "linux")]
    Backoff,
    Fatal,
}

fn classify_accept(error: &io::Error) -> AcceptAction {
    match error.kind() {
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => AcceptAction::Retry,
        #[cfg(target_os = "linux")]
        _ if matches!(
            error.raw_os_error().map(nix::errno::Errno::from_raw),
            Some(nix::errno::Errno::EMFILE | nix::errno::Errno::ENFILE)
        ) =>
        {
            AcceptAction::Backoff
        }
        _ => AcceptAction::Fatal,
    }
}

/// `RuleErrorLog` only stores `&'static str`, so the error kind is folded
/// into one of a fixed set of static labels.
fn record_accept(log: &Log, kind: io::ErrorKind) {
    record(
        log,
        match kind {
            io::ErrorKind::ConnectionReset => "TCP accept failed: connection reset",
            io::ErrorKind::ConnectionAborted => "TCP accept failed: connection aborted",
            io::ErrorKind::Interrupted => "TCP accept failed: interrupted",
            io::ErrorKind::TimedOut => "TCP accept failed: timed out",
            _ => "TCP accept failed",
        },
    );
}

fn error_kind(error: &CoreError) -> Option<io::ErrorKind> {
    match error {
        CoreError::Io(inner) => Some(inner.kind()),
        _ => None,
    }
}

fn record_forward(log: &Log, error: &CoreError) {
    let label = crate::ringlog::failure_label(error, "TCP forwarding failed");
    record(log, label);
}

pub(crate) enum Plan {
    Tcp(Arc<Handler>),
    Udp(UdpRouteConfig, Log),
    /// UDP over tunnel: each association is admitted through the handler
    /// and dialed as an `UdpStream` leg by `serve_udp_tunnel`. The
    /// handler's `TcpConfig.metrics` is the rule's active metrics.
    UdpTunnel(Arc<Handler>),
    UdpMux(Arc<Handler>),
}

enum Publication {
    Tcp(Arc<ArcSwap<TcpRoutes>>),
    Udp(UdpReloadHandle),
    UdpTunnel(Arc<ArcSwap<Handler>>),
    UdpMux(tokio::sync::watch::Sender<Arc<Handler>>),
}

pub struct PortDispatcher {
    slot: Publication,
    binding: Option<Arc<Binding>>,
    retire: CancellationToken,
    task: JoinHandle<()>,
}

impl PortDispatcher {
    pub(crate) fn is_serving(&self) -> bool {
        !self.task.is_finished()
    }

    pub(crate) fn stop_token(&self) -> Option<CancellationToken> {
        self.binding.as_ref().map(|binding| binding.stop.clone())
    }

    pub(crate) fn retire(self) -> JoinHandle<()> {
        self.retire.cancel();
        self.task
    }
}

struct UdpExit {
    retire: CancellationToken,
    log: Log,
}

impl Drop for UdpExit {
    fn drop(&mut self) {
        if !self.retire.is_cancelled() {
            record(&self.log, "UDP listener stopped");
        }
    }
}

/// Stage both runtime prerequisites before publishing a new accept loop. TCP
/// forwarding uses timers for dialing, and even the listener's accept retry needs one.
fn prepare_tcp(
    addr: SocketAddr,
    options: &SocketOptions,
    adapter: Option<&dyn crate::guard::ListenerAdapter>,
) -> io::Result<TcpListener> {
    tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let socket = bind_tcp_listener(addr, options)?;
    if let Some(adapter) = adapter {
        adapter.configure_tcp(&socket)?;
    }
    // Tokio signals a missing driver by panicking during registration/construction.
    // Keep this boundary narrow; an ordinary socket error is returned unchanged.
    std::panic::catch_unwind(|| {
        drop(tokio::time::sleep(Duration::ZERO));
        TcpListener::from_std(socket)
    })
    .map_err(|_| io::Error::other("TCP listener requires Tokio I/O and time drivers"))?
}

fn start(
    slot: Publication,
    binding: Option<Arc<Binding>>,
    retire: CancellationToken,
    udp_log: Option<Log>,
    run: impl Future<Output = ()> + Send + 'static,
) -> Change {
    Change::Start(Box::new(move |tasks, prior| {
        // Arm on publication, before the runtime can drop even an unpolled listener.
        let exit = udp_log.map(|log| UdpExit {
            retire: retire.clone(),
            log,
        });
        // Register at publication, even if the worker has not been polled
        // when its rule is removed. Managed reloads share the same rule arc.
        let udp_listener = match &slot {
            Publication::Tcp(_) => None,
            Publication::UdpMux(handler) => handler
                .borrow()
                .tcp
                .config
                .metrics
                .as_ref()
                .map(UdpListenerGauge::track),
            Publication::Udp(route) => route
                .snapshot()
                .metrics
                .as_ref()
                .map(UdpListenerGauge::track),
            Publication::UdpTunnel(handler) => handler
                .load()
                .tcp
                .config
                .metrics
                .as_ref()
                .map(UdpListenerGauge::track),
        };
        let (signal, ready) = tokio::sync::oneshot::channel();
        let wait = prior.is_some().then_some(ready);
        // The task owns its queue credit until the socket has closed, even
        // if the dispatcher is removed while existing sessions are draining.
        let bound = binding.clone();
        let task = tasks.spawn(async move {
            let _udp_listener = udp_listener;
            let _exit = exit;
            if let Some(prior) = prior {
                handover::wait_for_prior(prior, bound.as_deref()).await;
                if signal.send(()).is_err() {
                    tracing::debug!("handover caller dropped");
                }
            }
            run.await;
            drop(bound);
        });
        (
            PortDispatcher {
                slot,
                binding,
                retire,
                task,
            },
            wait,
        )
    }))
}

impl RuleManager {
    pub(crate) fn bind(&self, key: ListenerKey, plan: Plan, force: bool) -> io::Result<Change> {
        let old = self
            .listeners
            .get(&key)
            .filter(|listener| !force && listener.is_serving())
            .map(|p| &p.slot);
        let listener_options = SocketOptions {
            recv_buffer_size: self.socket_buffer,
            send_buffer_size: self.socket_buffer,
            ..Default::default()
        };
        match (plan, old) {
            (Plan::Tcp(next), _) => Ok(self.bind_tcp(key, next.tcp.interceptor.listener())?(
                TcpRoutes::Single(next),
            )),
            (Plan::UdpMux(next), Some(Publication::UdpMux(slot))) => {
                let slot = slot.clone();
                Ok(Change::Update(Box::new(move || {
                    slot.send_replace(next);
                })))
            }
            (Plan::UdpTunnel(next), Some(Publication::UdpTunnel(slot))) => {
                let slot = slot.clone();
                Ok(Change::Update(Box::new(move || {
                    slot.store(next);
                })))
            }
            (Plan::Udp(route, _), Some(Publication::Udp(slot))) => {
                if slot.snapshot().guard.listener.is_some() != route.guard.listener.is_some() {
                    return Err(io::Error::other(
                        "listener backend change requires withdrawal",
                    ));
                }
                let slot = slot.clone();
                // Validate now, at bind time, so publication cannot fail midway.
                let route = route.validated()?;
                Ok(Change::Update(Box::new(move || {
                    slot.publish_validated(route);
                })))
            }
            (Plan::UdpTunnel(next), _) => self.bind_udp_tunnel(key, next, listener_options, false),
            (Plan::UdpMux(next), _) => self.bind_udp_tunnel(key, next, listener_options, true),
            (Plan::Udp(route, log), _) => self.bind_udp(key, route, log, listener_options),
        }
    }

    fn bind_udp_tunnel(
        &self,
        key: ListenerKey,
        handler: Arc<Handler>,
        listener_options: SocketOptions,
        mux: bool,
    ) -> io::Result<Change> {
        let (inherited, credit) = self.tunnel_socket(key)?;
        let socket = Arc::new(udp_tunnel::prepare(key.0, &listener_options, inherited)?);
        let stop = self.root.child_token();
        let hard_stop = self.root.child_token();
        let binding = Binding::new(Arc::downgrade(&socket), hard_stop.clone(), credit);
        if mux {
            let (slot, changed) = tokio::sync::watch::channel(handler);
            let run = udp_tunnel::serve_mux(
                socket,
                changed,
                stop.clone(),
                hard_stop,
                Duration::from_secs(self.rt.udp_idle_secs.get()),
                self.rt.udp_capacity.get(),
            );
            return Ok(start(
                Publication::UdpMux(slot),
                Some(binding),
                stop,
                None,
                run,
            ));
        }
        let slot = Arc::new(ArcSwap::from(handler));
        let serve = udp_tunnel::serve_udp_tunnel(
            socket,
            slot.clone(),
            stop.clone(),
            hard_stop,
            Duration::from_secs(self.rt.udp_idle_secs.get()),
            self.rt.udp_capacity.get(),
        );
        Ok(start(
            Publication::UdpTunnel(slot),
            Some(binding),
            stop,
            None,
            serve,
        ))
    }
}

async fn serve(
    listener: TcpListener,
    slot: Arc<ArcSwap<TcpRoutes>>,
    stop: CancellationToken,
    tasks: TaskTracker,
) {
    let pending = Arc::new(tokio::sync::Semaphore::new(sni::MAX_PENDING));
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((client, _)) => {
                    sni::dispatch(&slot, &stop, &tasks, &pending, client);
                }
                Err(error) => match classify_accept(&error) {
                    AcceptAction::Retry => {
                        tracing::debug!(kind = ?error.kind(), %error, "TCP accept transient error");
                    }
                    #[cfg(target_os = "linux")]
                    AcceptAction::Backoff => {
                        tracing::warn!(
                            kind = ?error.kind(),
                            %error,
                            "TCP accept resource exhausted"
                        );
                        slot.load().record_accept(error.kind());
                        let _ = tokio::time::timeout(
                            Duration::from_millis(100),
                            stop.cancelled(),
                        )
                        .await;
                    }
                    AcceptAction::Fatal => {
                        tracing::warn!(kind = ?error.kind(), %error, "TCP accept failed");
                        slot.load().record_accept(error.kind());
                        break;
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_accept_errors_retry_immediately() {
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
        ] {
            assert_eq!(
                classify_accept(&io::Error::from(kind)),
                AcceptAction::Retry,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn other_accept_errors_are_fatal() {
        assert_eq!(
            classify_accept(&io::Error::from(io::ErrorKind::InvalidInput)),
            AcceptAction::Fatal
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_exhaustion_backs_off() {
        for errno in [nix::errno::Errno::EMFILE, nix::errno::Errno::ENFILE] {
            assert_eq!(
                classify_accept(&io::Error::from_raw_os_error(errno as i32)),
                AcceptAction::Backoff,
                "{errno:?}"
            );
        }
    }
}
