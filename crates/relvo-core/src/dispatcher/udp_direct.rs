//! Bind and restart direct UDP worker groups.

use std::io;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use super::{Binding, Change, ListenerKey, Log, Publication, RuleManager, record, start};
use crate::sockopt::SocketOptions;
use crate::udp::{UdpRelay, UdpRelayConfig, UdpRouteConfig};

use crate::engine::udp_queues::{Lease, RECEIVE_BYTES};

struct Queues {
    workers: NonZeroUsize,
    listener_rx: Option<usize>,
    credit: Option<Arc<Lease>>,
    lease: Option<Lease>,
}

impl RuleManager {
    fn queues(&self, key: ListenerKey) -> io::Result<Queues> {
        let mut credit = self.prior_binding(key).and_then(|old| old.credit.clone());
        let mut lease = self
            .udp_queues
            .as_ref()
            .and_then(|budget| budget.reserve_for(credit.is_some()));
        let listener_rx = lease.as_ref().map(|_| RECEIVE_BYTES);
        let workers = match (&self.udp_queues, &lease) {
            (_, Some(reserved)) => reserved.workers,
            (Some(_), None) => NonZeroUsize::MIN,
            (None, None) => self.rt.udp_workers,
        };
        if credit.is_none()
            && let Some(group) = &mut lease
        {
            credit = Some(group.first()?);
        }
        Ok(Queues {
            workers,
            listener_rx,
            credit,
            lease,
        })
    }

    pub(super) fn bind_udp(
        &self,
        key: ListenerKey,
        route: UdpRouteConfig,
        log: Log,
        listener_options: SocketOptions,
    ) -> io::Result<Change> {
        let Queues {
            credit,
            lease,
            workers,
            listener_rx,
        } = if route.guard.listener.is_some() {
            Queues {
                credit: None,
                lease: None,
                workers: NonZeroUsize::MIN,
                listener_rx: None,
            }
        } else {
            self.queues(key)?
        };

        // Workers consult the current route on each tick. Their fallback
        // must survive both removal of an override and listener restarts.
        let idle = self.rt.udp_idle_secs;
        let capacity = self.rt.udp_capacity;
        let config = config_for(&route, workers, capacity, idle, listener_options);
        let inherited = self.prior_socket(key)?;
        #[cfg(target_os = "linux")]
        let rollback = inherited
            .as_ref()
            .map(super::udp_options::Rollback::stage)
            .transpose()?;
        let (relay, _) = UdpRelay::bind_with_base(key.0, config, inherited)?;
        let handle = relay.reload_handle();
        // Publish the peek-bearing route before any worker starts;
        // `bind` seeded the handle with a default peek policy.
        handle.publish(route)?;
        let retire = self.root.child_token();
        // Per-listener hard-stop child of root (not root itself):
        // the relay cancels only this token when the retire drain
        // deadline expires, releasing just this listener, while a
        // root cancellation still stops every listener.
        let stop = self.root.child_token();
        let slot = Publication::Udp(handle.clone());
        let (queue, mut run) = relay.prepare_with_buffers(
            stop.clone(),
            retire.clone(),
            self.socket_buffer,
            listener_rx,
        )?;
        let binding = Binding::new(queue, stop.clone(), credit);
        let restarted = binding.clone();
        let (addr, socket_buffer) = (key.0, self.socket_buffer);
        let restart_log = log.clone();
        // Minimal restart: when the worker group returns a fatal
        // error (single-worker failures no longer kill siblings;
        // see run_prepared), record it and rebind a fresh group
        // through the same publication handle, unless stopping or
        // retiring. The drain deadline still bounds retirement.
        let retire_for_restart = retire.clone();
        let serve = async move {
            #[cfg(target_os = "linux")]
            if let Some(options) = rollback {
                options.commit();
            }
            // Keep both permits through rebinds and the entire retirement.
            // A failed bind or an unpublished stage drops them automatically.
            let _lease = lease;
            loop {
                match restarted.run_direct(run).await {
                    Ok(()) => break,
                    Err(error) => {
                        tracing::error!(%error, "UDP listener group failed");
                        record(&restart_log, "UDP listener failed");
                        if stop.is_cancelled() || retire_for_restart.is_cancelled() {
                            break;
                        }
                        let _ = tokio::time::timeout(Duration::from_millis(100), stop.cancelled())
                            .await;
                        if stop.is_cancelled() || retire_for_restart.is_cancelled() {
                            break;
                        }
                        let route = handle.snapshot();
                        let config = config_for(&route, workers, capacity, idle, listener_options);
                        let relay = match UdpRelay::bind_with_handle(addr, config, handle.clone()) {
                            Ok((relay, _)) => relay,
                            Err(error) => {
                                tracing::error!(%error, "UDP listener restart bind failed");
                                break;
                            }
                        };
                        match relay.prepare_with_buffers(
                            stop.clone(),
                            retire_for_restart.clone(),
                            socket_buffer,
                            listener_rx,
                        ) {
                            Ok((queue, next)) => {
                                restarted.restart(queue);
                                run = next;
                            }
                            Err(error) => {
                                tracing::error!(
                                    %error,
                                    "UDP listener restart prepare failed"
                                );
                                break;
                            }
                        }
                    }
                }
            }
        };
        Ok(start(slot, Some(binding), retire, Some(log), serve))
    }
}

fn config_for(
    route: &UdpRouteConfig,
    workers: NonZeroUsize,
    capacity: NonZeroUsize,
    idle: NonZeroU64,
    listener_options: SocketOptions,
) -> UdpRelayConfig {
    UdpRelayConfig {
        workers,
        capacity,
        idle,
        guard: route.guard.clone(),
        target: route.target,
        allow_private_lan: route.allow_private_lan,
        proxy: route.proxy.clone(),
        egress_bind_ip: route.egress_bind_ip,
        listener_options,
    }
}
