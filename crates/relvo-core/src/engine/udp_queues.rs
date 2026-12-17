//! Bound additional Linux listener queues across staged, live and retiring
//! bindings. Existing groups keep their membership to preserve the reuseport
//! hash mapping until their last association drains.
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{Protocol, Rule};

const PROCESS_BUDGET: usize = 256;
const NODE_BUDGET: usize = 128;
const MAX_WORKERS: usize = 16;
pub(crate) const RECEIVE_BYTES: usize = 256 * 1024;
static PROCESS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(PROCESS_BUDGET)));

pub(crate) struct Budget {
    process: Arc<Semaphore>,
    node: Arc<Semaphore>,
    cpus: usize,
    desired: usize,
}

pub(crate) struct Lease {
    pub(crate) workers: NonZeroUsize,
    process: OwnedSemaphorePermit,
    node: OwnedSemaphorePermit,
}

impl Lease {
    /// Preserve the accounting of the first socket if its siblings leave.
    pub(crate) fn first(&mut self) -> std::io::Result<Arc<Self>> {
        let missing = || std::io::Error::other("missing UDP queue reservation");
        Ok(Arc::new(Self {
            workers: NonZeroUsize::MIN,
            node: self.node.split(1).ok_or_else(missing)?,
            process: self.process.split(1).ok_or_else(missing)?,
        }))
    }
}

impl Budget {
    pub(super) fn new() -> Self {
        Self {
            process: PROCESS.clone(),
            node: Arc::new(Semaphore::new(NODE_BUDGET)),
            cpus: std::thread::available_parallelism().map_or(1, NonZeroUsize::get),
            desired: 0,
        }
    }

    pub(super) fn plan(&mut self, rules: &[Arc<Rule>], capacity: NonZeroUsize) {
        let endpoints = rules
            .iter()
            .filter(|rule| {
                rule.hops.is_empty() && matches!(rule.protocol, Protocol::Udp | Protocol::TcpUdp)
            })
            .fold(0_usize, |sum, rule| sum.saturating_add(rule.ports.len()));
        self.desired = (NODE_BUDGET / endpoints.max(1))
            .min(MAX_WORKERS)
            .min(self.cpus)
            .min(capacity.get());
    }

    /// Account for every socket receiving a larger buffer, even a group of
    /// one. If no headroom remains, use a single kernel-default listener.
    #[cfg(all(test, target_os = "linux"))]
    fn reserve(&self) -> Option<Lease> {
        self.reserve_for(false)
    }

    pub(crate) fn reserve_for(&self, inherited: bool) -> Option<Lease> {
        let workers = NonZeroUsize::new(self.desired)?;
        let n = u32::try_from(workers.get()).ok()? - u32::from(inherited);
        Some(Lease {
            workers,
            node: self.node.clone().try_acquire_many_owned(n).ok()?,
            process: self.process.clone().try_acquire_many_owned(n).ok()?,
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::collections::HashMap;
    use std::net::UdpSocket;
    use std::num::NonZeroU64;

    use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode};
    use relvo_sys_io::PipePool;
    use relvo_transport::registry::TransportRegistry;
    use uuid::Uuid;

    use super::*;
    use crate::TargetEndpoint;
    use crate::dns::DnsResolver;
    use crate::engine::{RuleManager, Runtime};
    use crate::guard::GuardModule;
    use crate::tcp::TcpConfig;
    use crate::udp::UdpProxyConfig;

    fn nz(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    fn rule(port: u16, version: u64) -> Arc<Rule> {
        Arc::new(Rule {
            version,
            listen_ip: [127, 0, 0, 1].into(),
            ports: port..=port,
            mapping: PortMapMode::PortToPort,
            protocol: Protocol::Udp,
            cutoff: CutoffMode::KeepExisting,
            hops: vec![],
            target: TargetEndpoint {
                host: "198.18.0.1".into(),
                port: 8443,
                dns_policy: DnsPolicy::System,
                weight: 1,
                allow_private_lan: true,
            },
            guard: Arc::new(GuardModule::default()),
            tcp: TcpConfig {
                rule_id: Uuid::from_u128(port.into()),
                ..TcpConfig::default()
            },
            udp_proxy: UdpProxyConfig::default(),
            udp_idle_override: None,
        })
    }

    fn budget(process: &Arc<Semaphore>, cpus: usize) -> Budget {
        Budget {
            process: process.clone(),
            node: Arc::new(Semaphore::new(NODE_BUDGET)),
            cpus,
            desired: 0,
        }
    }

    #[test]
    fn ranges_cpu_session_and_global_limits_bound_worker_groups() {
        let global = Arc::new(Semaphore::new(20));
        let mut first = budget(&global, 64);
        let mut second = budget(&global, 8);
        let mut item = rule(3000, 1);
        first.plan(std::slice::from_ref(&item), nz(1024));
        second.plan(std::slice::from_ref(&item), nz(1024));
        let lease = first.reserve().unwrap();
        assert_eq!(lease.workers.get(), 16);
        assert!(second.reserve().is_none());
        assert_eq!(second.node.available_permits(), NODE_BUDGET);
        drop(lease);
        assert_eq!(second.reserve().unwrap().workers.get(), 8);
        first.plan(std::slice::from_ref(&item), nz(3));
        assert_eq!(first.reserve().unwrap().workers.get(), 3);
        Arc::get_mut(&mut item).unwrap().ports = 3000..=3031;
        first.plan(std::slice::from_ref(&item), nz(1024));
        assert_eq!(first.reserve().unwrap().workers.get(), 4);
        first.plan(&vec![item; 10_000], nz(1024));
        assert!(first.reserve().is_none());
        assert_eq!(global.available_permits(), 20);
    }

    #[test]
    fn inherited_socket_preserves_both_credits_without_double_charging() {
        let global = Arc::new(Semaphore::new(4));
        let mut limits = budget(&global, 4);
        limits.node = Arc::new(Semaphore::new(4));
        limits.plan(&[rule(3000, 1)], nz(8));
        let mut initial = limits.reserve().unwrap();
        let inherited = initial.first().unwrap();
        drop(initial);
        assert_eq!(global.available_permits(), 3);
        assert_eq!(limits.node.available_permits(), 3);
        assert!(limits.reserve().is_none());
        let restored = limits.reserve_for(true).unwrap();
        assert_eq!(restored.workers.get(), 4);
        assert_eq!(global.available_permits(), 0);
        assert_eq!(limits.node.available_permits(), 0);
        drop((restored, inherited));
        assert_eq!(global.available_permits(), 4);
        assert_eq!(limits.node.available_permits(), 4);
    }

    #[tokio::test]
    async fn staged_rollback_reload_and_retire_obey_both_budgets() {
        let mut manager = RuleManager::new(Runtime {
            local_node: Uuid::new_v4(),
            routes: HashMap::new(),
            transports: Arc::new(TransportRegistry::new()),
            dns: Arc::new(DnsResolver::new().unwrap()),
            pipes: Arc::new(PipePool::new(2, 0)),
            udp_workers: nz(4),
            udp_capacity: nz(16),
            udp_idle_secs: NonZeroU64::MIN,
        });
        let process = Arc::new(Semaphore::new(16));
        let mut limits = budget(&process, 4);
        limits.node = Arc::new(Semaphore::new(4));
        let node = limits.node.clone();
        manager.udp_queues = Some(limits);
        let blocked = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let free = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let port = free.local_addr().unwrap().port();
        let next = blocked.local_addr().unwrap().port();
        drop(free);
        assert!(
            manager
                .apply(&[rule(port, 1), rule(next, 1)])
                .await
                .is_err()
        );
        assert_eq!(node.available_permits(), 4);
        assert_eq!(process.available_permits(), 16);
        manager.apply(&[rule(port, 1)]).await.unwrap();
        manager.apply(&[rule(port, 2)]).await.unwrap();
        assert_eq!(node.available_permits(), 0);
        assert_eq!(process.available_permits(), 12);
        drop(blocked);
        // No yield between removing the old key and publishing the new
        // one on this current-thread runtime. The old group is retiring.
        manager.apply(&[]).await.unwrap();
        assert_eq!(node.available_permits(), 0);
        manager.apply(&[rule(next, 1)]).await.unwrap();
        assert_eq!(process.available_permits(), 12);
        manager.shutdown().await;
        assert_eq!(process.available_permits(), 16);
        assert_eq!(node.available_permits(), 4);
    }
}
