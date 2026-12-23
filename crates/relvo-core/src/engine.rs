//! Locally compiled community rules. Callers resolve direct targets under local policy.
mod plan;
mod prepare;
mod rates;
mod reconcile;
mod route;
pub(crate) mod udp_queues;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::ops::RangeInclusive;
use std::sync::{Arc, PoisonError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use relvo_proto::v1::{CutoffMode, PortMapMode, Protocol};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use tokio::task::JoinHandle;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use uuid::Uuid;

use crate::dispatcher::{Handler, ListenerKey, Log, PortDispatcher};
use crate::dns::DnsResolver;
use crate::guard::GuardModule;
use crate::metrics::RuleMetrics;
use crate::tcp::pacing::RateBuckets;
use crate::tcp::{TcpConfig, TcpModule};
use crate::udp::UdpProxyConfig;
use crate::{
    ConnectionContext, CoreError, ResolvedHop, RouteDecision, RouteMatcher, TargetEndpoint,
    TargetSelector,
};

mod ownership;

/// Incremental rule apply, drain/cutoff isolation, and panic containment.
#[derive(Debug, Default)]
pub struct EngineModule;

/// Operator-owned transport registry and ordered, authorized paths keyed by rule identity.
/// Missing paths mean direct egress. UDP queue settings are fixed for the manager lifetime.
pub struct Runtime {
    pub local_node: Uuid,
    pub routes: HashMap<Uuid, Vec<ResolvedHop>>,
    pub transports: Arc<TransportRegistry>,
    pub dns: Arc<DnsResolver>,
    pub pipes: Arc<PipePool>,
    pub udp_workers: NonZeroUsize,
    pub udp_capacity: NonZeroUsize,
    pub udp_idle_secs: NonZeroU64,
}

/// One locally admitted port rule. `tcp.rule_id` identifies both transports and
/// `tcp.direct_options.bind_ip` selects the outbound source for both transports.
pub struct Rule {
    pub version: u64,
    pub listen_ip: IpAddr,
    pub ports: RangeInclusive<u16>,
    pub mapping: PortMapMode,
    pub protocol: Protocol,
    pub cutoff: CutoffMode,
    pub hops: Vec<Uuid>,
    pub target: TargetEndpoint,
    pub guard: Arc<GuardModule>,
    pub tcp: TcpConfig,
    pub udp_proxy: UdpProxyConfig,
    /// Per-rule UDP session idle expiry override (`None` = runtime
    /// default). Threaded into the direct relay's published route and
    /// consulted per worker tick; tunnel UDP associations use it as
    /// their idle expiry when the TCP config sets no idle timeout.
    pub udp_idle_override: Option<Duration>,
}

#[async_trait]
impl TargetSelector for RouteDecision {
    async fn select_route(&self, _: Uuid, _: &ConnectionContext) -> Result<Self, CoreError> {
        Ok(self.clone())
    }
    async fn report_outcome(&self, _: Uuid, _: &str, _: bool, _: Option<u32>) {}
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl Rule {
    fn shared_sni(&self) -> Option<&str> {
        if self.protocol != Protocol::Tcp
            || !self.hops.is_empty()
            || self.tcp.direct_targets.is_some()
            || self.tcp.proxy_mode != relvo_transport::proxy_proto::ProxyProtoMode::Off
        {
            return None;
        }
        self.tcp.sni_policy.as_ref()?.matcher()
    }

    fn route<'a>(&self, rt: &Runtime, hops: &'a [ResolvedHop]) -> io::Result<&'a [ResolvedHop]> {
        // Nil-Uuid convention, both directions: tls/wss hops MUST carry a
        // non-nil node (the authenticated identity `connect_hop` binds),
        // while raw and standalone CDN hops MUST carry nil. Only the
        // enrolled CDN transport authenticates the next agent, so a non-nil
        // binding could never be verified and the dial paths would fail
        // closed at runtime. Custom/other schemes are unchanged: either
        // value is allowed here and the runtime peer check in the dial
        // paths governs. Every non-nil hop node must additionally be
        // distinct and different from the local node.
        // The sender can dial only its local edge. All further decisions
        // are made by a receiver against that receiver's own signed view.
        if hops.len() > 1
            || hops.iter().map(|h| &h.node_id).ne(&self.hops)
            || hops.first().is_some_and(|h| {
                if let Some(raw) = h.pro_extensions.get(relvo_proto::stage::CAPABILITY)
                    && (!rt.transports.supports_native_route(&h.scheme)
                        || !h.valid_stage_metadata()
                        || h.tunnel_credential.is_some()
                        || !relvo_proto::stage::Stage::parse(raw).is_ok_and(|stage| {
                            if h.grant.is_some() {
                                self.protocol == Protocol::Tcp
                                    && h.scheme == "tls"
                                    && stage.remaining == 2
                            } else {
                                stage.remaining > 0
                            }
                        }))
                {
                    return true;
                }
                if let Some(scheme) = crate::tunnel_server::return_transport(&h.scheme) {
                    hops.len() != 1
                        || h.node_id.is_nil()
                        || h.grant.is_some()
                        || rt.transports.return_capacity(scheme) == 0
                } else {
                    rt.transports.get(&h.scheme).is_none()
                }
            })
            || hops.iter().any(|h| {
                if h.scheme == "cdn_wss" && rt.transports.has_enrolled_cdn() {
                    return h.node_id.is_nil()
                        || !h
                            .pro_extensions
                            .contains_key(relvo_proto::stage::CAPABILITY);
                }
                (matches!(h.scheme.as_str(), "tls" | "wss") && h.node_id == Uuid::nil())
                    || (matches!(h.scheme.as_str(), "raw" | "cdn_wss") && h.node_id != Uuid::nil())
            })
            || hops.iter().any(|h| {
                (h.node_id != Uuid::nil() && h.node_id == rt.local_node)
                    || h.endpoint.trim().is_empty()
            })
        {
            return Err(invalid("invalid or unauthorized static route"));
        }
        Ok(hops)
    }
}

impl Active {
    fn handler(
        &self,
        rt: &Runtime,
        hops: &[ResolvedHop],
        target: TargetEndpoint,
        matcher: Option<Arc<dyn RouteMatcher>>,
        selector_factory: Option<&Arc<SelectorFactory>>,
    ) -> Handler {
        let cfg = &self.rule.tcp;
        let mut route = RouteDecision {
            rule_id: cfg.rule_id,
            target: Some(target),
            hops: hops.to_vec(),
            pro_extensions: HashMap::new(),
        };
        if let Some(pool) = &cfg.direct_targets {
            route.pro_extensions.insert(
                crate::tcp::DIRECT_TARGETS.to_owned(),
                pool.selector_input.clone(),
            );
        }
        let selector: Arc<dyn TargetSelector> = match selector_factory {
            Some(factory) => factory(&route),
            None => Arc::new(route),
        };
        Handler {
            udp_proxy: self.rule.udp_proxy.clone(),
            udp_idle_override: self.rule.udp_idle_override,
            tcp: TcpModule {
                config: TcpConfig {
                    direct_targets: cfg.direct_targets.clone(),
                    trusted_proxies: cfg.trusted_proxies.clone(),
                    peek: cfg.peek.clone(),
                    sni_policy: cfg.sni_policy.clone(),
                    metrics: Some(self.metrics.clone()),
                    rate_buckets: self.rates.clone(),
                    ..*cfg
                },
                interceptor: self.rule.guard.clone(),
                selector,
                dns: rt.dns.clone(),
                transports: rt.transports.clone(),
                pipes: rt.pipes.clone(),
                matcher,
            },
            sessions: self.sessions.clone(),
            log: self.log.clone(),
        }
    }
}

#[derive(Clone)]
struct Active {
    rule: Arc<Rule>,
    path: Arc<[ResolvedHop]>,
    preparation: Option<Arc<prepare::Preparation>>,
    sessions: Arc<CancellationToken>,
    log: Log,
    metrics: Arc<RuleMetrics>,
    rates: Option<Arc<RateBuckets>>,
    keys: Vec<ListenerKey>,
    // Preserve the exact handler (and per-rule state) for unchanged siblings
    // when another name on their socket is replaced or withdrawn.
    sni_handlers: Vec<(ListenerKey, Arc<Handler>)>,
}

/// Builds the [`TargetSelector`] for one handler minted from a static
/// [`RouteDecision`]. Installed via [`RuleManager::with_selector_factory`]
/// so an application can supply its own
/// selector instead of the decision serving as its own selector.
pub type SelectorFactory = dyn Fn(&RouteDecision) -> Arc<dyn TargetSelector> + Send + Sync;

pub struct RuleManager {
    pub(crate) rt: Runtime,
    pub(crate) socket_buffer: Option<usize>,
    pub(crate) udp_queues: Option<udp_queues::Budget>,
    active: HashMap<Uuid, Active>,
    // Weak entries let a later signed hard cutoff reach still-draining TCP flows.
    view_sessions: HashMap<Uuid, Weak<CancellationToken>>,
    pub(crate) listeners: BTreeMap<ListenerKey, PortDispatcher>,
    owners: HashMap<ListenerKey, Uuid>,
    retiring: BTreeMap<ListenerKey, Retiring>,
    // Verified ingress rules blocked by a departing UDP reservation. Only
    // request a fresh signed view after the conflicting dispatchers exit.
    deferred_udp_rebinds: HashMap<Uuid, Vec<ListenerKey>>,
    pub(crate) root: CancellationToken,
    pub(crate) tasks: TaskTracker,
    route_matcher: Option<Arc<dyn RouteMatcher>>,
    selector_factory: Option<Arc<SelectorFactory>>,
    udp_mux_rules: HashSet<Uuid>,
    signed_udp_mux: HashSet<Uuid>,
}

struct Retiring {
    owner: Uuid,
    task: JoinHandle<()>,
    stop: Option<CancellationToken>,
    direct: Option<Weak<crate::dispatcher::Binding>>,
}

impl RuleManager {
    /// Replace the negotiated subset before applying a complete signed view.
    /// The caller must verify its signature, recipient, and command first.
    pub fn set_verified_udp_mux_rules(&mut self, ids: impl IntoIterator<Item = Uuid>) {
        self.signed_udp_mux.clear();
        self.signed_udp_mux.extend(ids);
    }

    /// Opt specific static UDP rules into RV `UdpMux`. Every hop must also
    /// opt in through `TunnelPolicy`. Handshake failure never downgrades.
    #[must_use]
    pub fn with_udp_mux_rules(mut self, ids: impl IntoIterator<Item = Uuid>) -> Self {
        self.udp_mux_rules = ids.into_iter().collect();
        self
    }

    /// Create a manager with kernel-default socket buffers.
    #[must_use]
    pub fn new(rt: Runtime) -> Self {
        Self::new_with_socket_buffer(rt, None)
    }

    /// Request `bytes` for each receive and send buffer on every staged TCP listener,
    /// UDP listener queue, and new direct UDP upstream socket. Hints above `i32::MAX`
    /// are clamped to `i32::MAX` to fit the signed socket option. The kernel may further
    /// round or cap the request. `None` keeps the kernel defaults. The hint is fixed
    /// for the manager's lifetime, including across rule reloads.
    #[must_use]
    pub fn new_with_socket_buffer(rt: Runtime, bytes: Option<usize>) -> Self {
        Self {
            rt,
            udp_queues: None,
            socket_buffer: bytes.map(|size| size.min(i32::MAX as usize)),
            active: HashMap::new(),
            view_sessions: HashMap::new(),
            listeners: BTreeMap::new(),
            owners: HashMap::new(),
            retiring: BTreeMap::new(),
            deferred_udp_rebinds: HashMap::new(),
            root: CancellationToken::new(),
            tasks: TaskTracker::new(),
            route_matcher: None,
            selector_factory: None,
            udp_mux_rules: HashSet::new(),
            signed_udp_mux: HashSet::new(),
        }
    }

    /// Opt into automatic Linux queue counts for direct UDP listeners.
    /// Call only when the operator has not supplied a worker count. A
    /// custom socket buffer (including the low-memory profile) takes
    /// precedence. Other platforms keep their configured worker count.
    #[must_use]
    pub fn with_automatic_udp_queues(mut self, enable: bool) -> Self {
        if enable && cfg!(target_os = "linux") && self.socket_buffer.is_none() {
            self.udp_queues.get_or_insert_with(udp_queues::Budget::new);
        }
        self
    }

    /// Installs the route matcher consulted by every TCP handler this
    /// manager creates. With `None`, routing stays static. The matcher
    /// can confirm or decline the bound rule; selecting a different
    /// rule drops the connection (see `TcpModule::matcher`).
    #[must_use]
    pub fn with_route_matcher(mut self, matcher: Option<Arc<dyn RouteMatcher>>) -> Self {
        self.route_matcher = matcher;
        self
    }

    /// Installs the factory consulted for every handler this manager
    /// mints: it receives the handler's static [`RouteDecision`] and
    /// returns the [`TargetSelector`] TCP/UDP-tunnel handling actually
    /// consults per connection. With `None`, the decision itself is
    /// the selector and routing stays static.
    #[must_use]
    pub fn with_selector_factory(mut self, factory: Option<Arc<SelectorFactory>>) -> Self {
        self.selector_factory = factory;
        self
    }

    fn serving(&self, active: &Active) -> bool {
        active.keys.iter().all(|key| {
            self.listeners
                .get(key)
                .is_some_and(PortDispatcher::is_serving)
        })
    }

    /// The published version while every listener for the rule is serving.
    #[must_use]
    pub fn version(&self, id: Uuid) -> Option<u64> {
        let active = self.active.get(&id)?;
        self.serving(active).then_some(active.rule.version)
    }

    #[must_use]
    pub fn errors(&self, id: Uuid) -> Option<Vec<&'static str>> {
        let log = &self.active.get(&id)?.log;
        let log = log.lock().unwrap_or_else(PoisonError::into_inner);
        Some(log.entries().collect())
    }

    pub fn listeners(&self) -> impl Iterator<Item = &ListenerKey> {
        self.listeners
            .iter()
            .filter_map(|(key, listener)| listener.is_serving().then_some(key))
    }

    /// Is this exact rule (not merely a rule at the same numeric version) serving?
    #[must_use]
    pub fn serves(&self, rule: &Arc<Rule>) -> bool {
        self.active
            .get(&rule.tcp.rule_id)
            .is_some_and(|old| Arc::ptr_eq(&old.rule, rule) && self.serving(old))
    }

    /// Close every listener and wait for tracked sessions, including connections to retired keys.
    pub async fn shutdown(self) {
        self.root.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}

impl Drop for RuleManager {
    fn drop(&mut self) {
        self.root.cancel();
    }
}
