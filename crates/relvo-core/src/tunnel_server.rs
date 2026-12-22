pub mod admission;
pub mod diagnostic;
mod dispatch;
mod forward;
mod mux;
mod permit;
mod reverse;
mod trace;
pub use permit::{FlowPermit, FlowStream};
pub use reverse::{return_scheme, return_transport};
pub(crate) use trace::record_stage;

pub use forward::{ForwardOpts, forward_connected, forward_connected_opts};
pub use relvo_transport::registry::{validate_assigned_address, validate_builtin_address};

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use relvo_proto::v1::EgressRulePolicy;
use relvo_sys_io::PipePool;
use relvo_transport::AsyncStream;
use relvo_transport::registry::TransportRegistry;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use uuid::Uuid;

use crate::dns::DnsResolver;
use crate::metrics::RuleMetrics;
use crate::tcp::pacing::RateBuckets;
use crate::{
    BoxedSessionAcceptor, BoxedStream, CoreError, ListenerConfig, PeerGrantVerifier,
    TargetEndpoint, TransportError, TunnelSession,
};

/// Marker that local egress policy opts into outbound Proxy Protocol.
/// The mode itself is derived from `EgressPolicy::rule` (the single
/// source of truth for mode/command compatibility). Only authenticated
/// paths can relay the client origin. The target always comes from policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShouldSendPp;
pub struct EgressPolicy {
    pub rule: EgressRulePolicy,
    /// The authorized target has an unbracketed IP literal or a DNS name as host.
    pub target: TargetEndpoint,
    pub egress_bind_ip: Option<IpAddr>,
    /// `Some` = build a Proxy Protocol header per connection (see
    /// [`ShouldSendPp`]); `None` with a PP-requesting rule fails closed.
    pub proxy: Option<ShouldSendPp>,
}
/// The connected downstream socket for an approved egress command.
pub enum EgressSocket {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

mod policy;
pub use policy::TunnelPolicy;

pub enum TunnelListener {
    /// An already-bound native listener supplied explicitly by the caller for splice.
    Raw(TcpListener),
    Transport(BoundTransport),
}

/// The acceptor and its actual locally selected transport cannot be separated by a frame.
pub struct BoundTransport {
    assigned_to: Option<std::sync::Weak<TunnelServerInner>>,
    acceptor: BoxedSessionAcceptor,
    scheme: String,
}
impl BoundTransport {
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.acceptor.local_addr()
    }
}

type MetricsResolver = dyn Fn(Uuid) -> Arc<RuleMetrics> + Send + Sync;

struct TunnelServerInner {
    transports: TransportRegistry,
    dns: DnsResolver,
    policy: Arc<dyn TunnelPolicy>,
    splice_pool: Option<Arc<PipePool>>,
    idle_timeout: Mutex<Option<Duration>>,
    semaphore: Mutex<Option<Arc<Semaphore>>>,
    rate_buckets: Mutex<Option<Arc<RateBuckets>>>,
    metrics_for: Mutex<Option<Arc<MetricsResolver>>>,
    grant_verifier: Mutex<Option<Arc<dyn PeerGrantVerifier>>>,
}

/// Default idle timeout applied by [`TunnelServerModule::new`] when the
/// caller does not opt out explicitly. Five minutes is long enough for a
/// quiet-but-live tunnel (including long-lived proxied sessions) while still
/// guaranteeing that a peer which stops sending eventually releases its
/// connection and concurrency permit; a silent-finite default is preferable
/// to the previous unlimited default, which let a stalled peer hold a slot
/// forever. Opt out only deliberately, via `with_idle_timeout(None)`.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default cap on concurrently handled connections applied by
/// [`TunnelServerModule::new`]. 256 bounds FD/task/memory exposure from a
/// connection flood while leaving ample headroom for ordinary nodes; raise
/// it explicitly with `with_concurrency_limit` where a node needs more.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Tunnel server module. Cloning shares one inner state so an accepted
/// connection can be handed to a spawned task (see `diagnostic::accept*`)
/// without borrowing the listener or the module.
#[derive(Clone)]
pub struct TunnelServerModule {
    returns: Arc<reverse::Returns>,
    inner: Arc<TunnelServerInner>,
    admission: admission::AdmissionEpoch,
}
impl TunnelServerModule {
    /// Creates a server with finite, secure-by-default limits: idle timeout
    /// [`DEFAULT_IDLE_TIMEOUT`] and at most
    /// [`DEFAULT_MAX_CONCURRENT_CONNECTIONS`] concurrently handled
    /// connections. There is no silent unlimited construction; relax either
    /// limit only through an explicit builder call
    /// (`with_idle_timeout(None)` / `without_concurrency_limit()`, or the
    /// `with_concurrency_limit` / `with_semaphore` setters).
    #[must_use]
    pub fn new(
        transports: TransportRegistry,
        dns: DnsResolver,
        policy: Arc<dyn TunnelPolicy>,
        splice_pool: Option<Arc<PipePool>>,
    ) -> Self {
        Self {
            returns: Arc::default(),
            admission: admission::AdmissionEpoch::default(),
            inner: Arc::new(TunnelServerInner {
                transports,
                dns,
                policy,
                splice_pool,
                idle_timeout: Mutex::new(Some(DEFAULT_IDLE_TIMEOUT)),
                semaphore: Mutex::new(Some(Arc::new(Semaphore::new(
                    DEFAULT_MAX_CONCURRENT_CONNECTIONS,
                )))),
                rate_buckets: Mutex::new(None),
                metrics_for: Mutex::new(None),
                grant_verifier: Mutex::new(None),
            }),
        }
    }

    /// Pair this immutable server's policy with its runtime-owned admission generation.
    #[must_use]
    pub fn with_admission(mut self, epoch: admission::AdmissionEpoch) -> Self {
        self.admission = epoch;
        self
    }

    /// Sets the idle timeout applied to relay/egress TCP forwarding and to
    /// `forward_udp` (both before any request and in the post-EOF reply
    /// window, where it replaces the built-in 5s). The constructor default
    /// is [`DEFAULT_IDLE_TIMEOUT`]; passing `None` here is the explicit
    /// opt-out that restores no idle limit while a stream is open.
    /// Optional shared rate buckets installed via
    /// [`Self::with_rate_buckets`] pace the relay, egress TCP/UDP and
    /// tunnel UDP forwarding when set; without buckets forwarding is
    /// unmetered. `TunnelPolicy` implementations may still enforce their
    /// own byte budgets.
    #[must_use]
    pub fn with_idle_timeout(self, idle_timeout: Option<Duration>) -> Self {
        match self.inner.idle_timeout.lock() {
            Ok(mut slot) => *slot = idle_timeout,
            Err(poisoned) => *poisoned.into_inner() = idle_timeout,
        }
        self
    }

    /// Caps handshakes and active tunnel handlers. Authenticated idle return
    /// connections move to the reverse pool's separate bounded budget.
    /// Beyond the limit, accepts wait for a permit. The constructor default
    /// is [`DEFAULT_MAX_CONCURRENT_CONNECTIONS`]. Shared rate buckets
    /// installed via [`Self::with_rate_buckets`] pace byte volume
    /// independently of this concurrency cap when set.
    #[must_use]
    pub fn with_concurrency_limit(self, limit: usize) -> Self {
        self.with_semaphore(Arc::new(Semaphore::new(limit.max(1))))
    }

    /// Explicitly removes the concurrency cap installed by the constructor
    /// (the secure-by-default [`DEFAULT_MAX_CONCURRENT_CONNECTIONS`]),
    /// restoring unlimited concurrently handled connections. Intended only
    /// for deployments that bound resources elsewhere.
    #[must_use]
    pub fn without_concurrency_limit(self) -> Self {
        match self.inner.semaphore.lock() {
            Ok(mut slot) => *slot = None,
            Err(poisoned) => *poisoned.into_inner() = None,
        }
        self
    }

    /// Installs the semaphore used by `with_concurrency_limit` semantics.
    #[must_use]
    pub fn with_semaphore(self, semaphore: Arc<Semaphore>) -> Self {
        match self.inner.semaphore.lock() {
            Ok(mut slot) => *slot = Some(semaphore),
            Err(poisoned) => *poisoned.into_inner() = Some(semaphore),
        }
        self
    }

    /// Installs optional shared per-direction rate buckets pacing the
    /// relay path, egress TCP/UDP forwarding and tunnel UDP forwarding
    /// (`upload` = client -> next hop/target, `download` = replies).
    /// `None` (the constructor default) leaves forwarding unmetered on
    /// the existing copy/splice paths.
    #[must_use]
    pub fn with_rate_buckets(self, buckets: Option<Arc<RateBuckets>>) -> Self {
        match self.inner.rate_buckets.lock() {
            Ok(mut slot) => *slot = buckets,
            Err(poisoned) => *poisoned.into_inner() = buckets,
        }
        self
    }

    fn rate_buckets(&self) -> Option<Arc<RateBuckets>> {
        match self.inner.rate_buckets.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Count forwarded payload once on each local leg after a successful
    /// destination write. UDP counts complete datagrams. RV and Proxy
    /// Protocol framing is excluded. Only ingress records user traffic.
    /// Without a resolver (the default) forwarding is unmetered.
    #[must_use]
    pub fn with_metrics_for(self, metrics_for: Option<Arc<MetricsResolver>>) -> Self {
        match self.inner.metrics_for.lock() {
            Ok(mut slot) => *slot = metrics_for,
            Err(poisoned) => *poisoned.into_inner() = metrics_for,
        }
        self
    }

    /// Install the verifier shared by all clones. Each RV frame carrying
    /// `FLAG_HAS_GRANT` requires a verified identity and a live flow permit.
    /// Without a verifier the server rejects all such frames.
    #[must_use]
    pub fn with_grant_verifier(self, verifier: Option<Arc<dyn PeerGrantVerifier>>) -> Self {
        match self.inner.grant_verifier.lock() {
            Ok(mut slot) => *slot = verifier,
            Err(poisoned) => *poisoned.into_inner() = verifier,
        }
        self
    }

    fn grant_verifier(&self) -> Option<Arc<dyn PeerGrantVerifier>> {
        match self.inner.grant_verifier.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn metrics_for_rule(&self, rule_id: Uuid) -> Option<Arc<RuleMetrics>> {
        let resolver = match self.inner.metrics_for.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }?;
        Some(resolver(rule_id))
    }

    fn idle_timeout(&self) -> Option<Duration> {
        match self.inner.idle_timeout.lock() {
            Ok(slot) => *slot,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn semaphore(&self) -> Option<Arc<Semaphore>> {
        match self.inner.semaphore.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Whether this server generation has an authenticated extension factory.
    #[must_use]
    pub fn is_assigned_stream(&self, scheme: &str) -> bool {
        self.inner.transports.is_assigned_stream(scheme)
    }

    pub(super) fn binds_listener(&self, scheme: &str) -> bool {
        self.is_assigned_stream(scheme)
            || (scheme == "cdn_wss" && self.inner.transports.has_enrolled_cdn())
    }

    pub async fn listener_pending(&self, scheme: &str) -> bool {
        if let Some(factory) = self.inner.transports.get(scheme) {
            return factory.listener_pending().await;
        }
        false
    }

    /// Binds through the registered transport factory for the configured scheme.
    pub async fn listen(&self, cfg: &ListenerConfig) -> Result<TunnelListener, CoreError> {
        let listener = self.inner.transports.listen(cfg).await?;
        Ok(TunnelListener::Transport(BoundTransport {
            assigned_to: self
                .binds_listener(&cfg.scheme)
                .then(|| Arc::downgrade(&self.inner)),
            acceptor: listener,
            scheme: cfg.scheme.clone(),
        }))
    }
}

/// The accepted side of an established tunnel.
pub enum TunnelStream {
    Raw(TcpStream),
    Boxed(BoxedStream),
}
impl TunnelStream {
    fn io(&mut self) -> &mut dyn AsyncStream {
        match self {
            Self::Raw(stream) => stream,
            Self::Boxed(stream) => stream.as_mut(),
        }
    }
}

async fn handshake<T>(operation: impl Future<Output = T>) -> Result<T, TransportError> {
    timeout(Duration::from_secs(10), operation)
        .await
        .map_err(|_| TransportError::Timeout)
}
async fn open_stream(session: &dyn TunnelSession) -> Result<BoxedStream, CoreError> {
    if session.is_multiplexed() {
        return Err(denied("multiplexed RV tunnels are unsupported"));
    }
    Ok(handshake(session.open_stream()).await??)
}

fn denied(reason: impl Into<String>) -> CoreError {
    CoreError::PolicyDenied(reason.into())
}
