use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use relvo_core::dns::DnsResolver;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tunnel_server::diagnostic::{AcceptedDiag, ConnectedLeg, RegisteredListener};
use relvo_core::tunnel_server::{TunnelPolicy, TunnelServerModule};
use relvo_core::{
    BoxedSessionAcceptor, BoxedStream, CoreError, ListenerConfig, ResolvedHop, RouteDecision,
    SessionAcceptor, TargetEndpoint, TransportError, TransportFactory, TunnelEndpoint,
    TunnelSession,
};
use relvo_diag::reachability::{AuthenticatedLeg, DiagnosticGate, DiagnosticScope};
use relvo_diag::throughput::ThroughputGrant;
use relvo_proto::v1::{DiagThroughputRequest, DnsPolicy};
use relvo_transport::frame::{FrameCmd, write_header};
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const FROM: &str = "00000000-0000-0000-0000-000000000001";
const TO: &str = "00000000-0000-0000-0000-000000000002";
const OTHER: &str = "00000000-0000-0000-0000-000000000003";
const RULE: &str = "00000000-0000-0000-0000-000000000004";
const TASK: &str = "health-check-17";
const FIRST: &str = "enrolled.invalid:443";
const SECOND: &str = "second.invalid:443";
const SCHEME: &str = "fixture";
const ALTERNATE: &str = "fixture-alt";
const BIND: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(8);
const DEFAULT_BYTES: u32 = 32 * 1024;

fn route() -> RouteDecision {
    RouteDecision {
        rule_id: RULE.parse().unwrap(),
        hops: vec![ResolvedHop {
            hop_index: 0,
            node_id: TO.parse().unwrap(),
            scheme: SCHEME.into(),
            endpoint: FIRST.into(),
            via_endpoint: None,
            server_name: None,
            pinned_spki_sha256: None,
            tunnel_credential: None,
            grant: None,
            pro_extensions: HashMap::new(),
        }],
        target: Some(TargetEndpoint {
            host: "service.invalid".into(),
            port: 8443,
            weight: 1,
            dns_policy: DnsPolicy::System,
            allow_private_lan: false,
        }),
        pro_extensions: HashMap::new(),
    }
}

fn grant(route: &RouteDecision) -> ThroughputGrant<'_> {
    ThroughputGrant::new(TASK, route, FROM, 0).unwrap()
}

fn request() -> DiagThroughputRequest {
    DiagThroughputRequest {
        task_id: TASK.into(),
        target_node_id: TO.into(),
        endpoint: FIRST.into(),
        scheme: SCHEME.into(),
        duration_secs: 2,
        streams: 1,
        ..Default::default()
    }
}

struct Node {
    gate: DiagnosticGate,
    metrics: RuleMetrics,
}

impl Default for Node {
    fn default() -> Self {
        // Zero cooldown: these tests run repeated probes back-to-back on one
        // node; the production 500ms gate cooldown is exercised explicitly
        // in diag_test's gated-scope test.
        Self {
            gate: DiagnosticGate::with_cooldown(Duration::ZERO),
            metrics: RuleMetrics::default(),
        }
    }
}

impl Node {
    fn assert_diag_only(&self, expected: u64) {
        let delta = self.metrics.drain_delta();
        assert_eq!(delta.diag_bytes, expected);
        assert_eq!(
            (delta.raw_in, delta.raw_out, delta.wire_rx, delta.wire_tx),
            (0, 0, 0, 0)
        );
    }
}

// The private issuer gives the prover only a one-use channel, never a node-ID field to fill in.
// The verifier already knows the enrolled ID. The reversed TCP pair proves which live socket it
// applies to; neither an RV byte, the configured route nor a physical address supplies the ID.
type SocketPair = (SocketAddr, SocketAddr);
struct Enrollment {
    id: &'static str,
    claim: oneshot::Receiver<SocketPair>,
}

impl Enrollment {
    fn issue(id: &'static str) -> (oneshot::Sender<SocketPair>, Self) {
        let (tx, claim) = oneshot::channel();
        (tx, Self { id, claim })
    }

    async fn verify(self, pair: SocketPair) -> Result<&'static str, TransportError> {
        if self.claim.await.ok() == Some((pair.1, pair.0)) {
            Ok(self.id)
        } else {
            Err(TransportError::Auth("unverified connection".into()))
        }
    }
}

struct Handshake {
    attest: Vec<oneshot::Sender<SocketPair>>,
    scope: Option<Enrollment>,
    dispatch: Option<Enrollment>,
}

struct Evidence {
    scope: Option<&'static str>,
    dispatch: Option<&'static str>,
}

impl Handshake {
    async fn finish(self, tcp: &TcpStream) -> Result<Evidence, TransportError> {
        tcp.set_nodelay(true)?;
        let pair = (tcp.local_addr()?, tcp.peer_addr()?);
        for tx in self.attest {
            tx.send(pair).map_err(|_| TransportError::Closed)?;
        }
        let verify = async |enrolled: Option<Enrollment>| match enrolled {
            Some(e) => e.verify(pair).await.map(Some),
            None => Ok(None),
        };
        Ok(Evidence {
            scope: verify(self.scope).await?,
            dispatch: verify(self.dispatch).await?,
        })
    }
}

// Track the actual boxed stream, not a slot indexed by peer/endpoint. Moving its Box does not
// move the allocation. Consumption is one-shot and Drop revokes any unconsumed evidence before
// the allocation can be reused. The poll count also observes I/O outside diagnostic accounting.
#[derive(Default)]
struct StreamBook {
    live: Mutex<HashMap<usize, Evidence>>,
    polls: AtomicUsize,
}

impl StreamBook {
    fn wrap(self: &Arc<Self>, tcp: TcpStream, evidence: Evidence) -> BoxedStream {
        let io = Box::new(Observed {
            tcp,
            book: self.clone(),
        });
        let key = std::ptr::from_ref(io.as_ref()).addr();
        assert!(self.live.lock().unwrap().insert(key, evidence).is_none());
        io
    }

    fn scope_peer(&self, diag: &mut AcceptedDiag<'_>) -> Option<&'static str> {
        let key = std::ptr::from_mut(diag.stream()).addr();
        self.live.lock().unwrap().get(&key)?.scope
    }

    fn verify(&self, diag: &mut AcceptedDiag<'_>) -> Result<String, CoreError> {
        let key = std::ptr::from_mut(diag.stream()).addr();
        self.live
            .lock()
            .unwrap()
            .get_mut(&key)
            .and_then(|e| e.dispatch.take())
            .map(str::to_owned)
            .ok_or_else(missing_peer)
    }
}

fn missing_peer() -> CoreError {
    CoreError::PolicyDenied("no verified peer on this connection".into())
}

struct Observed {
    tcp: TcpStream,
    book: Arc<StreamBook>,
}

impl Drop for Observed {
    fn drop(&mut self) {
        self.book
            .live
            .lock()
            .unwrap()
            .remove(&std::ptr::from_ref(self).addr());
    }
}

impl AsyncRead for Observed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.book.polls.fetch_add(1, SeqCst);
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Observed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.book.polls.fetch_add(1, SeqCst);
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

type Reply<'a, T, E = TransportError> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>;
type SessionRef = Arc<dyn TunnelSession>;
struct Session(SocketAddr, Mutex<Option<BoxedStream>>);

impl TunnelSession for Session {
    fn open_stream<'a, 'b>(&'a self) -> Reply<'b, BoxedStream>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { self.1.lock().unwrap().take().ok_or(TransportError::Closed) })
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.0)
    }
    fn is_multiplexed(&self) -> bool {
        false
    }
    fn close<'a, 'b>(&'a self) -> Reply<'b, ()>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async {
            self.1.lock().unwrap().take();
            Ok(())
        })
    }
}

#[derive(Default)]
struct Lab {
    dial: Mutex<Option<Handshake>>,
    accept: Mutex<Option<Handshake>>,
    connected: Mutex<Option<(SessionRef, Evidence)>>,
    book: Arc<StreamBook>,
}

impl Lab {
    // Each test provisions one handshake at a time. Scope authentication and the application's
    // dispatch credential are independent enrollments of this same connection; if they disagree
    // neither one can silently stand in for the other.
    fn provision(&self, receiver: Option<&'static str>, sender: Option<&'static str>) {
        let (mut client_provers, mut server_provers) = (vec![], vec![]);
        let mut issue = |id| {
            let (tx, e) = Enrollment::issue(id);
            client_provers.push(tx);
            e
        };
        let scope = Some(issue(FROM));
        let dispatch = sender.map(issue);
        let receiver = receiver.map(|id| {
            let (tx, e) = Enrollment::issue(id);
            server_provers.push(tx);
            e
        });
        let dial = Handshake {
            attest: client_provers,
            scope: receiver,
            dispatch: None,
        };
        let accept = Handshake {
            attest: server_provers,
            scope,
            dispatch,
        };
        assert!(self.dial.lock().unwrap().replace(dial).is_none());
        assert!(self.accept.lock().unwrap().replace(accept).is_none());
    }

    fn registry(self: &Arc<Self>) -> TransportRegistry {
        let mut registry = TransportRegistry::new();
        for scheme in [SCHEME, ALTERNATE] {
            registry.register(Arc::new(Factory(scheme, self.clone())));
        }
        registry
    }
}

struct Factory(&'static str, Arc<Lab>);
struct Acceptor(TcpListener, Arc<Lab>);

impl TransportFactory for Factory {
    fn scheme(&self) -> &str {
        self.0
    }

    fn connect<'s, 't, 'f>(&'s self, target: &'t TunnelEndpoint) -> Reply<'f, SessionRef>
    where
        's: 'f,
        't: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let addr: SocketAddr = target.via_endpoint.as_deref().unwrap().parse().unwrap();
            assert!(addr.ip().is_loopback() && addr.port() != 0);
            let tcp = TcpStream::connect(addr).await?;
            let keys = self.1.dial.lock().unwrap().take().unwrap();
            let evidence = keys.finish(&tcp).await?;
            let session: SessionRef =
                Arc::new(Session(tcp.peer_addr()?, Mutex::new(Some(Box::new(tcp)))));
            assert!(
                self.1
                    .connected
                    .lock()
                    .unwrap()
                    .replace((session.clone(), evidence))
                    .is_none()
            );
            Ok(session)
        })
    }

    fn listen<'s, 't, 'f>(&'s self, cfg: &'t ListenerConfig) -> Reply<'f, BoxedSessionAcceptor>
    where
        's: 'f,
        't: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            assert_eq!(cfg.listen_addr, BIND.parse().unwrap());
            let listener = TcpListener::bind(cfg.listen_addr).await?;
            Ok(Box::new(Acceptor(listener, self.1.clone())) as BoxedSessionAcceptor)
        })
    }
}

impl SessionAcceptor for Acceptor {
    fn accept_session<'a, 'b>(&'a self) -> Reply<'b, SessionRef>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async {
            let (tcp, peer) = self.0.accept().await?;
            let keys = self.1.accept.lock().unwrap().take().unwrap();
            let evidence = keys.finish(&tcp).await?;
            let stream = self.1.book.wrap(tcp, evidence);
            Ok(Arc::new(Session(peer, Mutex::new(Some(stream)))) as SessionRef)
        })
    }
    fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.0.local_addr()?)
    }
}

struct Policy {
    route: RouteDecision,
    node: Node,
    book: Arc<StreamBook>,
    dispatched: AtomicUsize,
    verified: AtomicUsize,
}

impl TunnelPolicy for Policy {
    fn diagnostic_throughput<'s, 'd, 'f>(
        &'s self,
        mut diag: AcceptedDiag<'d>,
    ) -> Reply<'f, (), CoreError>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            self.dispatched.fetch_add(1, SeqCst);
            let before = self.book.polls.load(SeqCst);
            let peer = self.book.scope_peer(&mut diag).ok_or_else(missing_peer)?;
            let scope = DiagnosticScope::bind_with_gate(
                &self.route,
                FROM,
                TO,
                peer,
                AuthenticatedLeg::Incoming(diag.peer()),
                &self.node.gate,
                &self.node.metrics,
            )?;
            let result = scope
                .serve_throughput(grant(&self.route), diag, |accepted| {
                    self.verified.fetch_add(1, SeqCst);
                    self.book.verify(accepted)
                })
                .await;
            if result.is_err() {
                assert_eq!(
                    self.book.polls.load(SeqCst),
                    before,
                    "I/O after RV dispatch on a denied stream"
                );
            }
            result
        })
    }
}

struct Fixture {
    lab: Arc<Lab>,
    policy: Arc<Policy>,
    server: TunnelServerModule,
    client: Node,
    route: RouteDecision,
}

impl Fixture {
    fn new() -> Self {
        let lab = Arc::new(Lab::default());
        let policy = Arc::new(Policy {
            route: route(),
            node: Node::default(),
            book: lab.book.clone(),
            dispatched: AtomicUsize::new(0),
            verified: AtomicUsize::new(0),
        });
        let server = TunnelServerModule::new(
            lab.registry(),
            DnsResolver::new().unwrap(),
            policy.clone(),
            None,
        );
        Self {
            lab,
            policy,
            server,
            client: Node::default(),
            route: route(),
        }
    }

    async fn listen(&self, endpoint: &str, scheme: &str) -> RegisteredListener<'_> {
        let cfg = ListenerConfig {
            scheme: scheme.into(),
            listen_addr: BIND.parse().unwrap(),
            tls_server_name: None,
            pro_extensions: HashMap::new(),
        };
        self.server.listen_registered(&cfg, endpoint).await.unwrap()
    }

    async fn dial(
        &self,
        addr: SocketAddr,
        endpoint: &str,
        scheme: &str,
        receiver: Option<&'static str>,
        sender: Option<&'static str>,
    ) -> ConnectedLeg {
        self.lab.provision(receiver, sender);
        let target = TunnelEndpoint {
            scheme: scheme.into(),
            endpoint: endpoint.into(),
            via_endpoint: Some(addr.to_string()),
            server_name: None,
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: HashMap::new(),
        };
        let leg = ConnectedLeg::connect(&self.lab.registry(), &target, None)
            .await
            .unwrap();
        assert_eq!(leg.session().remote_addr(), Some(addr));
        leg
    }

    fn outgoing<'a>(&'a self, leg: &'a ConnectedLeg) -> Result<DiagnosticScope<'a>, CoreError> {
        let (session, evidence) = self
            .lab
            .connected
            .lock()
            .unwrap()
            .take()
            .ok_or_else(missing_peer)?;
        if !std::ptr::addr_eq(session.as_ref(), leg.session()) {
            return Err(missing_peer());
        }
        DiagnosticScope::bind_with_gate(
            &self.route,
            FROM,
            FROM,
            evidence.scope.ok_or_else(missing_peer)?,
            AuthenticatedLeg::Outgoing(leg.session()),
            &self.client.gate,
            &self.client.metrics,
        )
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.policy.dispatched.load(SeqCst),
            self.policy.verified.load(SeqCst),
        )
    }

    fn accounting(&self, bytes: u64) {
        self.client.assert_diag_only(bytes);
        self.policy.node.assert_diag_only(bytes);
        assert!(self.lab.book.live.lock().unwrap().is_empty());
    }
}

fn denied<T>(result: Result<T, CoreError>) {
    assert!(matches!(result.err(), Some(CoreError::PolicyDenied(_))));
}

async fn serve_registered(registered: &RegisteredListener<'_>) -> Result<(), CoreError> {
    match registered.accept_registered().await {
        Ok(handle) => handle.await.unwrap(),
        Err(error) => Err(error),
    }
}

// Normal single-hop dispatch; on a negative case the peer supplies only the normal RV header.
// It never sends throughput controls or payload. Any attempt to read either is directly observed
// in Policy, and EOF without a single response byte establishes that no READY was sent.
async fn expect_no_ready(leg: &ConnectedLeg, scope: &DiagnosticScope<'_>) {
    let mut io = leg.session().open_stream().await.unwrap();
    write_header(&mut io, &scope.header(FrameCmd::DiagThroughput).unwrap())
        .await
        .unwrap();
    io.shutdown().await.unwrap();
    assert_eq!(io.read(&mut [0]).await.unwrap(), 0);
}

async fn approved(f: &Fixture, listener: &RegisteredListener<'_>) {
    let (served, probe) = tokio::join!(serve_registered(listener), async {
        let leg = f
            .dial(
                listener.local_addr().unwrap(),
                FIRST,
                SCHEME,
                Some(TO),
                Some(FROM),
            )
            .await;
        let scope = f.outgoing(&leg).unwrap();
        scope
            .throughput(&request(), grant(&f.route), &leg)
            .await
            .unwrap()
    });
    served.unwrap();
    assert_eq!(probe.delivered_bytes, DEFAULT_BYTES);
    assert_eq!((&*probe.from_node_id, &*probe.to_node_id), (FROM, TO));
    assert!(probe.elapsed > Duration::ZERO && probe.elapsed <= Duration::from_secs(2));
    assert!(
        (probe.mbps() * probe.elapsed.as_secs_f64() * 1e6 - f64::from(DEFAULT_BYTES) * 8.0).abs()
            < 1e-6
    );
    assert_eq!(probe.task_id, TASK);
    assert_eq!(probe.rule_id, RULE);
    f.accounting(u64::from(DEFAULT_BYTES) + TASK.len() as u64 + 6 + 1 + 4);
}

async fn wrong_registration(
    f: &Fixture,
    listener: &RegisteredListener<'_>,
    endpoint: &str,
    scheme: &str,
) {
    let (dispatches, verifications) = f.counts();
    let (served, ()) = tokio::join!(serve_registered(listener), async {
        let leg = f
            .dial(
                listener.local_addr().unwrap(),
                endpoint,
                scheme,
                Some(TO),
                Some(FROM),
            )
            .await;
        let scope = f.outgoing(&leg).unwrap();
        denied(scope.throughput(&request(), grant(&f.route), &leg).await);
        expect_no_ready(&leg, &scope).await; // the rejected probe did not consume the one-shot stream
    });
    denied(served);
    assert_eq!(f.counts(), (dispatches + 1, verifications));
    f.accounting(0);
}

#[tokio::test]
async fn cooperating_leg_reports_verified_payload_but_second_listener_on_same_node_is_denied() {
    timeout(WAIT, async {
        let f = Fixture::new();
        let first = f.listen(FIRST, SCHEME).await;
        let second = f.listen(SECOND, SCHEME).await;
        assert_ne!(first.local_addr().unwrap(), second.local_addr().unwrap());
        approved(&f, &first).await;
        assert_eq!(f.counts(), (1, 1));
        wrong_registration(&f, &second, SECOND, SCHEME).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn same_endpoint_with_a_different_registered_scheme_is_denied_before_diagnostic_io() {
    timeout(WAIT, async {
        let f = Fixture::new();
        let listener = f.listen(FIRST, ALTERNATE).await;
        wrong_registration(&f, &listener, FIRST, ALTERNATE).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn another_session_at_the_same_listener_cannot_use_the_approved_scope() {
    timeout(WAIT, async {
        let f = Fixture::new();
        let listener = f.listen(FIRST, SCHEME).await;
        let addr = listener.local_addr().unwrap();
        let (first, second, ()) = tokio::join!(
            Box::pin(serve_registered(&listener)),
            Box::pin(serve_registered(&listener)),
            async {
                let a = f.dial(addr, FIRST, SCHEME, Some(TO), Some(FROM)).await;
                let scope = f.outgoing(&a).unwrap();
                let b = f.dial(addr, FIRST, SCHEME, Some(TO), Some(FROM)).await;
                let _second_scope = f.outgoing(&b).unwrap();
                denied(scope.throughput(&request(), grant(&f.route), &b).await);
                drop(a.session().open_stream().await.unwrap());
                drop(b.session().open_stream().await.unwrap());
            }
        );
        assert!(first.is_err() && second.is_err());
        assert_eq!(f.counts(), (0, 0));
        f.accounting(0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unknown_or_different_receiver_does_not_consume_client_stream() {
    timeout(WAIT, async {
        let f = Fixture::new();
        let listener = f.listen(FIRST, SCHEME).await;
        for receiver in [None, Some(OTHER)] {
            let (served, ()) = tokio::join!(serve_registered(&listener), async {
                let leg = f
                    .dial(
                        listener.local_addr().unwrap(),
                        FIRST,
                        SCHEME,
                        receiver,
                        Some(FROM),
                    )
                    .await;
                denied(f.outgoing(&leg));
                drop(leg.session().open_stream().await.unwrap());
            });
            assert!(served.is_err()); // EOF before any RV dispatch
            assert_eq!(f.counts(), (0, 0));
            f.accounting(0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn another_enrolled_or_unknown_sender_is_denied_before_diagnostic_io() {
    timeout(WAIT, async {
        let f = Fixture::new();
        let listener = f.listen(FIRST, SCHEME).await;
        for sender in [Some(OTHER), None] {
            let (dispatches, verifications) = f.counts();
            let (served, ()) = tokio::join!(serve_registered(&listener), async {
                let leg = f
                    .dial(
                        listener.local_addr().unwrap(),
                        FIRST,
                        SCHEME,
                        Some(TO),
                        sender,
                    )
                    .await;
                let scope = f.outgoing(&leg).unwrap();
                expect_no_ready(&leg, &scope).await;
            });
            denied(served);
            assert_eq!(f.counts(), (dispatches + 1, verifications + 1));
            f.accounting(0);
        }
    })
    .await
    .unwrap();
}
