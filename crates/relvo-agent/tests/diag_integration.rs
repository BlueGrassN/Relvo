//! Loopback integration tests for the agent diag layer (127.0.0.1:0 only).
//! The fixture mirrors the diag crate's own test transports: sessions carry
//! an out-of-band authenticated peer id, and the physical dial address rides
//! in `via_endpoint` while the logical endpoint stays the enrolled one.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use relvo_agent::diag::{
    AgentDiagPolicy, DiagJobs, DiagSink, DiagState, ReplyContext, ThroughputBinding,
};
use relvo_core::dns::DnsResolver;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tunnel_server::diagnostic::ConnectedLeg;
use relvo_core::tunnel_server::{TunnelPolicy, TunnelServerModule};
use relvo_core::{
    BoxedSessionAcceptor, BoxedStream, CoreError, ListenerConfig, ResolvedHop, RouteDecision,
    SessionAcceptor, TargetEndpoint, TransportError, TransportFactory, TunnelEndpoint,
    TunnelSession,
};
use relvo_diag::reachability::{AuthenticatedLeg, DiagnosticGate, DiagnosticScope};
use relvo_diag::throughput::ThroughputGrant;
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{
    ControlEnvelope, DiagProgressEvent, DiagStage, DiagTaskRequest, DiagThroughputRequest,
    DnsPolicy,
};
use relvo_transport::registry::TransportRegistry;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::sleep;

const FROM: &str = "00000000-0000-0000-0000-000000000001";
const TO: &str = "00000000-0000-0000-0000-000000000002";
const OTHER: &str = "00000000-0000-0000-0000-000000000003";
const RULE: &str = "00000000-0000-0000-0000-000000000004";
const TASK: &str = "health-check-17";
const SCHEME: &str = "fixture";
const ENDPOINT: &str = "enrolled.invalid:443";

type Reply<'a, T, E = TransportError> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>;
type SessionRef = Arc<dyn TunnelSession>;

fn route() -> RouteDecision {
    RouteDecision {
        rule_id: RULE.parse().unwrap(),
        hops: vec![ResolvedHop {
            hop_index: 0,
            node_id: TO.parse().unwrap(),
            scheme: SCHEME.into(),
            endpoint: ENDPOINT.into(),
            via_endpoint: None,
            server_name: None,
            pinned_spki_sha256: None,
            tunnel_credential: None,
            grant: None,
            pro_extensions: std::collections::HashMap::new(),
        }],
        target: Some(TargetEndpoint {
            host: "localhost.".into(),
            port: 443,
            weight: 1,
            dns_policy: DnsPolicy::System,
            allow_private_lan: true,
        }),
        pro_extensions: std::collections::HashMap::new(),
    }
}

fn echo_request() -> DiagTaskRequest {
    DiagTaskRequest {
        task_id: "fixture".into(),
        rule_id: RULE.into(),
        target_host: "localhost.".into(),
        target_port: 443,
        probe_count: 2,
        timeout_ms: 1000,
        include_hops: true,
        next_node_id: String::new(),
    }
}

fn throughput_request() -> DiagThroughputRequest {
    DiagThroughputRequest {
        task_id: TASK.into(),
        target_node_id: TO.into(),
        endpoint: ENDPOINT.into(),
        scheme: SCHEME.into(),
        duration_secs: 2,
        streams: 1,
        ..Default::default()
    }
}

struct FakeSession {
    stream: AsyncMutex<Option<TcpStream>>,
    peer: SocketAddr,
    peer_id: Option<uuid::Uuid>,
}

impl TunnelSession for FakeSession {
    fn open_stream<'a, 'b>(&'a self) -> Reply<'b, BoxedStream>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async {
            self.stream
                .lock()
                .await
                .take()
                .map(|tcp| Box::new(tcp) as BoxedStream)
                .ok_or(TransportError::Closed)
        })
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
    fn peer_node_id(&self) -> Option<uuid::Uuid> {
        self.peer_id
    }
    fn is_multiplexed(&self) -> bool {
        false
    }
    fn close<'a, 'b>(&'a self) -> Reply<'b, ()>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
}

struct FakeAcceptor(TcpListener, Option<uuid::Uuid>);

impl SessionAcceptor for FakeAcceptor {
    fn accept_session<'a, 'b>(&'a self) -> Reply<'b, SessionRef>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async {
            let (tcp, peer) = self.0.accept().await?;
            Ok(Arc::new(FakeSession {
                stream: AsyncMutex::new(Some(tcp)),
                peer,
                peer_id: self.1,
            }) as SessionRef)
        })
    }
    fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.0.local_addr()?)
    }
}

struct FakeFactory {
    accepted_id: Option<uuid::Uuid>,
    dial_id: Option<uuid::Uuid>,
}

impl TransportFactory for FakeFactory {
    fn scheme(&self) -> &'static str {
        SCHEME
    }
    fn connect<'s, 't, 'f>(&'s self, target: &'t TunnelEndpoint) -> Reply<'f, SessionRef>
    where
        's: 'f,
        't: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let addr: SocketAddr = target
                .via_endpoint
                .as_deref()
                .unwrap_or(target.endpoint.as_str())
                .parse()
                .unwrap();
            let tcp = TcpStream::connect(addr).await?;
            Ok(Arc::new(FakeSession {
                peer: tcp.peer_addr()?,
                stream: AsyncMutex::new(Some(tcp)),
                peer_id: self.dial_id,
            }) as SessionRef)
        })
    }
    fn listen<'s, 't, 'f>(&'s self, cfg: &'t ListenerConfig) -> Reply<'f, BoxedSessionAcceptor>
    where
        's: 'f,
        't: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let listener = TcpListener::bind(cfg.listen_addr).await?;
            Ok(Box::new(FakeAcceptor(listener, self.accepted_id)) as BoxedSessionAcceptor)
        })
    }
}

fn registry(factory: Arc<FakeFactory>) -> TransportRegistry {
    let mut registry = TransportRegistry::new();
    registry.register(factory);
    registry
}

fn listen_config() -> ListenerConfig {
    ListenerConfig {
        scheme: SCHEME.into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: None,
        pro_extensions: std::collections::HashMap::new(),
    }
}

fn from_id() -> uuid::Uuid {
    FROM.parse().unwrap()
}

fn to_id() -> uuid::Uuid {
    TO.parse().unwrap()
}

/// Server node running the composite agent policy over `state`, accepting
/// legs whose authenticated peer is `accepted_id` on edge `ingress -> TO`.
async fn serve(
    state: Arc<DiagState>,
    accepted_id: Option<uuid::Uuid>,
) -> (
    TunnelServerModule,
    relvo_core::tunnel_server::diagnostic::RegisteredListener<'static>,
    SocketAddr,
    Arc<AgentDiagPolicy>,
) {
    serve_as(state, accepted_id, FROM).await
}

async fn serve_as(
    state: Arc<DiagState>,
    accepted_id: Option<uuid::Uuid>,
    ingress: &str,
) -> (
    TunnelServerModule,
    relvo_core::tunnel_server::diagnostic::RegisteredListener<'static>,
    SocketAddr,
    Arc<AgentDiagPolicy>,
) {
    let route = route();
    let policy = Arc::new(AgentDiagPolicy::new(
        state.clone(),
        {
            let route = route.clone();
            let ingress = ingress.to_owned();
            move |_| Ok((route.clone(), ingress.clone(), TO.to_owned()))
        },
        {
            let route = route.clone();
            let ingress = ingress.to_owned();
            move |_| {
                Ok(ThroughputBinding {
                    route: route.clone(),
                    ingress: ingress.clone(),
                    local: TO.to_owned(),
                    task_id: TASK.to_owned(),
                    payload_bytes: None,
                })
            }
        },
    ));
    let factory = Arc::new(FakeFactory {
        accepted_id,
        dial_id: Some(to_id()),
    });
    let server = TunnelServerModule::new(
        registry(factory),
        DnsResolver::new().unwrap(),
        policy.clone() as Arc<dyn TunnelPolicy>,
        None,
    );
    // The registered listener borrows the server; leak one handle so the
    // returned clone and listener share the same stable inner state.
    let server: &'static TunnelServerModule = Box::leak(Box::new(server));
    let registered = server
        .listen_registered(&listen_config(), ENDPOINT)
        .await
        .unwrap();
    let addr = registered.local_addr().unwrap();
    (server.clone(), registered, addr, policy)
}

async fn client_session(addr: SocketAddr) -> SessionRef {
    let factory = Arc::new(FakeFactory {
        accepted_id: None,
        dial_id: Some(to_id()),
    });
    let endpoint = TunnelEndpoint {
        scheme: SCHEME.into(),
        endpoint: addr.to_string(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: std::collections::HashMap::new(),
    };
    registry(factory).connect(&endpoint).await.unwrap()
}

struct ClientNode {
    gate: DiagnosticGate,
    metrics: RuleMetrics,
}

impl Default for ClientNode {
    fn default() -> Self {
        Self {
            gate: DiagnosticGate::with_cooldown(Duration::ZERO),
            metrics: RuleMetrics::default(),
        }
    }
}

async fn client_echo(
    client: &ClientNode,
    route: &RouteDecision,
    addr: SocketAddr,
) -> Result<relvo_diag::tcping::TcpingProbe, CoreError> {
    client_echo_as(client, route, addr, FROM, FROM).await
}

async fn client_echo_as(
    client: &ClientNode,
    route: &RouteDecision,
    addr: SocketAddr,
    ingress: &str,
    local: &str,
) -> Result<relvo_diag::tcping::TcpingProbe, CoreError> {
    let session = client_session(addr).await;
    let scope = DiagnosticScope::bind_with_gate(
        route,
        ingress,
        local,
        TO,
        AuthenticatedLeg::Outgoing(session.as_ref()),
        &client.gate,
        &client.metrics,
    )?;
    scope.echo(&echo_request()).await
}

#[tokio::test]
async fn composite_delegates_echo_through_the_one_shared_gate() {
    // 40 ms global gate cooldown + default 5 s per-principal window: the
    // same peer stays denied after the global cooldown expires, while a
    // different authenticated peer is admitted (two-tier quota).
    let state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::from_millis(40)),
    )));
    let (_server, registered, addr, policy) = serve(state.clone(), Some(from_id())).await;
    assert!(
        Arc::ptr_eq(policy.gate(), state.gate()),
        "gate must be shared"
    );
    let route = route();
    let client = ClientNode::default();

    let session_echo = client_echo(&client, &route, addr);
    let accept = async {
        registered
            .accept_registered()
            .await
            .unwrap()
            .await
            .unwrap()
            .unwrap();
    };
    let (probe, ()) = tokio::join!(session_echo, accept);
    let probe = probe.unwrap();
    assert!(probe.segment().reachable);
    // Served echo bytes land in the per-rule bucket, not the default one.
    assert!(state.metrics_for(route.rule_id).unwrap().diag_bytes.load() > 0);
    assert_eq!(state.default_metrics().diag_bytes.load(), 0);

    // Immediate retry: denied (global cooldown and/or principal window).
    let retry = client_echo(&client, &route, addr);
    let accept2 = async {
        let _ = registered.accept_registered().await.unwrap().await;
    };
    let (retry, ()) = tokio::join!(retry, accept2);
    // A denial surfaces as an unreachable probe (diag echo contract).
    assert!(
        !retry.unwrap().segment().reachable,
        "cooldown tiers must deny the immediate retry"
    );

    // Past the 40 ms global cooldown but inside the same peer's 5 s
    // principal window: still denied.
    sleep(Duration::from_millis(60)).await;
    let retry2 = client_echo(&client, &route, addr);
    let accept3 = async {
        let _ = registered.accept_registered().await.unwrap().await;
    };
    let (retry2, ()) = tokio::join!(retry2, accept3);
    assert!(
        !retry2.unwrap().segment().reachable,
        "per-principal cooldown must deny the same peer within its window"
    );

    // A different authenticated peer (other ingress edge, same shared
    // state/gate) is admitted immediately.
    let other_id: uuid::Uuid = OTHER.parse().unwrap();
    let (_server2, registered2, addr2, _policy2) =
        serve_as(state.clone(), Some(other_id), OTHER).await;
    let other_route = route.clone();
    let other_echo = client_echo_as(&client, &other_route, addr2, OTHER, OTHER);
    let accept4 = async {
        registered2
            .accept_registered()
            .await
            .unwrap()
            .await
            .unwrap()
            .unwrap();
    };
    let (other, ()) = tokio::join!(other_echo, accept4);
    assert!(
        other.unwrap().segment().reachable,
        "a different principal must not be starved by the first peer's window"
    );
}

#[tokio::test]
async fn composite_serves_throughput_with_local_snapshot_grant() {
    let state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let (_server, registered, addr, _policy) = serve(state.clone(), Some(from_id())).await;
    let route = route();
    let client = ClientNode::default();
    let factory = Arc::new(FakeFactory {
        accepted_id: None,
        dial_id: Some(to_id()),
    });
    let endpoint = TunnelEndpoint {
        scheme: SCHEME.into(),
        endpoint: ENDPOINT.into(),
        via_endpoint: Some(addr.to_string()),
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: std::collections::HashMap::new(),
    };
    let leg = ConnectedLeg::connect(&registry(factory), &endpoint, None)
        .await
        .unwrap();
    let scope = DiagnosticScope::bind_with_gate(
        &route,
        FROM,
        FROM,
        TO,
        AuthenticatedLeg::Outgoing(leg.session()),
        &client.gate,
        &client.metrics,
    )
    .unwrap();
    let grant = ThroughputGrant::new(TASK, &route, FROM, 0).unwrap();
    let request = throughput_request();
    let (probe, ()) = tokio::join!(scope.throughput(&request, grant, &leg), async {
        registered
            .accept_registered()
            .await
            .unwrap()
            .await
            .unwrap()
            .unwrap();
    });
    let probe = probe.unwrap();
    assert_eq!(probe.delivered_bytes, 32 * 1024);
    assert!(probe.mbps() > 0.0);
    // Serving counted into the per-rule metrics registry.
    let metrics = state.metrics_for(route.rule_id).unwrap();
    assert!(metrics.diag_bytes.load() > 0);
}

#[tokio::test]
async fn peer_none_is_denied_fail_closed_without_io() {
    let state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    // Accepted sessions authenticate nobody (raw-style): diag must deny.
    let (_server, registered, addr, _policy) = serve(state.clone(), None).await;
    let route = route();
    let client = ClientNode::default();
    let attempt = client_echo(&client, &route, addr);
    let accept = async {
        let _ = registered.accept_registered().await.unwrap().await;
    };
    let (result, ()) = tokio::join!(attempt, accept);
    // Denial surfaces as an unreachable probe, with no diagnostic bytes served.
    assert!(!result.unwrap().segment().reachable);
    assert_eq!(state.default_metrics().diag_bytes.load(), 0);
}

fn collecting_sink(collected: Arc<Mutex<Vec<ControlEnvelope>>>) -> Arc<DiagSink> {
    Arc::new(move |envelope: ControlEnvelope| {
        collected.lock().unwrap().push(envelope);
    })
}

fn progress_events(collected: &[ControlEnvelope]) -> Vec<DiagProgressEvent> {
    collected
        .iter()
        .filter_map(|env| match &env.payload {
            Some(Payload::DiagProgressEvent(event)) => Some(event.clone()),
            _ => None,
        })
        .collect()
}

fn loopback_dialer(addr: SocketAddr, calls: Arc<AtomicUsize>) -> Arc<relvo_agent::diag::DialLeg> {
    loopback_dialer_with(addr, calls, Some(to_id()), true)
}

/// Dialer whose sessions authenticate as `dial_peer`. With `checked`, it
/// enforces hop node binding itself (mimicking `connect_hop`); without,
/// the jobs layer's own peer-mismatch defense must catch a wrong peer.
fn loopback_dialer_with(
    addr: SocketAddr,
    calls: Arc<AtomicUsize>,
    dial_peer: Option<uuid::Uuid>,
    checked: bool,
) -> Arc<relvo_agent::diag::DialLeg> {
    let registry = Arc::new(registry(Arc::new(FakeFactory {
        accepted_id: None,
        dial_id: dial_peer,
    })));
    Arc::new(move |hop: ResolvedHop| {
        let registry = registry.clone();
        calls.fetch_add(1, SeqCst);
        Box::pin(async move {
            let endpoint = TunnelEndpoint {
                scheme: hop.scheme.clone(),
                endpoint: hop.endpoint.clone(),
                via_endpoint: Some(addr.to_string()),
                server_name: hop.server_name.clone(),
                pinned_spki_sha256: hop.pinned_spki_sha256.clone(),
                auth_credential: hop.tunnel_credential.clone(),
                pro_extensions: hop.pro_extensions.clone(),
            };
            let leg = ConnectedLeg::connect(&registry, &endpoint, None)
                .await
                .map_err(CoreError::Transport)?;
            if checked && leg.session().peer_node_id() != Some(hop.node_id) {
                return Err(TransportError::Auth("dialled peer is not the hop node".into()).into());
            }
            Ok(leg)
        })
    })
}

/// Dialer that serves the first hop (TO) over loopback and fails every
/// later hop, for partial-progress failure tests.
fn failing_later_hop_dialer(
    addr: SocketAddr,
    calls: Arc<AtomicUsize>,
) -> Arc<relvo_agent::diag::DialLeg> {
    let inner = loopback_dialer(addr, calls);
    Arc::new(move |hop: ResolvedHop| {
        if hop.node_id == to_id() {
            inner(hop)
        } else {
            Box::pin(async { Err(CoreError::Transport(TransportError::Closed)) })
        }
    })
}

#[tokio::test]
async fn jobs_echo_records_matrix_and_emits_correlated_progress() {
    let server_state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let (_server, registered, addr, _policy) = serve(server_state, Some(from_id())).await;

    let client_state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let collected = Arc::new(Mutex::new(Vec::new()));
    let dials = Arc::new(AtomicUsize::new(0));
    let jobs = DiagJobs::new(
        client_state.clone(),
        collecting_sink(collected.clone()),
        loopback_dialer(addr, dials.clone()),
    );
    let ctx = ReplyContext {
        correlation_id: "corr-9".into(),
        reply_to: "msg-9".into(),
    };
    let route = route();
    let request = echo_request();
    let mut observed = None;
    let run = jobs.run_echo(&ctx, &request, &route, FROM, FROM, |segments| {
        assert_eq!(client_state.matrix_row_count(), 1);
        assert_eq!(
            collected.lock().unwrap().len(),
            1,
            "only Started is visible"
        );
        observed = Some(segments.to_vec());
    });
    let accept = async {
        registered
            .accept_registered()
            .await
            .unwrap()
            .await
            .unwrap()
            .unwrap();
    };
    let (result, ()) = tokio::join!(run, accept);
    let segments = result.unwrap();
    assert_eq!(observed.as_deref(), Some(segments.as_slice()));
    assert_eq!(segments.len(), 1);
    assert!(segments[0].reachable);
    assert!(
        segments[0].handshake_rtt_ms > 0,
        "loopback handshake RTT must propagate into the segment result"
    );
    assert_eq!(dials.load(SeqCst), 1);
    assert_eq!(client_state.matrix_row_count(), 1);

    let envelopes = collected.lock().unwrap();
    assert!(
        envelopes
            .iter()
            .all(|env| env.correlation_id == "corr-9" && env.reply_to == "msg-9")
    );
    let events = progress_events(&envelopes);
    assert_eq!(events.len(), 3);
    let stages: Vec<i32> = events.iter().map(|e| e.stage_state).collect();
    assert_eq!(
        stages,
        vec![
            DiagStage::Started as i32,
            DiagStage::Running as i32,
            DiagStage::Completed as i32
        ]
    );
    let seqs: Vec<u32> = events.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![0, 1, 2]);
    assert_eq!(events[2].segments.len(), 1);
}

#[tokio::test]
async fn jobs_throughput_mismatch_never_dials_and_valid_request_completes() {
    let server_state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let (_server, registered, addr, _policy) = serve(server_state, Some(from_id())).await;

    let client_state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let collected = Arc::new(Mutex::new(Vec::new()));
    let dials = Arc::new(AtomicUsize::new(0));
    let jobs = DiagJobs::new(
        client_state.clone(),
        collecting_sink(collected.clone()),
        loopback_dialer(addr, dials.clone()),
    );
    let ctx = ReplyContext {
        correlation_id: "corr-7".into(),
        reply_to: "msg-7".into(),
    };
    let route = route();

    // Mismatch against the local snapshot: fail closed before any dial.
    let mut bad = throughput_request();
    bad.endpoint = "other.invalid:443".into();
    let denied = jobs.run_throughput(&ctx, &bad, &route, FROM, FROM).await;
    assert!(denied.is_err());
    assert_eq!(dials.load(SeqCst), 0, "mismatch must not dial");
    {
        let envelopes = collected.lock().unwrap();
        let events = progress_events(&envelopes);
        assert_eq!(events.last().unwrap().stage_state, DiagStage::Failed as i32);
    }

    // Exact match: budget split into paced chunks over the requested
    // 2s (fresh dial per chunk — sessions claim one stream), so the
    // elapsed time reflects the requested duration, not a burst.
    let request = throughput_request();
    let accept_loop = tokio::spawn(async move {
        while let Ok(handle) = registered.accept_registered().await {
            tokio::spawn(async move {
                let _ = handle.await;
            });
        }
    });
    let started = std::time::Instant::now();
    let result = jobs
        .run_throughput(&ctx, &request, &route, FROM, FROM)
        .await;
    let elapsed = started.elapsed();
    accept_loop.abort();
    let probe = result.unwrap();
    assert!(
        elapsed >= Duration::from_millis(1800),
        "duration-true loop: elapsed {elapsed:?} must cover the requested 2s"
    );
    assert!(probe.elapsed >= Duration::from_millis(1800));
    assert_eq!(
        probe.delivered_bytes,
        32 * 1024,
        "cumulative bytes capped at the grant budget"
    );
    assert!(probe.mbps() > 0.0);
    assert_eq!(
        dials.load(SeqCst),
        1,
        "single paced chunk for a 2s job (chunk spacing clears the 5s per-principal cooldown)"
    );
    let envelopes = collected.lock().unwrap();
    let events = progress_events(&envelopes);
    assert_eq!(
        events.last().unwrap().stage_state,
        DiagStage::Completed as i32
    );
    assert!(events.last().unwrap().throughput_mbps > 0.0);
}

#[tokio::test]
async fn jobs_echo_mismatched_peer_dialer_is_denied() {
    let server_state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let (_server, _registered, addr, _policy) = serve(server_state, Some(from_id())).await;

    let client_state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let collected = Arc::new(Mutex::new(Vec::new()));
    let dials = Arc::new(AtomicUsize::new(0));
    // Unchecked dialer whose session authenticates as a DIFFERENT node
    // than the snapshot hop: the jobs layer must deny after dial.
    let other: uuid::Uuid = "00000000-0000-0000-0000-000000000003".parse().unwrap();
    let jobs = DiagJobs::new(
        client_state.clone(),
        collecting_sink(collected.clone()),
        loopback_dialer_with(addr, dials.clone(), Some(other), false),
    );
    let ctx = ReplyContext {
        correlation_id: "corr-5".into(),
        reply_to: "msg-5".into(),
    };
    let route = route();
    let request = echo_request();
    let result = jobs
        .run_echo(&ctx, &request, &route, FROM, FROM, |_| {
            panic!("unexpected peer observed")
        })
        .await;
    assert!(
        result.is_err(),
        "mismatched authenticated peer must be denied"
    );
    assert_eq!(dials.load(SeqCst), 1);
    assert_eq!(client_state.matrix_row_count(), 0);
    let envelopes = collected.lock().unwrap();
    let events = progress_events(&envelopes);
    assert_eq!(events.last().unwrap().stage_state, DiagStage::Failed as i32);
    assert_eq!(events.last().unwrap().segments.len(), 0);
}

#[tokio::test]
async fn jobs_echo_failed_event_carries_completed_segments() {
    let server_state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let (_server, registered, addr, _policy) = serve(server_state, Some(from_id())).await;

    let client_state = Arc::new(DiagState::with_gate(Arc::new(
        DiagnosticGate::with_cooldown(Duration::ZERO),
    )));
    let collected = Arc::new(Mutex::new(Vec::new()));
    let dials = Arc::new(AtomicUsize::new(0));
    let jobs = DiagJobs::new(
        client_state.clone(),
        collecting_sink(collected.clone()),
        failing_later_hop_dialer(addr, dials.clone()),
    );
    let ctx = ReplyContext {
        correlation_id: "corr-3".into(),
        reply_to: "msg-3".into(),
    };
    // Two-hop route FROM -> TO -> EXIT; the second leg dial fails.
    let mut route = route();
    route.hops.push(ResolvedHop {
        hop_index: 1,
        node_id: "00000000-0000-0000-0000-00000000000c".parse().unwrap(),
        scheme: SCHEME.into(),
        endpoint: ENDPOINT.into(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions: std::collections::HashMap::new(),
    });
    let request = echo_request();
    let run = jobs.run_echo(&ctx, &request, &route, FROM, FROM, |_| {
        panic!("partial echo observed")
    });
    let accept = async {
        registered
            .accept_registered()
            .await
            .unwrap()
            .await
            .unwrap()
            .unwrap();
    };
    let (result, ()) = tokio::join!(run, accept);
    assert!(result.is_err());
    assert_eq!(client_state.matrix_row_count(), 1);
    let envelopes = collected.lock().unwrap();
    let events = progress_events(&envelopes);
    let failed = events.last().unwrap();
    assert_eq!(failed.stage_state, DiagStage::Failed as i32);
    assert_eq!(
        failed.segments.len(),
        2,
        "completed and failed legs both retained"
    );
    assert!(failed.segments[0].reachable);
    let loss = &failed.segments[1];
    assert_eq!(loss.from_node_id, TO);
    assert_eq!(loss.to_label, route.hops[1].node_id.to_string());
    assert!(!loss.reachable);
    assert!((loss.packet_loss_pct - 100.0).abs() < f64::EPSILON);
    assert!(failed.error.is_some());
}

#[tokio::test]
async fn jobs_reachability_propagates_dns_ms() {
    use prost::Message as _;
    use relvo_core::tunnel_server::EgressPolicy;
    use relvo_proto::v1::{
        EgressRulePolicy, ReachabilityProbeRequest, ReachabilityProbeResult, RouteLifecycleState,
    };

    // Loopback listener: TCP connects complete via the kernel backlog;
    // "localhost." is a named host, so DNS elapsed is measurable.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut route = route();
    if let Some(target) = route.target.as_mut() {
        target.port = port;
    }
    let gate = DiagnosticGate::with_cooldown(Duration::ZERO);
    let metrics = RuleMetrics::default();
    let peer: SocketAddr = "127.0.0.1:1234".parse().unwrap();
    // Incoming final-egress scope on TO for edge FROM -> TO.
    let scope = DiagnosticScope::bind_with_gate(
        &route,
        FROM,
        TO,
        FROM,
        AuthenticatedLeg::Incoming(peer),
        &gate,
        &metrics,
    )
    .unwrap();
    let policy = EgressPolicy {
        rule: EgressRulePolicy {
            rule_id: RULE.into(),
            lifecycle_state: RouteLifecycleState::Active.into(),
            ..Default::default()
        },
        target: route.target.clone().unwrap(),
        egress_bind_ip: None,
        proxy: None,
    };
    let dns = DnsResolver::new().unwrap();
    let collected = Arc::new(Mutex::new(Vec::new()));
    let jobs = DiagJobs::new(
        Arc::new(DiagState::with_gate(Arc::new(
            DiagnosticGate::with_cooldown(Duration::ZERO),
        ))),
        collecting_sink(collected.clone()),
        loopback_dialer(
            listener.local_addr().unwrap(),
            Arc::new(AtomicUsize::new(0)),
        ),
    );
    let ctx = ReplyContext {
        correlation_id: "corr-reach".into(),
        reply_to: "msg-reach".into(),
    };
    let req = ReachabilityProbeRequest {
        probe_id: "probe-dns-1".into(),
        host: "localhost.".into(),
        port: u32::from(port),
        timeout_ms: 5000,
    };
    let result = jobs
        .run_reachability(&ctx, &scope, &req, &policy, &dns)
        .await
        .unwrap();
    // Loopback answers are always SSRF-forbidden, so the probe is
    // unreachable — but DNS resolution still happened and its
    // elapsed time must propagate (mirrors the diag crate's case).
    assert!(!result.reachable);
    assert!(
        result.error_message.contains("SSRF"),
        "{}",
        result.error_message
    );
    assert!(result.dns_ms > 0, "named-host DNS elapsed must propagate");
    let bytes = result.encode_to_vec();
    let back = ReachabilityProbeResult::decode(&*bytes).unwrap();
    assert_eq!(
        back.dns_ms, result.dns_ms,
        "dns_ms must survive the proto roundtrip"
    );
    let envelopes = collected.lock().unwrap();
    assert!(envelopes.iter().any(|env| matches!(
        &env.payload,
        Some(Payload::ReachabilityProbeResult(r)) if r.dns_ms == result.dns_ms
    )));
}
