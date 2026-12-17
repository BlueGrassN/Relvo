use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU8;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use relvo_core::dns::DnsResolver;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tunnel_server::{EgressPolicy, TunnelServerModule};
use relvo_core::{
    BoxedSessionAcceptor, CoreError, ListenerConfig, ResolvedHop, RouteDecision, SessionAcceptor,
    TargetEndpoint, TransportError, TunnelEndpoint, TunnelSession,
};
use relvo_diag::matrix::MatrixProbe;
use relvo_diag::reachability::{AuthenticatedLeg, DiagnosticGate, DiagnosticScope};
use relvo_diag::tcping::{DiagEchoPolicy, TcpingProbe};
use relvo_proto::v1::{
    DiagTaskRequest, DnsPolicy, EgressRulePolicy, ReachabilityProbeRequest, RouteLifecycleState,
};
use relvo_transport::frame::{FrameCmd, NextHopSpec, read_header, write_header};
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::{BoxedStream, TransportFactory};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::sleep;

const INGRESS: &str = "00000000-0000-0000-0000-00000000000a";
const RELAY: &str = "00000000-0000-0000-0000-00000000000b";
const EXIT: &str = "00000000-0000-0000-0000-00000000000c";
const RULE: &str = "00000000-0000-0000-0000-00000000000d";
const NIL: &str = "00000000-0000-0000-0000-000000000000";

fn route(port: u16) -> RouteDecision {
    let hops = [RELAY, EXIT]
        .into_iter()
        .zip(0..)
        .map(|(id, index)| ResolvedHop {
            hop_index: index,
            node_id: id.parse().unwrap(),
            scheme: "tls".into(),
            endpoint: "fixture.invalid".into(),
            via_endpoint: None,
            server_name: None,
            pinned_spki_sha256: None,
            tunnel_credential: None,
            grant: None,
            pro_extensions: HashMap::new(),
        })
        .collect();
    RouteDecision {
        rule_id: RULE.parse().unwrap(),
        hops,
        target: Some(TargetEndpoint {
            host: "localhost.".into(),
            port,
            weight: 1,
            dns_policy: DnsPolicy::System,
            allow_private_lan: true,
        }),
        pro_extensions: HashMap::new(),
    }
}

fn request(route: &RouteDecision) -> DiagTaskRequest {
    let target = route.target.as_ref().unwrap();
    DiagTaskRequest {
        task_id: "fixture".into(),
        rule_id: route.rule_id.to_string(),
        target_host: target.host.clone(),
        target_port: target.port.into(),
        probe_count: 2,
        timeout_ms: 1000,
        include_hops: true,
    }
}

struct Node {
    gate: DiagnosticGate,
    metrics: RuleMetrics,
}

impl Default for Node {
    fn default() -> Self {
        // Zero cooldown: tests reuse one node for repeated scopes/probes;
        // production cooldown behaviour is covered explicitly by a test
        // that constructs `DiagnosticGate::new()` itself.
        Self {
            gate: DiagnosticGate::with_cooldown(Duration::ZERO),
            metrics: RuleMetrics::default(),
        }
    }
}

impl Node {
    fn bind<'a>(
        &'a self,
        route: &'a RouteDecision,
        local: &str,
        peer: &str,
        leg: AuthenticatedLeg<'a>,
    ) -> Result<DiagnosticScope<'a>, CoreError> {
        DiagnosticScope::bind_with_gate(route, INGRESS, local, peer, leg, &self.gate, &self.metrics)
    }
}

// The fixture supplies the two authenticated identities out of band. The ephemeral TCP pair
// exercises production W3 stream/framing without a CA or an externally reachable listener.
async fn connection() -> (Arc<dyn TunnelSession>, TcpStream, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = TunnelEndpoint {
        scheme: "raw".into(),
        endpoint: listener.local_addr().unwrap().to_string(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    };
    let (s, accepted) = tokio::join!(RawTransportModule.connect(&endpoint), listener.accept());
    let (io, peer) = accepted.unwrap();
    (s.unwrap(), io, peer)
}

type FakeReply<'a, T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

struct FakeSession {
    stream: Mutex<Option<TcpStream>>,
    peer: SocketAddr,
    peer_id: uuid::Uuid,
}

impl TunnelSession for FakeSession {
    fn open_stream<'a, 'b>(&'a self) -> FakeReply<'b, BoxedStream>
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
        Some(self.peer_id)
    }

    fn is_multiplexed(&self) -> bool {
        false
    }

    fn close<'a, 'b>(&'a self) -> FakeReply<'b, ()>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
}

struct FakeAcceptor(TcpListener, uuid::Uuid);

impl SessionAcceptor for FakeAcceptor {
    fn accept_session<'a, 'b>(&'a self) -> FakeReply<'b, Arc<dyn TunnelSession>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async {
            let (tcp, peer) = self.0.accept().await?;
            Ok(Arc::new(FakeSession {
                stream: Mutex::new(Some(tcp)),
                peer,
                peer_id: self.1,
            }) as Arc<dyn TunnelSession>)
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.0.local_addr()?)
    }
}

struct FakeFactory(uuid::Uuid);

impl TransportFactory for FakeFactory {
    fn scheme(&self) -> &'static str {
        "raw"
    }

    fn connect<'s, 't, 'f>(&'s self, _: &'t TunnelEndpoint) -> FakeReply<'f, Arc<dyn TunnelSession>>
    where
        's: 'f,
        't: 'f,
        Self: 'f,
    {
        Box::pin(async { Err(TransportError::Unsupported) })
    }

    fn listen<'s, 't, 'f>(&'s self, cfg: &'t ListenerConfig) -> FakeReply<'f, BoxedSessionAcceptor>
    where
        's: 'f,
        't: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let listener = TcpListener::bind(cfg.listen_addr).await?;
            Ok(Box::new(FakeAcceptor(listener, self.0)) as BoxedSessionAcceptor)
        })
    }
}

fn echo_policy(
    route: &RouteDecision,
    ingress: &str,
    local: &str,
) -> (DiagEchoPolicy, Arc<RuleMetrics>) {
    let metrics = Arc::new(RuleMetrics::default());
    let (route, ingress, local) = (route.clone(), ingress.to_owned(), local.to_owned());
    (
        DiagEchoPolicy::new(
            Arc::new(DiagnosticGate::with_cooldown(Duration::ZERO)),
            metrics.clone(),
            move |_| Ok((route.clone(), ingress.clone(), local.clone())),
        ),
        metrics,
    )
}

fn echo_registry(peer: &str) -> TransportRegistry {
    let mut registry = TransportRegistry::new();
    registry.register(Arc::new(FakeFactory(peer.parse().unwrap())));
    registry
}

fn echo_listen_config() -> ListenerConfig {
    ListenerConfig {
        scheme: "raw".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    }
}

async fn raw_session(addr: SocketAddr) -> Arc<dyn TunnelSession> {
    let endpoint = TunnelEndpoint {
        scheme: "raw".into(),
        endpoint: addr.to_string(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    };
    RawTransportModule.connect(&endpoint).await.unwrap()
}

async fn sample(route: &RouteDecision, from: &str, to: &str) -> TcpingProbe {
    let (policy, server_metrics) = echo_policy(route, INGRESS, to);
    let server = TunnelServerModule::new(
        echo_registry(from),
        DnsResolver::new().unwrap(),
        Arc::new(policy),
        None,
    );
    let registered = server
        .listen_registered(&echo_listen_config(), "fixture.invalid:443")
        .await
        .unwrap();
    let session = raw_session(registered.local_addr().unwrap()).await;
    let client = Node::default();
    let out = client
        .bind(
            route,
            from,
            to,
            AuthenticatedLeg::Outgoing(session.as_ref()),
        )
        .unwrap();
    let req = request(route);
    let (observation, ()) = tokio::try_join!(out.echo(&req), async {
        registered.accept_registered().await.unwrap().await.unwrap()
    })
    .unwrap();
    for bytes in [client.metrics.drain_delta(), server_metrics.drain_delta()] {
        assert_eq!(bytes.diag_bytes, 6);
        assert_eq!(
            (bytes.raw_in, bytes.raw_out, bytes.wire_tx, bytes.wire_rx),
            (0, 0, 0, 0)
        );
    }
    observation
}

#[tokio::test]
async fn adjacent_legs_report_separate_handshakes_and_echo_rtt() {
    let route = route(443);
    for (index, (from, to)) in (0_u32..).zip([(INGRESS, RELAY), (RELAY, EXIT)]) {
        let sample = sample(&route, from, to).await;
        assert!(sample.handshake_rtt().is_some());
        let row = sample.segment();
        assert_eq!(
            (
                row.hop_index,
                row.from_node_id.as_str(),
                row.to_label.as_str()
            ),
            (index, from, to)
        );
        assert!(row.reachable && row.latency_ms > 0.0 && row.error_message.is_empty());
        assert!(row.packet_loss_pct.abs() < f64::EPSILON);
    }
}

#[tokio::test]
async fn equivalent_ids_update_one_matrix_row_and_a_spent_session_preserves_it() {
    let route = route(443);
    let mut matrix = MatrixProbe::new(NonZeroU8::new(2).unwrap(), Duration::from_secs(60));
    matrix.record(sample(&route, INGRESS, RELAY).await);
    let (policy, _server_metrics) = echo_policy(&route, INGRESS, RELAY);
    let server = TunnelServerModule::new(
        echo_registry(INGRESS),
        DnsResolver::new().unwrap(),
        Arc::new(policy),
        None,
    );
    let registered = server
        .listen_registered(&echo_listen_config(), "fixture.invalid:443")
        .await
        .unwrap();
    let session = raw_session(registered.local_addr().unwrap()).await;
    let client = Node::default();
    let outgoing = DiagnosticScope::bind_with_gate(
        &route,
        &INGRESS.replace('-', ""),
        &INGRESS.to_uppercase(),
        &RELAY.replace('-', ""),
        AuthenticatedLeg::Outgoing(session.as_ref()),
        &client.gate,
        &client.metrics,
    )
    .unwrap();
    let req = DiagTaskRequest {
        rule_id: RULE.to_uppercase().replace('-', ""),
        ..request(&route)
    };
    let (measurement, ()) = tokio::try_join!(outgoing.echo(&req), async {
        registered.accept_registered().await.unwrap().await.unwrap()
    })
    .unwrap();
    let rtt = measurement.handshake_rtt();
    matrix.record(measurement);
    let retry = outgoing.echo(&req).await.map(|row| matrix.record(row));
    assert!(matches!(
        retry,
        Err(CoreError::Transport(TransportError::Closed))
    ));
    assert_eq!(client.metrics.diag_bytes.load(), 6);
    let rows: Vec<_> = matrix.rows().collect();
    assert_eq!(rows.len(), 1);
    let (key, row) = rows[0];
    assert_eq!(key, RULE);
    assert_eq!(row.segment().from_node_id, INGRESS);
    assert_eq!(row.segment().to_label, RELAY);
    assert!(row.segment().reachable && row.segment().packet_loss_pct.abs() < f64::EPSILON);
    assert_eq!(row.handshake_rtt(), rtt);
}

#[tokio::test]
async fn mismatched_requests_and_busy_node_leave_the_session_unclaimed() {
    let (session, _io, _) = connection().await;
    let (node, route) = (Node::default(), route(443));
    let leg = || AuthenticatedLeg::Outgoing(session.as_ref());
    assert!(node.bind(&route, INGRESS, EXIT, leg()).is_err());
    assert!(node.bind(&route, EXIT, RELAY, leg()).is_err());
    for id in ["invalid", NIL] {
        assert!(node.bind(&route, id, RELAY, leg()).is_err());
        assert!(node.bind(&route, INGRESS, id, leg()).is_err());
        assert!(
            DiagnosticScope::bind_with_gate(
                &route,
                id,
                RELAY,
                EXIT,
                leg(),
                &node.gate,
                &node.metrics
            )
            .is_err()
        );
    }
    let scope = node.bind(&route, INGRESS, RELAY, leg()).unwrap();
    let req = request(&route);
    for id in ["invalid", NIL, EXIT] {
        let wrong = DiagTaskRequest {
            rule_id: id.into(),
            ..req.clone()
        };
        assert!(matches!(
            scope.echo(&wrong).await,
            Err(CoreError::PolicyDenied(_))
        ));
    }
    let bad = [
        DiagTaskRequest {
            target_host: "mismatch.invalid".into(),
            ..req.clone()
        },
        DiagTaskRequest {
            target_port: req.target_port + 1,
            ..req.clone()
        },
        DiagTaskRequest {
            probe_count: 0,
            ..req.clone()
        },
        DiagTaskRequest {
            probe_count: 9,
            ..req.clone()
        },
        DiagTaskRequest {
            timeout_ms: 15_001,
            ..req.clone()
        },
        DiagTaskRequest {
            include_hops: false,
            ..req.clone()
        },
    ];
    for mismatch in bad {
        assert!(scope.echo(&mismatch).await.is_err());
    }
    let _held = scope.acquire().unwrap();
    assert!(scope.echo(&req).await.is_err());
    assert_eq!(node.metrics.diag_bytes.load(), 0);
    session
        .open_stream()
        .await
        .expect("the one stream is still available");
}

#[tokio::test]
async fn responder_checks_peer_rule_endpoint_and_whole_header_before_payload() {
    let (session, _io, peer) = connection().await;
    let route = route(443);
    let node = Node::default();
    let scope = node
        .bind(&route, EXIT, RELAY, AuthenticatedLeg::Incoming(peer))
        .unwrap();
    let mut header = scope.header(FrameCmd::DiagEcho).unwrap();
    // The dispatcher consumes one hop (ttl 1 -> 0) before the policy runs,
    // and `serve_echo_accepted` authorizes the whole consumed header and
    // the accepted peer before any payload is read.
    assert!(
        scope
            .authorize_frame(peer, &header, FrameCmd::DiagEcho)
            .is_err()
    );
    header.hop_ttl = 0;
    let other = session.remote_addr().unwrap();
    assert_ne!(peer, other);
    assert!(matches!(
        scope.authorize_frame(other, &header, FrameCmd::DiagEcho),
        Err(CoreError::PolicyDenied(_))
    ));
    for mut bad in [0, 1, 2, 3, 4].map(|variant| (variant, header.clone())) {
        match bad.0 {
            0 => bad.1.rule_id = EXIT.parse().unwrap(),
            1 => bad.1.target.push('x'),
            2 => bad.1.cmd = FrameCmd::DiagThroughput,
            3 => bad.1.flags = 1,
            _ => bad.1.remaining_hops.push(NextHopSpec {
                next_node_id: EXIT.parse().unwrap(),
                scheme_code: 2,
                endpoint: "fixture.invalid".into(),
                via_endpoint: None,
            }),
        }
        assert!(matches!(
            scope.authorize_frame(peer, &bad.1, FrameCmd::DiagEcho),
            Err(CoreError::PolicyDenied(_))
        ));
    }
    let cmd = FrameCmd::DiagThroughput;
    let mut approved = scope.header(cmd).unwrap();
    approved.hop_ttl = 0;
    scope.authorize_frame(peer, &approved, cmd).unwrap();
    assert!(scope.authorize_frame(other, &approved, cmd).is_err());
    assert!(scope.header(FrameCmd::TcpConnect).is_err());
    assert_eq!(node.metrics.diag_bytes.load(), 0);

    // End-to-end via dispatcher + DiagEchoPolicy: a wrong-rule header is
    // denied before any payload byte is read/counted, while an approved
    // header carrying count 9 is read (one diag byte) then rejected.
    let (policy, server_metrics) = echo_policy(&route, INGRESS, EXIT);
    let server = TunnelServerModule::new(
        echo_registry(RELAY),
        DnsResolver::new().unwrap(),
        Arc::new(policy),
        None,
    );
    let registered = server
        .listen_registered(&echo_listen_config(), "fixture.invalid:443")
        .await
        .unwrap();
    let addr = registered.local_addr().unwrap();
    let mut bad_header = scope.header(FrameCmd::DiagEcho).unwrap();
    bad_header.rule_id = EXIT.parse().unwrap();
    let client = async {
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client, &bad_header).await.unwrap();
        client.write_u8(9).await.unwrap();
        let _ = client.read(&mut [0u8; 1]).await;
    };
    let ((), denied) = tokio::join!(client, async {
        registered.accept_registered().await.unwrap().await
    });
    assert!(
        matches!(denied, Ok(Err(CoreError::PolicyDenied(_)))),
        "{denied:?}"
    );
    assert_eq!(server_metrics.diag_bytes.load(), 0);

    let good_header = scope.header(FrameCmd::DiagEcho).unwrap();
    let client = async {
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client, &good_header).await.unwrap();
        client.write_u8(9).await.unwrap();
        let _ = client.read(&mut [0u8; 1]).await;
    };
    let ((), rejected) = tokio::join!(client, async {
        registered.accept_registered().await.unwrap().await
    });
    assert!(
        matches!(rejected, Ok(Err(CoreError::PolicyDenied(_)))),
        "{rejected:?}"
    );
    assert_eq!(server_metrics.diag_bytes.load(), 1);
}

#[tokio::test]
async fn w3_dispatches_echo_on_the_registered_fixture_connection() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let route = route(address.port());
    let (policy, metrics) = echo_policy(&route, INGRESS, EXIT);
    let server = TunnelServerModule::new(
        echo_registry(RELAY),
        DnsResolver::new().unwrap(),
        Arc::new(policy),
        None,
    );
    let mut cfg = echo_listen_config();
    cfg.listen_addr = address;
    let registered = server
        .listen_registered(&cfg, "fixture.invalid:443")
        .await
        .unwrap();
    let probe_node = Node::default();
    let probe_peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let frame = probe_node
        .bind(&route, EXIT, RELAY, AuthenticatedLeg::Incoming(probe_peer))
        .unwrap()
        .header(FrameCmd::DiagEcho)
        .unwrap();
    let mut client = TcpStream::connect(address).await.unwrap();
    let (accepted, ()) = tokio::join!(
        async { registered.accept_registered().await.unwrap().await },
        async {
            write_header(&mut client, &frame).await.unwrap();
            client.write_u8(1).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 0xa1);
            client.write_u8(1).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 1);
        }
    );
    assert!(accepted.is_ok(), "{accepted:?}");
    assert_eq!(metrics.diag_bytes.load(), 4);
}

#[tokio::test]
async fn stalled_handshake_returns_one_failure_and_only_counts_the_sent_byte() {
    let (session, _io, _) = connection().await;
    let (node, route) = (Node::default(), route(443));
    let scope = node
        .bind(
            &route,
            RELAY,
            EXIT,
            AuthenticatedLeg::Outgoing(session.as_ref()),
        )
        .unwrap();
    let req = DiagTaskRequest {
        timeout_ms: 25,
        ..request(&route)
    };
    let report = scope.echo(&req).await.unwrap();
    assert!(report.handshake_rtt().is_none());
    let row = report.segment();
    assert!(!row.reachable && row.latency_ms.abs() < f64::EPSILON);
    assert!((row.packet_loss_pct - 100.0).abs() < f64::EPSILON);
    assert!(row.error_message.contains("timed out"));
    assert_eq!(node.metrics.diag_bytes.load(), 1);
    assert!(scope.acquire().is_ok());
}

#[tokio::test]
async fn pending_echo_with_a_ready_reply_after_deadline_reports_one_timeout() {
    let (session, mut io, _) = connection().await;
    let (node, route) = (Node::default(), route(443));
    let leg = AuthenticatedLeg::Outgoing(session.as_ref());
    let scope = node.bind(&route, INGRESS, RELAY, leg).unwrap();
    let req = DiagTaskRequest {
        probe_count: 1,
        timeout_ms: 100,
        ..request(&route)
    };
    let mut probe = std::pin::pin!(scope.echo(&req));
    tokio::select! {
        result = &mut probe => panic!("probe ended before the Echo reply: {result:?}"),
        () = async {
            read_header(&mut io).await.unwrap();
            assert_eq!(io.read_u8().await.unwrap(), 1);
            io.write_u8(0xa1).await.unwrap();
            assert_eq!(io.read_u8().await.unwrap(), 1);
        } => {}
    }
    // The client is pending on the reply. Make it readable and resume it after expiry.
    io.write_u8(1).await.unwrap();
    sleep(Duration::from_millis(u64::from(req.timeout_ms) + 5)).await;
    let report = probe.await.unwrap();
    assert!(report.handshake_rtt().is_some());
    let row = report.segment();
    assert!(!row.reachable && row.latency_ms.abs() < f64::EPSILON);
    assert!((row.packet_loss_pct - 100.0).abs() < f64::EPSILON);
    assert!(row.error_message.contains("timed out"));
    assert_eq!(node.metrics.diag_bytes.load(), 3);
}

#[tokio::test]
async fn invalid_second_reply_preserves_only_the_first_rtt_and_counts_received_bytes() {
    let (session, mut io, _) = connection().await;
    let (node, route) = (Node::default(), route(443));
    let scope = node
        .bind(
            &route,
            INGRESS,
            RELAY,
            AuthenticatedLeg::Outgoing(session.as_ref()),
        )
        .unwrap();
    let req = request(&route);
    let (report, ()) = tokio::join!(scope.echo(&req), async {
        read_header(&mut io).await.unwrap();
        assert_eq!(io.read_u8().await.unwrap(), 2);
        sleep(Duration::from_millis(5)).await;
        io.write_u8(0xa1).await.unwrap();
        assert_eq!(io.read_u8().await.unwrap(), 1);
        sleep(Duration::from_millis(5)).await;
        io.write_u8(1).await.unwrap();
        assert_eq!(io.read_u8().await.unwrap(), 2);
        io.write_u8(3).await.unwrap();
    });
    let report = report.unwrap();
    assert!(report.handshake_rtt().unwrap() >= Duration::from_millis(5));
    assert!(report.segment().latency_ms >= 5.0);
    assert!((report.segment().packet_loss_pct - 50.0).abs() < f64::EPSILON);
    assert!(report.segment().reachable && !report.segment().error_message.is_empty());
    assert_eq!(node.metrics.diag_bytes.load(), 6);
}

struct EchoSession(Mutex<Option<BoxedStream>>);

type SessionResult<'a, T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

impl TunnelSession for EchoSession {
    fn open_stream<'a, 'b>(&'a self) -> SessionResult<'b, BoxedStream>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { self.0.lock().await.take().ok_or(TransportError::Closed) })
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(SocketAddr::from(([127, 0, 0, 1], 1)))
    }

    fn is_multiplexed(&self) -> bool {
        false
    }

    fn close<'a, 'b>(&'a self) -> SessionResult<'b, ()>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
}

async fn break_echo_writer(
    seq_to_fail: u8,
    buffered: bool,
) -> (Result<TcpingProbe, CoreError>, u64) {
    let (outbound, mut requests) = duplex(128);
    let (inbound, mut replies) = duplex(1);
    let stream = tokio::io::join(inbound, outbound);
    let stream: BoxedStream = if buffered {
        Box::new(tokio::io::BufWriter::new(stream))
    } else {
        Box::new(stream)
    };
    let session = EchoSession(Mutex::new(Some(stream)));
    let (node, route) = (Node::default(), route(443));
    let leg = AuthenticatedLeg::Outgoing(&session);
    let scope = node.bind(&route, INGRESS, RELAY, leg).unwrap();
    let req = request(&route);
    if seq_to_fail == 0 {
        drop(requests);
        return (scope.echo(&req).await, node.metrics.diag_bytes.load());
    }
    let (result, ()) = tokio::join!(scope.echo(&req), async move {
        read_header(&mut requests).await.unwrap();
        assert_eq!(requests.read_u8().await.unwrap(), 2);
        let mut reply = 0xa1;
        for seq in 1..seq_to_fail {
            replies.write_u8(reply).await.unwrap();
            assert_eq!(requests.read_u8().await.unwrap(), seq);
            reply = seq;
        }
        // Close the request sink before releasing the reply that permits the next sequence.
        drop(requests);
        replies.write_u8(reply).await.unwrap();
    });
    (result, node.metrics.diag_bytes.load())
}

#[tokio::test]
async fn rejected_second_write_preserves_zero_loss_for_the_only_transmitted_probe() {
    let (result, bytes) = break_echo_writer(2, false).await;
    let probe = result.unwrap();
    let row = probe.segment();
    assert!(probe.handshake_rtt().is_some() && row.reachable);
    assert_eq!(bytes, 4);
    let broken_pipe = io::ErrorKind::BrokenPipe.to_string();
    assert!(row.error_message.contains(&broken_pipe));
    assert!(row.packet_loss_pct.abs() < f64::EPSILON, "{row:?}");
}

#[tokio::test]
async fn failed_flush_counts_the_second_write_accepted_by_the_buffer() {
    let (result, bytes) = break_echo_writer(2, true).await;
    let probe = result.unwrap();
    let row = probe.segment();
    assert!(probe.handshake_rtt().is_some() && row.reachable);
    assert_eq!(bytes, 5);
    let broken_pipe = io::ErrorKind::BrokenPipe.to_string();
    assert!(row.error_message.contains(&broken_pipe));
    assert!((row.packet_loss_pct - 50.0).abs() < f64::EPSILON, "{row:?}");
}

#[tokio::test]
async fn rejected_header_or_first_echo_returns_the_error_without_a_loss_row() {
    let (before_header, header_bytes) = break_echo_writer(0, false).await;
    assert_eq!(header_bytes, 0);
    assert!(matches!(before_header, Err(CoreError::Io(_))));
    let (result, bytes) = break_echo_writer(1, false).await;
    assert_eq!(bytes, 2);
    let error = result.unwrap_err();
    assert!(matches!(error, CoreError::Io(e) if e.kind() == io::ErrorKind::BrokenPipe));
}

fn egress_policy(route: &RouteDecision) -> EgressPolicy {
    EgressPolicy {
        rule: EgressRulePolicy {
            rule_id: RULE.into(),
            lifecycle_state: RouteLifecycleState::Active.into(),
            ..Default::default()
        },
        target: route.target.clone().unwrap(),
        egress_bind_ip: None,
        proxy: None,
    }
}

#[tokio::test]
async fn strict_route_and_egress_families_intersect_before_address_validation() {
    use DnsPolicy::{AutoIpv4First, AutoIpv6First, Ipv4Only, Ipv6Only, System, Unspecified};
    let dns = DnsResolver::new().unwrap();
    let node = Node::default();
    let peer = "127.0.0.1:1234".parse().unwrap();
    for (strict, opposite, host) in [
        (Ipv4Only, Ipv6Only, "::1"),
        (Ipv6Only, Ipv4Only, "127.0.0.1"),
    ] {
        let req = ReachabilityProbeRequest {
            probe_id: "fixture".into(),
            host: host.into(),
            port: 443,
            timeout_ms: 500,
        };
        for (bound, explicit, default, conflict) in [
            (strict, System, Unspecified, false),
            (strict, AutoIpv6First, Unspecified, false),
            (System, Unspecified, strict, false),
            (AutoIpv4First, strict, Unspecified, false),
            (strict, strict, Unspecified, false),
            (strict, opposite, Unspecified, true),
            (strict, Unspecified, opposite, true),
        ] {
            let mut route = route(443);
            let target = route.target.as_mut().unwrap();
            target.host = host.into();
            target.dns_policy = bound;
            let mut policy = egress_policy(&route);
            policy.target.dns_policy = explicit;
            policy.rule.default_dns_policy = default.into();
            let scope = node
                .bind(&route, EXIT, RELAY, AuthenticatedLeg::Incoming(peer))
                .unwrap();
            let result = scope.reachability(&req, &policy, &dns).await;
            if conflict {
                assert!(matches!(result, Err(CoreError::PolicyDenied(_))));
            } else {
                let report = result.unwrap();
                assert!(report.dns_elapsed.is_none());
                assert!(!report.result.reachable);
                assert!(report.result.error_message.contains("address family"));
            }
        }
    }
}

#[tokio::test]
async fn only_selected_egress_can_measure_dns_and_loopback_stays_blocked() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let route = route(addr.port());
    let node = Node::default();
    let mut policy = egress_policy(&route);
    let req = ReachabilityProbeRequest {
        probe_id: "fixture".into(),
        host: "localhost.".into(),
        port: addr.port().into(),
        timeout_ms: 500,
    };
    let dns = DnsResolver::new().unwrap();
    let (session, _io, peer) = connection().await;
    let out = node
        .bind(
            &route,
            RELAY,
            EXIT,
            AuthenticatedLeg::Outgoing(session.as_ref()),
        )
        .unwrap();
    let relay = node
        .bind(&route, RELAY, INGRESS, AuthenticatedLeg::Incoming(peer))
        .unwrap();
    for wrong in [&out, &relay] {
        assert!(wrong.reachability(&req, &policy, &dns).await.is_err());
    }
    let scope = node
        .bind(&route, EXIT, RELAY, AuthenticatedLeg::Incoming(peer))
        .unwrap();
    let other = ReachabilityProbeRequest {
        host: "mismatch.invalid".into(),
        ..req.clone()
    };
    assert!(scope.reachability(&other, &policy, &dns).await.is_err());
    let measured = scope.reachability(&req, &policy, &dns).await.unwrap();
    assert!(measured.dns_elapsed.is_some());
    assert!(!measured.result.reachable && measured.result.latency_ms.abs() < f64::EPSILON);
    assert!(measured.result.error_message.contains("SSRF"));
    assert_eq!(measured.result.resolved_ip, "");
    assert!(
        tokio::time::timeout(Duration::from_millis(10), listener.accept())
            .await
            .is_err()
    );
    let mut blocked = route.clone();
    let target = blocked.target.as_mut().unwrap();
    target.port = 25;
    policy.target.port = 25;
    let blocked_req = ReachabilityProbeRequest {
        port: 25,
        ..req.clone()
    };
    let blocked_scope = node
        .bind(&blocked, EXIT, RELAY, AuthenticatedLeg::Incoming(peer))
        .unwrap();
    let report = blocked_scope
        .reachability(&blocked_req, &policy, &dns)
        .await
        .unwrap();
    assert!(report.dns_elapsed.is_none());
    assert!(!report.result.reachable && report.result.error_message.contains("port 25 is blocked"));
    let mut literal = route.clone();
    let target = literal.target.as_mut().unwrap();
    target.host = addr.ip().to_string();
    let req = ReachabilityProbeRequest {
        host: target.host.clone(),
        ..req
    };
    let mut policy = EgressPolicy {
        target: target.clone(),
        ..policy
    };
    let scope = node
        .bind(&literal, EXIT, RELAY, AuthenticatedLeg::Incoming(peer))
        .unwrap();
    let report = scope.reachability(&req, &policy, &dns).await.unwrap();
    assert!(report.dns_elapsed.is_none());
    assert!(!report.result.reachable);
    policy.rule.rule_id = EXIT.into();
    assert!(scope.reachability(&req, &policy, &dns).await.is_err());
    assert_eq!(node.metrics.diag_bytes.load(), 0);
}

#[tokio::test]
async fn reachability_rejects_invalid_probe_ids_before_any_io() {
    let dns = DnsResolver::new().unwrap();
    let node = Node::default();
    let peer = "127.0.0.1:1234".parse().unwrap();
    let route = route(443);
    let policy = egress_policy(&route);
    let scope = node
        .bind(&route, EXIT, RELAY, AuthenticatedLeg::Incoming(peer))
        .unwrap();
    for probe_id in ["", " ", "task\n2", &"x".repeat(129)] {
        let req = ReachabilityProbeRequest {
            probe_id: probe_id.into(),
            host: "localhost.".into(),
            port: 443,
            timeout_ms: 500,
        };
        assert!(
            matches!(
                scope.reachability(&req, &policy, &dns).await,
                Err(CoreError::PolicyDenied(_))
            ),
            "{probe_id:?}"
        );
    }
    assert_eq!(node.metrics.diag_bytes.load(), 0);
}

#[tokio::test]
async fn gated_scope_enforces_cooldown_after_a_completed_echo() {
    let gate = DiagnosticGate::new();
    let route = route(443);
    let (policy, _server_metrics) = echo_policy(&route, INGRESS, RELAY);
    let server = TunnelServerModule::new(
        echo_registry(INGRESS),
        DnsResolver::new().unwrap(),
        Arc::new(policy),
        None,
    );
    let registered = server
        .listen_registered(&echo_listen_config(), "fixture.invalid:443")
        .await
        .unwrap();
    let session = raw_session(registered.local_addr().unwrap()).await;
    let client = Node::default();
    let outgoing = DiagnosticScope::bind_with_gate(
        &route,
        INGRESS,
        INGRESS,
        RELAY,
        AuthenticatedLeg::Outgoing(session.as_ref()),
        &gate,
        &client.metrics,
    )
    .unwrap();
    let req = request(&route);
    let (observation, ()) = tokio::try_join!(outgoing.echo(&req), async {
        registered.accept_registered().await.unwrap().await.unwrap()
    })
    .unwrap();
    assert!(observation.handshake_rtt().is_some());
    drop(outgoing);
    // The spent session would fail with Closed if it were opened first; the
    // cooldown must deny admission before the session is touched.
    let second = DiagnosticScope::bind_with_gate(
        &route,
        INGRESS,
        INGRESS,
        RELAY,
        AuthenticatedLeg::Outgoing(session.as_ref()),
        &gate,
        &client.metrics,
    )
    .unwrap();
    assert!(matches!(
        second.echo(&req).await,
        Err(CoreError::PolicyDenied(reason)) if reason.contains("cooldown")
    ));
    assert_eq!(client.metrics.diag_bytes.load(), 6);
}

#[tokio::test]
async fn matrix_rotates_observed_legs_ignores_late_results_and_expires_idle_rows() {
    let route = route(443);
    let older = sample(&route, INGRESS, RELAY).await;
    let newest = sample(&route, INGRESS, RELAY).await;
    let rtt = newest.handshake_rtt();
    let mut matrix = MatrixProbe::new(NonZeroU8::MIN, Duration::from_secs(60));
    matrix.record(newest);
    matrix.record(older);
    assert_eq!(matrix.rows().count(), 1);
    let (rule_id, latest) = matrix.rows().next().unwrap();
    assert_eq!(rule_id, RULE);
    assert_eq!(latest.handshake_rtt(), rtt);
    matrix.record(sample(&route, RELAY, EXIT).await);
    assert_eq!(matrix.rows().count(), 1);
    let (_, latest) = matrix.rows().next().unwrap();
    assert_eq!(latest.segment().to_label, EXIT);
    let mut expiring = MatrixProbe::new(NonZeroU8::MIN, Duration::from_millis(30));
    expiring.record(sample(&route, RELAY, EXIT).await);
    assert_eq!(expiring.rows().count(), 1);
    sleep(Duration::from_millis(35)).await;
    assert_eq!(expiring.rows().count(), 0);
}

#[test]
fn matrix_stats_exact_values_over_recorded_rows() {
    use relvo_diag::matrix::stats_over;
    use relvo_proto::v1::DiagSegmentResult;

    let now = tokio::time::Instant::now();
    let seg = |latency_ms: f64, reachable: bool| DiagSegmentResult {
        latency_ms,
        reachable,
        ..Default::default()
    };
    let rows = [
        (now - Duration::from_secs(50), seg(10.0, true)),
        (now - Duration::from_secs(40), seg(20.0, true)),
        (now - Duration::from_secs(30), seg(40.0, true)),
        (now - Duration::from_secs(20), seg(0.0, false)),
        (now - Duration::from_secs(120), seg(999.0, true)),
    ];
    let stats = stats_over(
        rows.iter().map(|(at, s)| (*at, s)),
        Duration::from_secs(60),
        now,
    );
    assert_eq!(stats.samples, 4);
    assert_eq!(stats.p95_ms, 40.0);
    assert_eq!(stats.jitter_ms, 15.0);
    assert_eq!(stats.loss_ratio, 0.25);
    // The method form over a live matrix agrees on shape (all rows
    // are inside its retention window here).
    let matrix = MatrixProbe::new(NonZeroU8::new(4).unwrap(), Duration::from_secs(60));
    assert_eq!(matrix.stats(Duration::from_secs(60)).samples, 0);
}
