use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use relvo_core::metrics::RuleMetrics;
use relvo_core::{
    CoreError, ResolvedHop, RouteDecision, TargetEndpoint, TransportError, TunnelSession,
};
use relvo_proto::v1::{DiagThroughputRequest, DnsPolicy};
use relvo_transport::BoxedStream;
use relvo_transport::frame::{FrameCmd, RvFrameHeader, read_header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::Mutex;

use super::ThroughputGrant;
use crate::reachability::{AuthenticatedLeg, DiagnosticGate, DiagnosticScope};

const FROM: &str = "00000000-0000-0000-0000-000000000001";
const TO: &str = "00000000-0000-0000-0000-000000000002";
const OTHER: &str = "00000000-0000-0000-0000-000000000003";
const RULE: &str = "00000000-0000-0000-0000-000000000004";
const TASK: &str = "health-check-17";
const DEFAULT_BYTES: u32 = 32 * 1024;

fn route() -> RouteDecision {
    RouteDecision {
        rule_id: RULE.parse().unwrap(),
        hops: vec![ResolvedHop {
            hop_index: 0,
            node_id: TO.parse().unwrap(),
            scheme: "tls".into(),
            endpoint: "enrolled.invalid:443".into(),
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
        endpoint: "enrolled.invalid:443".into(),
        scheme: "tls".into(),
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
        Self {
            // Wire tests reuse the node immediately after a completed transfer.
            gate: DiagnosticGate::with_cooldown(Duration::ZERO),
            metrics: RuleMetrics::default(),
        }
    }
}

impl Node {
    fn scope<'a>(
        &'a self,
        route: &'a RouteDecision,
        leg: AuthenticatedLeg<'a>,
    ) -> DiagnosticScope<'a> {
        let peer = route.hops[0].node_id.to_string();
        let (local, remote) = match leg {
            AuthenticatedLeg::Outgoing(_) => (FROM, peer.as_str()),
            AuthenticatedLeg::Incoming(_) => (peer.as_str(), FROM),
        };
        DiagnosticScope::bind_with_gate(route, FROM, local, remote, leg, &self.gate, &self.metrics)
            .unwrap()
    }

    fn assert_diag_only(&self, expected: u64) {
        let delta = self.metrics.drain_delta();
        assert_eq!(delta.diag_bytes, expected);
        assert_eq!(
            (delta.raw_in, delta.raw_out, delta.wire_rx, delta.wire_tx),
            (0, 0, 0, 0)
        );
    }
}

// The in-memory session and receiver share this synthetic peer address.
fn peer() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 1))
}

struct Session(Mutex<Option<BoxedStream>>, SocketAddr);

type Open<'a, T> = Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

impl TunnelSession for Session {
    fn open_stream<'a, 'b>(&'a self) -> Open<'b, BoxedStream>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { self.0.lock().await.take().ok_or(TransportError::Closed) })
    }

    fn is_multiplexed(&self) -> bool {
        false
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.1)
    }

    fn close<'a, 'b>(&'a self) -> Open<'b, ()>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
}

fn connection() -> (Session, DuplexStream) {
    let (local, remote) = duplex(257);
    (Session(Mutex::new(Some(Box::new(local))), peer()), remote)
}

async fn dispatch(io: &mut (impl AsyncRead + Unpin)) -> RvFrameHeader {
    let mut header = read_header(io).await.unwrap();
    assert_eq!((header.cmd, header.hop_ttl), (FrameCmd::DiagThroughput, 1));
    header.hop_ttl -= 1;
    header
}

const READY: u8 = 0xb1;
const MAX_PAYLOAD: u32 = 1024 * 1024 - 1024;

fn setup(seconds: u8, task: &[u8], size: u32) -> Vec<u8> {
    let mut bytes = vec![seconds, u8::try_from(task.len()).unwrap()];
    bytes.extend(size.to_be_bytes());
    bytes.extend(task);
    bytes
}

async fn read_setup(io: &mut DuplexStream, size: u32, seconds: u8) {
    dispatch(io).await;
    let expected = setup(seconds, TASK.as_bytes(), size);
    let mut actual = vec![0; expected.len()];
    io.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, expected);
}

fn consumed(scope: &DiagnosticScope<'_>) -> RvFrameHeader {
    let mut header = scope.header(FrameCmd::DiagThroughput).unwrap();
    header.hop_ttl -= 1;
    header
}

#[test]
fn local_grant_rejects_invalid_jobs_and_payload_limits() {
    let route = route();
    for id in ["", " ", "task\n2", &"x".repeat(129)] {
        assert!(ThroughputGrant::new(id, &route, FROM, 0).is_err());
    }
    assert!(ThroughputGrant::new(TASK, &route, FROM, 1).is_err());
    assert!(ThroughputGrant::new(TASK, &route, "unknown", 0).is_err());
    for size in [0, MAX_PAYLOAD + 1, u32::MAX] {
        assert!(grant(&route).with_payload_bytes(size).is_err());
    }
    for size in [1, MAX_PAYLOAD] {
        assert!(grant(&route).with_payload_bytes(size).is_ok());
    }
}

#[tokio::test]
async fn request_and_grant_must_match_before_opening_the_only_stream() {
    let route = route();
    let (session, _remote) = connection();
    let node = Node::default();
    let scope = node.scope(&route, AuthenticatedLeg::Outgoing(&session));
    for case in 0..11 {
        let mut req = request();
        match case {
            0 => req.task_id.clear(),
            1 => req.task_id.push('x'),
            2 => req.target_node_id = OTHER.into(),
            3 => req.target_node_id = "unknown".into(),
            4 => req.endpoint = "different.invalid:443".into(),
            5 => req.scheme = "raw".into(),
            6 => req.duration_secs = 0,
            7 => req.duration_secs = 16,
            8 => req.streams = 0,
            9 => req.streams = 2,
            _ => req.streams = u32::MAX,
        }
        let result = scope.upload(&req, grant(&route)).await;
        assert!(matches!(result, Err(CoreError::PolicyDenied(_))));
    }
    let mut changed = route.clone();
    changed.hops[0].endpoint = "new-leg.invalid:443".into();
    // Value equality authorizes an identical clone, so the denied snapshot
    // must actually differ in the target it grants access to.
    changed.target.as_mut().unwrap().host = "different.invalid".into();
    let req = DiagThroughputRequest {
        endpoint: changed.hops[0].endpoint.clone(),
        ..request()
    };
    assert!(scope.upload(&req, grant(&changed)).await.is_err());
    let wrong_edge = ThroughputGrant::new(TASK, &route, OTHER, 0).unwrap();
    assert!(scope.upload(&request(), wrong_edge).await.is_err());
    node.assert_diag_only(0);
    assert!(session.open_stream().await.is_ok());
}

async fn denied_before_io(
    scope: &DiagnosticScope<'_>,
    approval: ThroughputGrant<'_>,
    peer_addr: SocketAddr,
    header: &RvFrameHeader,
) {
    let bytes = setup(1, TASK.as_bytes(), 1);
    let mut io = tokio::io::join(bytes.as_slice(), Vec::new());
    let result = scope
        .receive_checked(approval, peer_addr, header, &mut io)
        .await;
    assert!(matches!(result, Err(CoreError::PolicyDenied(_))));
    let (unread, sent) = io.into_inner();
    assert_eq!(unread, bytes);
    assert_eq!(sent, [0_u8; 0]);
}

#[tokio::test]
async fn responder_requires_local_approval_matching_the_peer_and_whole_rv_header() {
    use relvo_transport::frame::{GrantAuth, NextHopSpec};
    let route = route();
    let node = Node::default();
    let scope = node.scope(&route, AuthenticatedLeg::Incoming(peer()));
    let ok = consumed(&scope);
    for case in 0..7 {
        let mut header = ok.clone();
        match case {
            0 => header.hop_ttl = 1,
            1 => header.cmd = FrameCmd::DiagEcho,
            2 => header.rule_id = OTHER.parse().unwrap(),
            3 => header.flags = 1,
            4 => header.target.push('x'),
            5 => header.remaining_hops.push(NextHopSpec {
                next_node_id: OTHER.parse().unwrap(),
                scheme_code: 2,
                endpoint: "other.invalid".into(),
                via_endpoint: None,
            }),
            _ => {
                header.grant = Some(GrantAuth {
                    grant_id: ok.rule_id,
                    proof: vec![1],
                });
            }
        }
        denied_before_io(&scope, grant(&route), peer(), &header).await;
    }
    let mut other_peer = peer();
    other_peer.set_port(2);
    denied_before_io(&scope, grant(&route), other_peer, &ok).await;
    let mut different_policy = route.clone();
    different_policy.target.as_mut().unwrap().host = "different.invalid".into();
    denied_before_io(&scope, grant(&different_policy), peer(), &ok).await;
    let held = scope.acquire().unwrap();
    denied_before_io(&scope, grant(&route), peer(), &ok).await;
    drop(held);
    node.assert_diag_only(0);
}

#[tokio::test]
async fn receiver_caps_announced_and_actual_bytes_and_acknowledges_only_complete_payloads() {
    let route = route();
    let node = Node::default();
    let scope = node.scope(&route, AuthenticatedLeg::Incoming(peer()));
    let header = consumed(&scope);
    let id = TASK.as_bytes();
    let setup_size = 6 + id.len();
    // (seconds, claimed size, local limit, supplied payload, consumed input, expected reply).
    for (secs, size, limit, supplied, used, reply) in [
        (0, 1, 1, 1, 1, vec![]),
        (16, 1, 1, 1, 1, vec![]),
        (1, 0, 1, 1, 6, vec![]),
        (1, 2, 1, 2, 6, vec![]),
        (1, u32::MAX, MAX_PAYLOAD, 7, 6, vec![]),
        (1, MAX_PAYLOAD + 1, MAX_PAYLOAD, 1, 6, vec![]),
        (1, MAX_PAYLOAD, MAX_PAYLOAD, 5, setup_size + 5, vec![READY]),
        (1, 4, 4, 0, setup_size, vec![READY]),
        (15, 3, 3, 16, setup_size + 3, vec![READY, 0, 0, 0, 3]),
        (1, 1, 1, 1, setup_size + 1, vec![READY, 0, 0, 0, 1]),
    ] {
        let mut bytes = setup(secs, id, size);
        bytes.resize(bytes.len() + supplied, 0x5a);
        let mut io = tokio::io::join(bytes.as_slice(), Vec::new());
        let approval = grant(&route).with_payload_bytes(limit).unwrap();
        let result = scope
            .receive_checked(approval, peer(), &header, &mut io)
            .await;
        assert_eq!(result.is_ok(), reply.len() == 5);
        let (unread, sent) = io.into_inner();
        assert_eq!(unread, &bytes[used..]);
        assert_eq!(sent, reply);
        node.assert_diag_only((used + sent.len()) as u64);
        assert!(scope.acquire().is_ok());
    }
    for task in [&b"wrong-job-id-17"[..], &b"x"[..], &[0; 255][..]] {
        let bytes = setup(1, task, 1);
        let mut io = tokio::io::join(bytes.as_slice(), Vec::new());
        let result = scope
            .receive_checked(grant(&route), peer(), &header, &mut io)
            .await;
        assert!(result.is_err());
        let (unread, sent) = io.into_inner();
        let unused = if task.len() == id.len() {
            0
        } else {
            task.len()
        };
        assert_eq!(unread.len(), unused);
        assert_eq!(sent, [0_u8; 0]);
        node.assert_diag_only((bytes.len() - unread.len()) as u64);
    }
}

#[tokio::test]
async fn stalled_job_blocks_other_peers_and_cancellation_releases_node_admission() {
    let route = route();
    let mut other_route = route.clone();
    other_route.hops[0].node_id = OTHER.parse().unwrap();
    let node = Node::default();
    let (session, mut remote) = connection();
    let (second, _second_remote) = connection();
    let scope = node.scope(&route, AuthenticatedLeg::Outgoing(&session));
    let other = node.scope(&other_route, AuthenticatedLeg::Outgoing(&second));
    let req = request();
    let mut stalled = Box::pin(scope.upload(&req, grant(&route)));
    tokio::select! {
        result = &mut stalled => panic!("finished before permission from responder: {result:?}"),
        () = read_setup(&mut remote, DEFAULT_BYTES, 2) => {}
    }
    let req2 = DiagThroughputRequest {
        target_node_id: OTHER.into(),
        ..request()
    };
    let result = other.upload(&req2, grant(&other_route)).await;
    assert!(matches!(result, Err(CoreError::PolicyDenied(reason)) if reason.contains("active")));
    let inbound = node.scope(&other_route, AuthenticatedLeg::Incoming(peer()));
    denied_before_io(&inbound, grant(&other_route), peer(), &consumed(&inbound)).await;
    drop(stalled);
    assert!(other.acquire().is_ok());
    assert!(second.open_stream().await.is_ok());
    assert_eq!(remote.read(&mut [0]).await.unwrap(), 0);
    node.assert_diag_only((6 + TASK.len()) as u64);
}

#[tokio::test]
async fn client_rejects_missing_truncated_and_wrong_delivery_counts() {
    let route = route();
    let node = Node::default();
    for ack in [&[][..], &[0, 0], &[0, 0, 0, 0], &[0, 0, 0, 3]] {
        let (session, mut remote) = connection();
        let scope = node.scope(&route, AuthenticatedLeg::Outgoing(&session));
        let req = request();
        let approval = grant(&route).with_payload_bytes(4).unwrap();
        let (result, ()) = tokio::join!(scope.upload(&req, approval), async move {
            read_setup(&mut remote, 4, 2).await;
            remote.write_u8(READY).await.unwrap();
            let mut payload = [0u8; 4];
            remote.read_exact(&mut payload).await.unwrap();
            remote.write_all(ack).await.unwrap();
        });
        assert!(result.is_err());
        node.assert_diag_only((6 + TASK.len() + 1 + 4 + ack.len()) as u64);
        assert!(scope.acquire().is_ok());
    }
}

#[tokio::test]
async fn broken_payload_writer_counts_only_the_accepted_prefix() {
    let route = route();
    let node = Node::default();
    let (session, mut remote) = connection();
    let scope = node.scope(&route, AuthenticatedLeg::Outgoing(&session));
    let req = request();
    let (result, ()) = tokio::join!(scope.upload(&req, grant(&route)), async move {
        read_setup(&mut remote, DEFAULT_BYTES, 2).await;
        remote.write_u8(READY).await.unwrap();
        remote.read_u8().await.unwrap();
        // Drop the reader while the writer is blocked on its 257-byte duplex buffer.
    });
    assert!(matches!(result, Err(CoreError::Io(_))));
    node.assert_diag_only((6 + TASK.len() + 1 + 257) as u64);
    assert!(scope.acquire().is_ok());
}

#[tokio::test]
async fn late_complete_ack_cannot_turn_an_expired_upload_into_success() {
    let route = route();
    let node = Node::default();
    let (session, mut remote) = connection();
    let scope = node.scope(&route, AuthenticatedLeg::Outgoing(&session));
    let req = DiagThroughputRequest {
        duration_secs: 1,
        ..request()
    };
    let approval = grant(&route).with_payload_bytes(1).unwrap();
    let mut pending = Box::pin(scope.upload(&req, approval));
    tokio::select! {
        result = &mut pending => panic!("finished before delivery confirmation: {result:?}"),
        () = async {
            read_setup(&mut remote, 1, 1).await;
            remote.write_u8(READY).await.unwrap();
            remote.read_u8().await.unwrap();
        } => {}
    }
    remote.write_u32(1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1010)).await;
    assert!(matches!(
        pending.await,
        Err(CoreError::Transport(TransportError::Timeout))
    ));
    node.assert_diag_only((6 + TASK.len() + 2) as u64);
    assert!(scope.acquire().is_ok());
}

#[tokio::test]
async fn receiver_deadline_includes_incomplete_setup_and_releases_the_gate() {
    let route = route();
    let node = Node::default();
    let scope = node.scope(&route, AuthenticatedLeg::Incoming(peer()));
    let header = consumed(&scope);
    let (mut peer_io, mut local) = duplex(16);
    peer_io.write_all(&[1, 15]).await.unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        scope.receive_checked(grant(&route), peer(), &header, &mut local),
    )
    .await
    .unwrap();
    assert!(matches!(
        result,
        Err(CoreError::Transport(TransportError::Timeout))
    ));
    node.assert_diag_only(2);
    assert!(scope.acquire().is_ok());
}

#[tokio::test]
async fn responder_times_out_flushing_an_ack_accepted_by_its_buffer() {
    let route = route();
    let node = Node::default();
    let scope = node.scope(&route, AuthenticatedLeg::Incoming(peer()));
    let header = consumed(&scope);
    let (mut peer_io, local) = duplex(1);
    let mut buffered = tokio::io::BufWriter::new(local);
    let hello = setup(1, TASK.as_bytes(), 1);
    let (result, ()) = tokio::join!(
        scope.receive_checked(grant(&route), peer(), &header, &mut buffered),
        async {
            peer_io.write_all(&hello).await.unwrap();
            assert_eq!(peer_io.read_u8().await.unwrap(), READY);
            peer_io.write_u8(0).await.unwrap();
            // Leave the reader open. The final four-byte receipt cannot fit in its pipe.
        }
    );
    assert!(matches!(
        result,
        Err(CoreError::Transport(TransportError::Timeout))
    ));
    node.assert_diag_only((hello.len() + 1 + 1 + 4) as u64);
    assert!(scope.acquire().is_ok());
}

#[tokio::test]
async fn stalled_stream_setup_uses_the_total_budget() {
    let route = route();
    let node = Node::default();
    let (session, _remote) = connection();
    let scope = node.scope(&route, AuthenticatedLeg::Outgoing(&session));
    let held = session.0.lock().await;
    let req = DiagThroughputRequest {
        duration_secs: 1,
        ..request()
    };
    let result = scope.upload(&req, grant(&route)).await;
    assert!(matches!(
        result,
        Err(CoreError::Transport(TransportError::Timeout))
    ));
    assert!(held.is_some());
    node.assert_diag_only(0);
    assert!(scope.acquire().is_ok());
}

#[test]
fn mbps_returns_zero_for_zero_elapsed() {
    let probe = super::ThroughputProbe {
        task_id: TASK.into(),
        rule_id: RULE.into(),
        from_node_id: FROM.into(),
        to_node_id: TO.into(),
        delivered_bytes: 1024,
        elapsed: Duration::ZERO,
    };
    assert_eq!(probe.mbps(), 0.0);
    assert!(probe.mbps().is_finite());
}

#[test]
fn payload_fill_is_deterministic_incompressible_and_never_repeats_a_chunk() {
    let mut first = [0_u8; 4096];
    let mut second = [0_u8; 4096];
    let mut state = super::PAYLOAD_SEED;
    super::fill_payload(&mut first, &mut state);
    super::fill_payload(&mut second, &mut state);
    assert_ne!(first, second);
    assert!(first.iter().any(|byte| *byte != 0));
    let mut replay = [0_u8; 4096];
    let mut replay_state = super::PAYLOAD_SEED;
    super::fill_payload(&mut replay, &mut replay_state);
    assert_eq!(first, replay);
    // Pseudo-random bytes span nearly the whole byte range; a zero or
    // short-period filler would fail this bound deterministically.
    let mut present = [false; 256];
    for byte in &first {
        present[usize::from(*byte)] = true;
    }
    assert!(present.iter().filter(|seen| **seen).count() > 200);
}
