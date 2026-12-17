use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::{EgressPolicy, TunnelListener, TunnelPolicy, TunnelServerModule};
use relvo_core::{CoreError, ListenerConfig, TargetEndpoint, TunnelEndpoint};
use relvo_proto::v1::{DnsPolicy, EgressRulePolicy, RouteLifecycleState};
use relvo_transport::frame::{FrameCmd, RvFrameHeader, write_header};
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use uuid::Uuid;

const LOOPBACK: &str = "127.0.0.1:0";
const DEADLINE: Duration = Duration::from_secs(3);
const RULE: Uuid = Uuid::from_u128(42);

/// Minimal final-egress policy: only the egress decision is exercised
/// here; relay/diagnostic stay at their fail-closed trait defaults.
struct Policy {
    egress: Option<EgressPolicy>,
}

#[async_trait]
impl TunnelPolicy for Policy {
    fn relay(
        &self,
        _: SocketAddr,
        _: Option<Uuid>,
        _: &RvFrameHeader,
    ) -> Option<(Uuid, &TunnelEndpoint)> {
        None
    }

    fn egress(&self, _: SocketAddr, _: Option<Uuid>, _: &RvFrameHeader) -> Option<&EgressPolicy> {
        self.egress.as_ref()
    }
}

fn server(policy: Policy) -> TunnelServerModule {
    server_with_dns(policy, DnsResolver::new().unwrap())
}

fn server_with_dns(policy: Policy, dns: DnsResolver) -> TunnelServerModule {
    let mut transports = TransportRegistry::new();
    transports.register(Arc::new(RawTransportModule));
    TunnelServerModule::new(transports, dns, Arc::new(policy), None)
}

fn listener_config() -> ListenerConfig {
    ListenerConfig {
        scheme: "raw".into(),
        listen_addr: LOOPBACK.parse().unwrap(),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    }
}

fn registered_addr(listener: &TunnelListener) -> SocketAddr {
    match listener {
        TunnelListener::Transport(listener) => listener.local_addr().unwrap(),
        TunnelListener::Raw(_) => panic!("expected registered listener"),
    }
}

fn header(target: impl Into<String>) -> RvFrameHeader {
    RvFrameHeader {
        flags: 0,
        hop_ttl: 1,
        rule_id: RULE,
        cmd: FrameCmd::TcpConnect,
        remaining_hops: Vec::new(),
        target: target.into(),
        grant: None,
    }
}

fn egress(host: &str, port: u16) -> EgressPolicy {
    EgressPolicy {
        rule: EgressRulePolicy {
            rule_id: RULE.to_string(),
            lifecycle_state: RouteLifecycleState::Active.into(),
            ..Default::default()
        },
        target: TargetEndpoint {
            host: host.into(),
            port,
            weight: 1,
            dns_policy: DnsPolicy::Unspecified,
            allow_private_lan: true,
        },
        egress_bind_ip: None,
        proxy: None,
    }
}

async fn rejected(server: TunnelServerModule, frame: RvFrameHeader) -> CoreError {
    timeout(DEADLINE, async move {
        let listener = server.listen(&listener_config()).await.unwrap();
        let addr = registered_addr(&listener);
        let handler = tokio::spawn(async move { server.accept(&listener).await });
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client, &frame).await.unwrap();
        handler.await.unwrap().unwrap().await.unwrap().unwrap_err()
    })
    .await
    .unwrap()
}

/// E2E-14 (DNS rebinding): the final node resolves the target against its
/// local DNS only, and every rebinding answer — loopback, link-local
/// cloud metadata, or an IPv4-mapped loopback — is rejected as SSRF
/// before any dial. The would-be target listener never accepts.
#[tokio::test]
async fn final_egress_dns_rebinding_answers_are_blocked() {
    use hickory_resolver::TokioResolver;
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::rdata::{A, AAAA};
    use hickory_resolver::proto::rr::{RData, Record, RecordType};

    // (A answer, AAAA answer) per rebinding case.
    let cases: [(Ipv4Addr, Ipv6Addr); 3] = [
        (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST),
        (
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe),
        ),
        (
            Ipv4Addr::LOCALHOST,
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001),
        ),
    ];
    for (answer_a, answer_aaaa) in cases {
        let target = TcpListener::bind(LOOPBACK).await.unwrap();
        let port = target.local_addr().unwrap().port();
        let dns = UdpSocket::bind(LOOPBACK).await.unwrap();
        let addr = dns.local_addr().unwrap();
        let mut nameserver = NameServerConfig::udp(addr.ip());
        nameserver.connections[0].port = addr.port();
        let config = ResolverConfig::from_name_servers(vec![nameserver]);
        let resolver = DnsResolver::from_builder(TokioResolver::builder_with_config(
            config,
            TokioRuntimeProvider::default(),
        ))
        .unwrap();
        let dns_task = tokio::spawn(async move {
            let mut buffer = [0; 512];
            loop {
                let (length, peer) = dns.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..length]).unwrap();
                let query = &request.queries[0];
                assert!(
                    query
                        .name()
                        .to_ascii()
                        .eq_ignore_ascii_case("rebind.example.test.")
                );
                let answer = match query.query_type() {
                    RecordType::A => RData::A(A(answer_a)),
                    RecordType::AAAA => RData::AAAA(AAAA(answer_aaaa)),
                    kind => panic!("unexpected DNS query type {kind}"),
                };
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.recursion_available = true;
                response.add_query(query.clone());
                response.add_answer(Record::from_rdata(query.name().clone(), 60, answer));
                dns.send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let host = "ReBind.example.test.";
        let policy = Policy {
            egress: Some(egress(host, port)),
        };
        let error = rejected(
            server_with_dns(policy, resolver),
            header(format!("{host}:{port}")),
        )
        .await;
        dns_task.abort();
        assert!(
            matches!(&error, CoreError::BlockedTarget(reason) if reason.contains("SSRF")),
            "rebinding answer {answer_a}/{answer_aaaa} must be SSRF-blocked, got {error:?}"
        );
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err(),
            "target listener accepted a rebinding dial for {answer_a}/{answer_aaaa}"
        );
    }
}

/// E2E-14 (literal special addresses): loopback-mapped and link-local
/// literal targets at final egress are blocked without any DNS involved.
#[tokio::test]
async fn final_egress_literal_special_addresses_are_blocked() {
    let target = TcpListener::bind(LOOPBACK).await.unwrap();
    let port = target.local_addr().unwrap().port();
    for host in ["169.254.169.254", "::ffff:127.0.0.1", "127.0.0.1"] {
        let frame_target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let policy = Policy {
            egress: Some(egress(host, port)),
        };
        let error = rejected(server(policy), header(frame_target)).await;
        assert!(
            matches!(&error, CoreError::BlockedTarget(_)),
            "{host} must be blocked at final egress, got {error:?}"
        );
    }
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
}

/// E2E-14 (ports): SMTP port 25 and port 0 are rejected at final egress
/// as blocked targets; a frame target outside the authorized egress
/// route is denied.
#[tokio::test]
async fn final_egress_rejects_smtp_zero_and_unauthorized_ports() {
    // No listener-never-accepts assert here: the dialed ports (25/0/1234)
    // are never bound (25 is unbindable unprivileged on plain loopback),
    // so such an assert could never discriminate. The specific
    // BlockedTarget/PolicyDenied reasons asserted below are the
    // discriminating evidence.

    let make25 = || Policy {
        egress: Some(egress("127.0.0.1", 25)),
    };
    let error = rejected(server(make25()), header("127.0.0.1:25")).await;
    assert!(
        matches!(error, CoreError::BlockedTarget(ref reason) if reason.contains("25")),
        "{error:?}"
    );

    let policy = Policy {
        egress: Some(egress("127.0.0.1", 0)),
    };
    let error = rejected(server(policy), header("127.0.0.1:0")).await;
    assert!(
        matches!(error, CoreError::BlockedTarget(ref reason) if reason.contains("port 0")),
        "{error:?}"
    );

    let error = rejected(server(make25()), header("127.0.0.1:1234")).await;
    assert!(
        matches!(error, CoreError::PolicyDenied(ref reason) if reason.contains("authorized egress route")),
        "{error:?}"
    );
    // (No never-accepts assert: see the comment at the top of this test.)
}

/// E2E-14 (rule binding): a frame carrying a wrong `rule_id`, or an
/// egress policy whose rule is inactive, is denied at final egress.
#[tokio::test]
async fn final_egress_rejects_wrong_and_inactive_rule_id() {
    let mut frame = header("127.0.0.1:25");
    frame.rule_id = Uuid::from_u128(43);
    let policy = Policy {
        egress: Some(egress("127.0.0.1", 25)),
    };
    let error = rejected(server(policy), frame).await;
    assert!(
        matches!(error, CoreError::PolicyDenied(ref reason) if reason.contains("does not match rule")),
        "{error:?}"
    );

    let mut inactive = egress("127.0.0.1", 25);
    inactive.rule.lifecycle_state = RouteLifecycleState::Unspecified.into();
    let policy = Policy {
        egress: Some(inactive),
    };
    let error = rejected(server(policy), header("127.0.0.1:25")).await;
    assert!(
        matches!(error, CoreError::PolicyDenied(ref reason) if reason.contains("inactive")),
        "{error:?}"
    );
}

/// E2E-14 (hop TTL): a received frame with `hop_ttl = 0` is rejected at
/// the tunnel server before any egress dial — it must not wrap to 255.
#[tokio::test]
async fn final_egress_rejects_zero_hop_ttl_before_dial() {
    timeout(DEADLINE, async {
        let target = TcpListener::bind(LOOPBACK).await.unwrap();
        let port = target.local_addr().unwrap().port();
        // `write_header` itself refuses ttl=0, so encode a valid frame
        // and patch the wire byte (MAGIC "RV" | VERSION | flags |
        // hop_ttl) to 0 — exactly what a hostile peer would send.
        let frame = header(format!("127.0.0.1:{port}"));
        let mut wire = Vec::new();
        write_header(&mut wire, &frame).await.unwrap();
        assert_eq!(&wire[0..2], b"RV");
        assert_eq!(wire[4], 1);
        wire[4] = 0;
        let policy = Policy {
            egress: Some(egress("127.0.0.1", port)),
        };
        let server = server(policy);
        let listener = server.listen(&listener_config()).await.unwrap();
        let addr = registered_addr(&listener);
        let handler = tokio::spawn(async move { server.accept(&listener).await });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&wire).await.unwrap();
        let error = handler.await.unwrap().unwrap().await.unwrap().unwrap_err();
        assert!(
            matches!(&error, CoreError::Transport(relvo_core::TransportError::Protocol(reason)) if reason.contains("hop ttl")),
            "{error:?}"
        );
        assert!(
            timeout(Duration::from_millis(50), target.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}
