//! UDP-over-tunnel ingress: the engine dials a `UdpStream` leg per
//! association to a raw framed echo endpoint (standing in for the tunnel
//! egress node; a real egress dial to a loopback backend is SSRF-blocked
//! by design outside the netns DNAT fixture). The ingress leg must flow
//! datagrams both ways and meter raw and paired payload bytes, excluding RV framing.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use relvo_core::dns::DnsResolver;
use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::GuardModule;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tcp::TcpConfig;
use relvo_core::{ResolvedHop, TargetEndpoint};
use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode, Protocol};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{FrameCmd, read_header, read_udp_dgram, write_udp_dgram};
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;
use uuid::Uuid;

const RULE: Uuid = Uuid::from_u128(41);
const WAIT: Duration = Duration::from_secs(10);

fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "linear tunnel UDP echo scenario")]
async fn tunnel_udp_echo_flows_and_meters_ingress() {
    timeout(WAIT, async {
        // Fake tunnel endpoint: one framed `UdpStream` echo per connection.
        let endpoint = TcpListener::bind(local(0)).await.unwrap();
        let tunnel_addr = endpoint.local_addr().unwrap();
        let framed_echo = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = endpoint.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let header = read_header(&mut stream).await.unwrap();
                    assert_eq!(header.cmd, FrameCmd::UdpStream);
                    assert_eq!(header.rule_id, RULE);
                    assert!(header.target.ends_with(":443"), "target: {}", header.target);
                    let mut buf: Vec<u8> = Vec::new();
                    while let Some(n) = read_udp_dgram(&mut stream, &mut buf).await.unwrap() {
                        let payload = buf[..n].to_vec();
                        write_udp_dgram(&mut stream, &payload).await.unwrap();
                        stream.flush().await.unwrap();
                    }
                });
            }
        });

        let mut transports = TransportRegistry::new();
        transports.register(Arc::new(RawTransportModule));
        let mut routes = HashMap::new();
        routes.insert(
            RULE,
            vec![ResolvedHop {
                hop_index: 0,
                node_id: Uuid::nil(),
                scheme: "raw".into(),
                endpoint: tunnel_addr.to_string(),
                via_endpoint: None,
                server_name: None,
                pinned_spki_sha256: None,
                tunnel_credential: None,
                grant: None,
                pro_extensions: HashMap::new(),
            }],
        );
        let ingress_metrics = Arc::new(RuleMetrics::default());
        let listen_port = UdpSocket::bind(local(0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let rule = Rule {
            version: 1,
            listen_ip: Ipv4Addr::LOCALHOST.into(),
            ports: listen_port..=listen_port,
            mapping: PortMapMode::PortToPort,
            protocol: Protocol::Udp,
            cutoff: CutoffMode::KeepExisting,
            hops: vec![Uuid::nil()],
            target: TargetEndpoint {
                host: "tunnel-echo.invalid".into(),
                port: 443,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: true,
            },
            guard: Arc::new(GuardModule::default()),
            tcp: TcpConfig {
                rule_id: RULE,
                metrics: Some(ingress_metrics.clone()),
                ..Default::default()
            },
            udp_proxy: relvo_core::udp::UdpProxyConfig::default(),
            udp_idle_override: None,
        };
        let rt = Runtime {
            local_node: Uuid::from_u128(99),
            routes,
            transports: Arc::new(transports),
            dns: Arc::new(DnsResolver::new().unwrap()),
            pipes: Arc::new(PipePool::new(8, 0)),
            udp_workers: NonZeroUsize::MIN,
            udp_capacity: NonZeroUsize::new(8).unwrap(),
            udp_idle_secs: NonZeroU64::new(30).unwrap(),
        };
        let mut manager = RuleManager::new(rt);
        manager.apply(&[Arc::new(rule)]).await.unwrap();

        let client = UdpSocket::bind(local(0)).await.unwrap();
        let mut buf = [0u8; 64];
        for _ in 0..2 {
            client
                .send_to(b"hello-udp", local(listen_port))
                .await
                .unwrap();
            let (n, _) = timeout(WAIT, client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"hello-udp");
        }

        timeout(WAIT, async {
            while ingress_metrics.raw_in.load() != 18
                || ingress_metrics.raw_out.load() != 18
                || ingress_metrics.wire_totals() != (36, 36)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(ingress_metrics.total_conns.load(), 1);
        assert_eq!(ingress_metrics.active_udp_sessions.load(), 1);
        let delta = ingress_metrics.drain_delta();
        assert_eq!(delta.active_conns, 0);
        assert_eq!(ingress_metrics.active_udp_sessions.load(), 1);
        assert_eq!(
            (delta.raw_in, delta.raw_out, delta.wire_tx, delta.wire_rx),
            (18, 18, 36, 36)
        );

        assert_eq!(ingress_metrics.active_conns.load(), 0);
        assert_eq!(ingress_metrics.active_udp_sessions.load(), 1);
        manager.shutdown().await;
        assert_eq!(ingress_metrics.active_udp_sessions.load(), 0);
        framed_echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tunnel_udp_silent_association_expires_without_further_packets() {
    check_udp_expiry(Duration::from_millis(400), None).await;
}

#[tokio::test]
async fn reaudit_tunnel_udp_idle_must_ignore_tcp_idle() {
    check_udp_expiry(Duration::from_secs(1), Some(Duration::from_secs(30))).await;
}

#[allow(
    clippy::too_many_lines,
    reason = "linear tunnel UDP idle-expiry scenario"
)]
async fn check_udp_expiry(idle: Duration, tcp_idle: Option<Duration>) {
    timeout(WAIT, async {
        let endpoint = TcpListener::bind(local(0)).await.unwrap();
        let tunnel_addr = endpoint.local_addr().unwrap();
        let framed_echo = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = endpoint.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let header = read_header(&mut stream).await.unwrap();
                    assert_eq!(header.cmd, FrameCmd::UdpStream);
                    let mut buf: Vec<u8> = Vec::new();
                    while let Some(n) = read_udp_dgram(&mut stream, &mut buf).await.unwrap() {
                        let payload = buf[..n].to_vec();
                        write_udp_dgram(&mut stream, &payload).await.unwrap();
                        stream.flush().await.unwrap();
                    }
                });
            }
        });

        let mut transports = TransportRegistry::new();
        transports.register(Arc::new(RawTransportModule));
        let mut routes = HashMap::new();
        routes.insert(
            RULE,
            vec![ResolvedHop {
                hop_index: 0,
                node_id: Uuid::nil(),
                scheme: "raw".into(),
                endpoint: tunnel_addr.to_string(),
                via_endpoint: None,
                server_name: None,
                pinned_spki_sha256: None,
                tunnel_credential: None,
                grant: None,
                pro_extensions: HashMap::new(),
            }],
        );
        let ingress_metrics = Arc::new(RuleMetrics::default());
        let listen_port = UdpSocket::bind(local(0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let rule = Rule {
            version: 1,
            listen_ip: Ipv4Addr::LOCALHOST.into(),
            ports: listen_port..=listen_port,
            mapping: PortMapMode::PortToPort,
            protocol: Protocol::Udp,
            cutoff: CutoffMode::KeepExisting,
            hops: vec![Uuid::nil()],
            target: TargetEndpoint {
                host: "tunnel-echo.invalid".into(),
                port: 443,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: true,
            },
            guard: Arc::new(GuardModule::default()),
            tcp: TcpConfig {
                idle_timeout: tcp_idle,
                rule_id: RULE,
                metrics: Some(ingress_metrics.clone()),
                ..Default::default()
            },
            udp_proxy: relvo_core::udp::UdpProxyConfig::default(),
            udp_idle_override: Some(idle),
        };
        let rt = Runtime {
            local_node: Uuid::from_u128(99),
            routes,
            transports: Arc::new(transports),
            dns: Arc::new(DnsResolver::new().unwrap()),
            pipes: Arc::new(PipePool::new(8, 0)),
            udp_workers: NonZeroUsize::MIN,
            udp_capacity: NonZeroUsize::new(8).unwrap(),
            udp_idle_secs: NonZeroU64::new(30).unwrap(),
        };
        let mut manager = RuleManager::new(rt);
        manager.apply(&[Arc::new(rule)]).await.unwrap();

        let client = UdpSocket::bind(local(0)).await.unwrap();
        let mut buf = [0u8; 64];
        client
            .send_to(b"hello-udp", local(listen_port))
            .await
            .unwrap();
        let (n, _) = timeout(WAIT, client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello-udp");
        timeout(WAIT, async {
            while ingress_metrics.active_udp_sessions.load() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // Silent client: the expiry tick must drop the entry, closing
        // the pump and releasing the UDP gauge without another packet.
        let silent_since = std::time::Instant::now();
        timeout(WAIT, async {
            while ingress_metrics.active_udp_sessions.load() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            silent_since.elapsed() < Duration::from_secs(2),
            "silent association expired promptly (idle {idle:?})"
        );

        // A fresh datagram from the same client opens a new association.
        client
            .send_to(b"hello-udp", local(listen_port))
            .await
            .unwrap();
        let (n, _) = timeout(WAIT, client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello-udp");
        timeout(WAIT, async {
            while ingress_metrics.total_conns.load() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        assert_eq!(ingress_metrics.active_conns.load(), 0);
        assert_eq!(ingress_metrics.active_udp_sessions.load(), 1);
        manager.shutdown().await;
        assert_eq!(ingress_metrics.active_udp_sessions.load(), 0);
        framed_echo.abort();
    })
    .await
    .unwrap();
}
