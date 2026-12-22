use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use relvo_core::dns::{DnsPolicy, DnsResolver};
use relvo_core::guard::{GuardModule, SourceIpPolicy};
use relvo_core::sockopt::SocketOptions;
use relvo_core::tcp::{TcpConfig, TcpModule};
use relvo_core::tunnel_server::{EgressPolicy, ShouldSendPp, TunnelPolicy, TunnelServerModule};
use relvo_core::udp::{UdpProxyConfig, UdpRelay, UdpRelayConfig};
use relvo_core::{
    ConnectionContext, CoreError, ListenerConfig, ResolvedHop, RouteDecision, TargetEndpoint,
    TargetSelector, TrafficInterceptor,
};
use relvo_proto::v1::{EgressRulePolicy, OutboundProxyProto, RouteLifecycleState};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{DEFAULT_HOP_TTL, FrameCmd, RvFrameHeader, read_header, write_header};
use relvo_transport::proxy_proto::{ProxyProtoMode, encode_ppv2, wrap_udp_ppv2};
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const DEADLINE: Duration = Duration::from_secs(3);

fn loopback(port: u16) -> SocketAddr {
    ([127, 0, 0, 1], port).into()
}

/// SSRF blocks loopback targets in both LAN modes; the loopback-only
/// netns DNAT maps this fake-public fixture back to the loopback backend.
fn fixture_target(port: u16) -> SocketAddr {
    ([198, 18, 0, 1], port).into()
}

fn config(target: SocketAddr, guard: Arc<GuardModule>, trusted: &str) -> UdpRelayConfig {
    UdpRelayConfig {
        target,
        workers: NonZeroUsize::MIN,
        capacity: NonZeroUsize::new(16).unwrap(),
        idle: NonZeroU64::new(60).unwrap(),
        guard,
        proxy: UdpProxyConfig {
            trusted_proxies: Some(vec![trusted.parse().unwrap()]),
            send_v2: false,
        },
        allow_private_lan: true,
        egress_bind_ip: None,
        listener_options: SocketOptions::default(),
    }
}

async fn recv_payload(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0; 256];
    let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
    (buffer[..len].to_vec(), from)
}

async fn socket() -> UdpSocket {
    UdpSocket::bind(loopback(0)).await.unwrap()
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with IPv6"]
async fn physical_datagram_peers_obey_native_and_mapped_proxy_prefixes() {
    use relvo_transport::proxy_proto::{ProxyProtoError, unwrap_udp_ppv2_endpoints};
    use socket2::{Domain, Socket, Type};

    let claimed = "192.0.2.5:2000".parse().unwrap();
    let original = "192.0.2.6:3000".parse().unwrap();
    let packet = wrap_udp_ppv2(claimed, original, b"data").unwrap();
    for (address, native_v6) in [
        (loopback(0), false),
        ("[::ffff:127.0.0.1]:0".parse().unwrap(), false),
        ("[::1]:0".parse().unwrap(), true),
    ] {
        let raw = Socket::new(Domain::for_address(address), Type::DGRAM, None).unwrap();
        if address.is_ipv6() {
            raw.set_only_v6(native_v6).unwrap();
        }
        raw.bind(&address.into()).unwrap();
        raw.set_nonblocking(true).unwrap();
        let receiver = UdpSocket::from_std(raw.into()).unwrap();
        let sender = UdpSocket::bind(if native_v6 { "[::1]:0" } else { "127.0.0.1:0" })
            .await
            .unwrap();
        let port = receiver.local_addr().unwrap().port();
        let destination = SocketAddr::new(address.ip().to_canonical(), port);
        sender.send_to(&packet, destination).await.unwrap();
        let (wire, peer) = timeout(DEADLINE, recv_payload(&receiver)).await.unwrap();
        assert_eq!(peer.ip(), address.ip());
        assert_eq!(peer.port(), sender.local_addr().unwrap().port());
        for (cidr, allowed) in [
            ("127.0.0.1/32", !native_v6),
            ("::ffff:127.0.0.1/128", !native_v6),
            ("::/0", native_v6),
            ("::1/128", native_v6),
            ("192.0.2.5/32", false),
        ] {
            let result = unwrap_udp_ppv2_endpoints(&wire, peer, &[cidr.parse().unwrap()]);
            if allowed {
                assert_eq!(result.unwrap(), (Some((claimed, original)), &b"data"[..]));
            } else {
                assert!(
                    matches!(result, Err(ProxyProtoError::UntrustedPeer(ip)) if ip == peer.ip())
                );
            }
        }
    }
}

// TCP ingress harness shared with `tcp_unit_test.rs` (plain loopback
// listener + fake tunnel receiver; no namespace fixture needed for the
// socket plumbing itself — the tests below stay netns-ignored alongside
// the UDP cases because this target runs in the launcher's `udp` suite).
include!("tcp_unit/support.rs");

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn ppv2_is_decoded_per_packet_and_claimed_clients_stay_separate() {
    timeout(DEADLINE, async {
        let backend = socket().await;
        let (relay, listen) = UdpRelay::bind(
            loopback(0),
            config(
                fixture_target(backend.local_addr().unwrap().port()),
                Arc::new(GuardModule::default()),
                "127.0.0.0/8",
            ),
        )
        .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        // One physical proxy socket multiplexes two claimed clients.
        let proxy = socket().await;
        let claimed_a: SocketAddr = "127.0.0.2:4000".parse().unwrap();
        let claimed_b: SocketAddr = "127.0.0.3:4000".parse().unwrap();

        // First datagram includes a one-byte application-specific TLV. Its
        // four bytes belong to the v2 header, never to the UDP payload.
        let mut first = wrap_udp_ppv2(claimed_a, listen, b"").unwrap().to_vec();
        let size = u16::from_be_bytes([first[14], first[15]]);
        first[14..16].copy_from_slice(&(size + 4).to_be_bytes());
        first.extend_from_slice(&[0xe0, 0, 1, 0x42]);
        first.extend_from_slice(b"a1");
        proxy.send_to(&first, listen).await.unwrap();
        proxy
            .send_to(&wrap_udp_ppv2(claimed_b, listen, b"b1").unwrap(), listen)
            .await
            .unwrap();
        proxy
            .send_to(&wrap_udp_ppv2(claimed_a, listen, b"a2").unwrap(), listen)
            .await
            .unwrap();

        // Headers are stripped per packet; `a` keeps one upstream session.
        let (payload, source_a) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"a1");
        let (payload, source_b) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"b1");
        assert_ne!(source_a, source_b);
        let (payload, source_a2) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"a2");
        assert_eq!(source_a2, source_a);

        backend.send_to(b"reply-a", source_a).await.unwrap();
        let (payload, _) = recv_payload(&proxy).await;
        assert_eq!(&payload[..], b"reply-a");
        backend.send_to(b"reply-b", source_b).await.unwrap();
        let (payload, _) = recv_payload(&proxy).await;
        assert_eq!(&payload[..], b"reply-b");

        stop.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn claimed_client_governs_guard_policy_and_headerless_datagrams_are_rejected() {
    timeout(DEADLINE, async {
        let backend = socket().await;
        let guard = Arc::new(GuardModule::new(
            SourceIpPolicy::parse(&["127.0.0.2"], &[]).unwrap(),
            None,
        ));
        let (relay, listen) = UdpRelay::bind(
            loopback(0),
            config(
                fixture_target(backend.local_addr().unwrap().port()),
                guard.clone(),
                "127.0.0.0/8",
            ),
        )
        .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let proxy = socket().await;
        let denied: SocketAddr = "127.0.0.3:4000".parse().unwrap();
        let allowed: SocketAddr = "127.0.0.2:4000".parse().unwrap();

        proxy
            .send_to(&wrap_udp_ppv2(denied, listen, b"denied").unwrap(), listen)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(200), backend.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        assert_eq!(guard.active_connections(), 0);

        proxy
            .send_to(&wrap_udp_ppv2(allowed, listen, b"allowed").unwrap(), listen)
            .await
            .unwrap();
        let (payload, _) = recv_payload(&backend).await;
        assert_eq!(&payload[..], b"allowed");
        assert_eq!(guard.active_connections(), 1);

        // Each datagram, including follow-ups from a trusted proxy, needs its own header.
        proxy.send_to(b"raw", listen).await.unwrap();
        assert!(
            timeout(Duration::from_millis(200), backend.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        assert_eq!(guard.active_connections(), 1);

        stop.cancel();
        task.await.unwrap().unwrap();
        assert_eq!(guard.active_connections(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn ppv2_from_an_untrusted_physical_peer_is_rejected() {
    timeout(DEADLINE, async {
        let backend = socket().await;
        let guard = Arc::new(GuardModule::default());
        // Only 127.0.0.2 is trusted; the proxy socket is 127.0.0.1.
        let (relay, listen) = UdpRelay::bind(
            loopback(0),
            config(
                fixture_target(backend.local_addr().unwrap().port()),
                guard.clone(),
                "127.0.0.2/32",
            ),
        )
        .unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let proxy = socket().await;
        let claimed: SocketAddr = "127.0.0.2:4000".parse().unwrap();

        proxy
            .send_to(&wrap_udp_ppv2(claimed, listen, b"hello").unwrap(), listen)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(200), backend.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        assert_eq!(guard.active_connections(), 0);

        stop.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

/// E2E-11 (TCP inbound v2): a trusted physical peer's PROXY v2 header and
/// the payload coalesced in the same write must both survive — the claimed
/// source governs guard admission (the physical 127.0.0.1 is not on the
/// allow list, the claimed 192.0.2.3 is), and both half-closes preserve
/// the reply after client EOF.
#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn tcp_ppv2_trusted_coalesced_payload_and_half_closes() {
    timeout(DEADLINE, async {
        let (receiver, route) = tunnel().await;
        let guard = Arc::new(GuardModule::new(
            SourceIpPolicy::parse(&["192.0.2.3"], &[]).unwrap(),
            NonZeroU32::new(1),
        ));
        let ingress = ingress(
            TcpConfig {
                proxy_mode: ProxyProtoMode::V2Only,
                trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
                ..TcpConfig::default()
            },
            route,
            guard.clone(),
        );
        let (mut client, _, task) = connect(ingress).await;
        let header = encode_ppv2(
            "192.0.2.3:34567".parse().unwrap(),
            "198.51.100.5:443".parse().unwrap(),
        )
        .unwrap();
        let mut first_write = header.to_vec();
        first_write.extend_from_slice(b"first");
        client.write_all(&first_write).await.unwrap();
        let mut upstream = accept_tunnel(&receiver).await;
        client.write_all(b" second").await.unwrap();
        client.shutdown().await.unwrap();
        let mut payload = Vec::new();
        timeout(DEADLINE, upstream.read_to_end(&mut payload))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, b"first second");
        upstream.write_all(b"reply after EOF").await.unwrap();
        upstream.shutdown().await.unwrap();
        payload.clear();
        timeout(DEADLINE, client.read_to_end(&mut payload))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, b"reply after EOF");
        finish(task).await.unwrap();
        assert_eq!(guard.active_connections(), 0);
    })
    .await
    .unwrap();
}

/// E2E-11 (TCP inbound auto, untrusted): in `AutoAccept` mode the actual
/// socket peer controls trust. The physical peer (127.0.0.1) is outside
/// the trusted set, so a v2 header claiming 192.0.2.3 must be rejected
/// before any tunnel opens — the claimed source never governs.
#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn tcp_auto_untrusted_physical_peer_claimed_v2_source_is_rejected() {
    timeout(DEADLINE, async {
        let (receiver, route) = tunnel().await;
        let guard = Arc::new(GuardModule::default());
        let config = TcpConfig {
            proxy_mode: ProxyProtoMode::AutoAccept,
            trusted_proxies: vec!["192.0.2.0/24".parse().unwrap()],
            ..TcpConfig::default()
        };
        let (mut client, _, task) = connect(ingress(config, route, guard.clone())).await;
        let header = encode_ppv2(
            "192.0.2.3:34567".parse().unwrap(),
            "198.51.100.5:443".parse().unwrap(),
        )
        .unwrap();
        let mut forged = header.to_vec();
        forged.extend_from_slice(b"fixture");
        let _ = client.write_all(&forged).await;
        assert!(matches!(
            finish(task).await,
            Err(CoreError::PolicyDenied(_))
        ));
        assert_eq!(guard.active_connections(), 0);
        assert!(
            timeout(Duration::from_millis(50), receiver.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

struct EgressOnly(Option<EgressPolicy>);

#[async_trait]
impl TunnelPolicy for EgressOnly {
    fn egress(&self, _: SocketAddr, _: Option<Uuid>, _: &RvFrameHeader) -> Option<&EgressPolicy> {
        self.0.as_ref()
    }
}

/// A raw sender cannot assert client identity, even when egress opts into v2.
#[tokio::test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
async fn anonymous_tunnel_cannot_supply_a_proxy_origin() {
    timeout(DEADLINE, async {
        let backend = TcpListener::bind(loopback(0)).await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();

        let destination: SocketAddr = format!("198.18.0.1:{backend_port}").parse().unwrap();
        let egress = EgressPolicy {
            rule: EgressRulePolicy {
                rule_id: RULE_ID.to_string(),
                lifecycle_state: RouteLifecycleState::Active.into(),
                outbound_proxy_proto: OutboundProxyProto::V2.into(),
                ..Default::default()
            },
            target: TargetEndpoint {
                host: "198.18.0.1".into(),
                port: backend_port,
                weight: 1,
                dns_policy: DnsPolicy::Unspecified,
                allow_private_lan: true,
            },
            egress_bind_ip: None,
            proxy: Some(ShouldSendPp),
        };
        let mut transports = TransportRegistry::new();
        transports.register(Arc::new(RawTransportModule));
        let server = TunnelServerModule::new(
            transports,
            DnsResolver::new().unwrap(),
            Arc::new(EgressOnly(Some(egress))),
            None,
        );
        let listener = server
            .listen(&ListenerConfig {
                scheme: "raw".into(),
                listen_addr: loopback(0),
                tls_server_name: None,
                pro_extensions: HashMap::new(),
            })
            .await
            .unwrap();
        let addr = match &listener {
            relvo_core::tunnel_server::TunnelListener::Transport(transport) => {
                transport.local_addr().unwrap()
            }
            relvo_core::tunnel_server::TunnelListener::Raw(_) => {
                panic!("expected registered listener")
            }
        };
        let handler = {
            let server = server.clone();
            tokio::spawn(async move { server.accept(&listener).await })
        };
        let mut client = TcpStream::connect(addr).await.unwrap();
        let source = client.local_addr().unwrap();
        write_header(
            &mut client,
            &RvFrameHeader {
                flags: relvo_transport::frame::FLAG_PROXY_PROTO,
                hop_ttl: 1,
                rule_id: RULE_ID,
                cmd: FrameCmd::TcpConnect,
                plan: None,
                target: destination.to_string(),
                grant: None,
            },
        )
        .await
        .unwrap();
        let claim =
            relvo_transport::frame::proxy::Origin::new(source, ProxyProtoMode::V2Only).unwrap();
        let _ = claim.write(&mut client).await;
        let _ = client.write_all(b"request").await;
        assert!(matches!(
            handler.await.unwrap().unwrap().await.unwrap(),
            Err(CoreError::PolicyDenied(_))
        ));
        assert!(
            timeout(Duration::from_millis(80), backend.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
#[path = "tcp_unit/proxy_handoff.rs"]
mod proxy_handoff;
