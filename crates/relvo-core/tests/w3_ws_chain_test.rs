use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use relvo_core::dns::{DnsPolicy, DnsResolver};
use relvo_core::guard::GuardModule;
use relvo_core::tcp::{TcpConfig, TcpModule};
use relvo_core::tunnel_server::{
    EgressSocket, TunnelListener, TunnelPolicy, TunnelServerModule, TunnelStream, forward_connected,
};
use relvo_core::{
    ConnectionContext, CoreError, ListenerConfig, ResolvedHop, RouteDecision, SessionAcceptor,
    TargetEndpoint, TargetSelector, TransportFactory, TunnelEndpoint,
};
use relvo_crypto::ca::{MtlsPeerPolicy, RootCa, root_store};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::generate_keypair;
use relvo_sys_io::PipePool;
use relvo_transport::cdn_wss::CdnWssTransportModule;
use relvo_transport::frame::{
    DEFAULT_HOP_TTL, FrameCmd, RvFrameHeader, read_header, read_udp_dgram, write_header,
    write_udp_dgram,
};
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const BIND: &str = "127.0.0.1:0";
const NAME: &str = "tunnel.example.test";
const PATH: &str = "/chain";
const HOST: &str = "MiXeD.Service.Example.test.";
const RULE: Uuid = Uuid::from_u128(100);
const FINAL_NODE: Uuid = Uuid::from_bytes([2; 16]);
const WAIT: Duration = Duration::from_secs(20);
const DELAY: Duration = Duration::from_millis(100);
const REQUEST: &[u8] = b"request\0through tunnel";
const REPLY: &[u8] = b"reply\xffafter request EOF";

struct Link {
    dial: Arc<dyn TransportFactory>,
    listen: Arc<dyn TransportFactory>,
    private_dial: Option<(TlsTransportModule, WssTransportModule)>,
}

impl Link {
    fn config(&self) -> ListenerConfig {
        ListenerConfig {
            scheme: self.listen.scheme().into(),
            listen_addr: BIND.parse().unwrap(),
            tls_server_name: Some(NAME.into()),
            pro_extensions: HashMap::new(),
        }
    }

    fn endpoint(&self, addr: SocketAddr) -> TunnelEndpoint {
        TunnelEndpoint {
            scheme: self.dial.scheme().into(),
            endpoint: format!("{addr}{PATH}"),
            via_endpoint: None,
            server_name: Some(NAME.into()),
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: HashMap::new(),
        }
    }
}

fn private_wss() -> Link {
    let now = SystemTime::now().into();
    let root = RootCa::generate("private chain test CA", now).unwrap();
    let panel = generate_keypair().unwrap();
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    crl.update(&CrlSnapshot::sign(&panel, 1, now.timestamp(), &[]).unwrap())
        .unwrap();
    let policy = MtlsPeerPolicy::new(crl);
    let factory = |id, names: &[&str]| {
        let cert = root.issue_node(id, names, &[], now).unwrap();
        let tls = TlsTransportModule::new(&policy, &root.certificate_pem(), &cert).unwrap();
        let wss = WssTransportModule::new(tls.clone(), PATH).unwrap();
        let private = (tls, wss.clone());
        (Arc::new(wss) as Arc<dyn TransportFactory>, private)
    };
    let (dial, private_dial) = factory([1; 16], &[]);
    let (listen, _) = factory([2; 16], &[NAME]);
    Link {
        dial,
        listen,
        private_dial: Some(private_dial),
    }
}

fn cdn_wss() -> Link {
    let now = SystemTime::now().into();
    let root = RootCa::generate("origin chain test CA", now).unwrap();
    let factory = CdnWssTransportModule::new(root_store(&root.certificate_pem()).unwrap()).unwrap();
    let origin = generate_keypair().unwrap();
    let cert = root
        .issue_node_for_key([3; 16], &[NAME], &[], now, &origin.verifying_key())
        .unwrap();
    // RFC 8410 PKCS#8 PrivateKeyInfo for the freshly generated Ed25519 seed.
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend_from_slice(origin.as_bytes());
    let signer = generate_keypair().unwrap();
    let enrolled = signer.verifying_key();
    let listener = factory
        .clone()
        .with_listener(
            vec![cert.der().clone()],
            der.try_into().unwrap(),
            PATH,
            move |id| (id == [4; 16]).then_some(enrolled),
        )
        .unwrap();
    Link {
        dial: Arc::new(factory.with_client_identity([4; 16], signer)),
        listen: Arc::new(listener),
        private_dial: None,
    }
}

fn dial_registry(link: &Link) -> TransportRegistry {
    let mut registry = TransportRegistry::new();
    match &link.private_dial {
        Some((tls, wss)) => registry.register_private(tls.clone(), wss.clone()),
        None => registry.register(link.dial.clone()),
    }
    registry
}

fn resolver(addr: SocketAddr) -> DnsResolver {
    let mut ns = NameServerConfig::udp(addr.ip());
    ns.connections[0].port = addr.port();
    let config = ResolverConfig::from_name_servers(vec![ns]);
    let builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    DnsResolver::from_builder(builder).unwrap()
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(BIND).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

fn hop(index: u32, id: Uuid, endpoint: &TunnelEndpoint) -> ResolvedHop {
    ResolvedHop {
        hop_index: index,
        node_id: id,
        scheme: endpoint.scheme.clone(),
        endpoint: endpoint.endpoint.clone(),
        via_endpoint: endpoint.via_endpoint.clone(),
        server_name: endpoint.server_name.clone(),
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions: HashMap::new(),
    }
}

struct Route(RouteDecision);

#[async_trait]
impl TargetSelector for Route {
    async fn select_route(
        &self,
        rule: Uuid,
        _: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError> {
        assert_eq!(rule, RULE);
        Ok(self.0.clone())
    }

    async fn report_outcome(&self, _: Uuid, _: &str, _: bool, _: Option<u32>) {}
}

/// Nil convention: `raw`/`cdn_wss` legs can never report an authenticated
/// `peer_node_id`, so their binding is nil; `tls`/`wss` legs keep the node.
fn hop_node(scheme: &str, node: Uuid) -> Uuid {
    match scheme {
        "raw" | "cdn_wss" => Uuid::nil(),
        _ => node,
    }
}

struct RelayPolicy {
    next: TunnelEndpoint,
    port: u16,
}

impl TunnelPolicy for RelayPolicy {
    fn relay(
        &self,
        peer: SocketAddr,
        _peer_node_id: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<(Uuid, &TunnelEndpoint)> {
        assert!(peer.ip().is_loopback());
        assert_eq!(frame.rule_id, RULE);
        assert_eq!(frame.cmd, FrameCmd::TcpConnect);
        assert_eq!(frame.target, format!("{HOST}:{}", self.port));
        Some((hop_node(&self.next.scheme, FINAL_NODE), &self.next))
    }
}

fn header(cmd: FrameCmd, port: u16, ttl: u8) -> RvFrameHeader {
    RvFrameHeader {
        flags: 0,
        rule_id: RULE,
        cmd,
        target: format!("{HOST}:{port}"),
        remaining_hops: Vec::new(),
        hop_ttl: ttl,
        grant: None,
    }
}

// Production egress rejects loopback. Supply the socket before inspecting the RV header,
// then exercise the same boxed forwarding stage used after a successful guarded dial.
async fn serve_final(
    listener: &dyn SessionAcceptor,
    socket: EgressSocket,
    expected: &RvFrameHeader,
) {
    let session = listener.accept_session().await.unwrap();
    let mut stream = session.open_stream().await.unwrap();
    assert_eq!(read_header(&mut stream).await.unwrap(), *expected);
    forward_connected(TunnelStream::Boxed(stream), socket, Bytes::new(), None)
        .await
        .unwrap();
}

async fn tcp_chain(first: Link, last: Link) {
    let dns = UdpSocket::bind(BIND).await.unwrap();
    let dns_addr = dns.local_addr().unwrap();
    let (connected, mut origin) = tcp_pair().await;
    let port = origin.local_addr().unwrap().port();
    let final_listener = last.listen.listen(&last.config()).await.unwrap();
    let next = last.endpoint(final_listener.local_addr().unwrap());
    let last_hop = hop(1, hop_node(&next.scheme, FINAL_NODE), &next);
    let mut relay_registry = TransportRegistry::new();
    relay_registry.register(first.listen.clone());
    match &last.private_dial {
        Some((tls, wss)) => relay_registry.register_private(tls.clone(), wss.clone()),
        None => relay_registry.register(last.dial.clone()),
    }
    let relay = TunnelServerModule::new(
        relay_registry,
        resolver(dns_addr),
        Arc::new(RelayPolicy { next, port }),
        None,
    );
    let relay_listener = relay.listen(&first.config()).await.unwrap();
    let TunnelListener::Transport(listener) = &relay_listener else {
        panic!("expected a registered WebSocket listener");
    };
    let entry = first.endpoint(listener.local_addr().unwrap());
    let first_hop = hop(
        0,
        hop_node(&entry.scheme, Uuid::from_bytes([2; 16])),
        &entry,
    );
    let ingress = TcpModule {
        config: TcpConfig {
            rule_id: RULE,
            ..TcpConfig::default()
        },
        interceptor: Arc::new(GuardModule::default()),
        selector: Arc::new(Route(RouteDecision {
            rule_id: RULE,
            hops: vec![first_hop, last_hop],
            target: Some(TargetEndpoint {
                host: HOST.into(),
                port,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: false,
            }),
            pro_extensions: HashMap::new(),
        })),
        transports: Arc::new(dial_registry(&first)),
        dns: Arc::new(resolver(dns_addr)),
        pipes: Arc::new(PipePool::new(1, 4096)),
        matcher: None,
    };
    let (mut client, accepted) = tcp_pair().await;
    let exchange = async {
        client.write_all(REQUEST).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, REPLY);
    };
    let respond = async {
        let mut received = Vec::new();
        origin.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, REQUEST);
        sleep(DELAY).await;
        origin.write_all(REPLY).await.unwrap();
        origin.shutdown().await.unwrap();
    };
    let cancel = CancellationToken::new();
    let expected = header(FrameCmd::TcpConnect, port, DEFAULT_HOP_TTL - 1);
    let egress = serve_final(
        final_listener.as_ref(),
        EgressSocket::Tcp(connected),
        &expected,
    );
    let chain = async {
        tokio::join!(
            async { Box::pin(ingress.forward(accepted, &cancel)).await.unwrap() },
            async {
                match relay.accept(&relay_listener).await {
                    Ok(handle) => handle
                        .await
                        .expect("relay task panicked")
                        .expect("relay handle failed"),
                    Err(error) => panic!("relay accept failed: {error}"),
                }
            },
            egress,
            respond,
            exchange,
        );
    };
    let mut query = [0; 1];
    tokio::select! {
        biased;
        packet = dns.recv_from(&mut query) => panic!("unexpected tunnel DNS query: {packet:?}"),
        () = chain => {}
    }
}

#[tokio::test]
async fn private_wss_ingress_relays_over_cdn_wss_after_eof() {
    timeout(WAIT, tcp_chain(private_wss(), cdn_wss()))
        .await
        .expect("private WSS ingress chain timed out");
}

#[tokio::test]
async fn cdn_wss_ingress_relays_over_private_wss_after_eof() {
    timeout(WAIT, tcp_chain(cdn_wss(), private_wss()))
        .await
        .expect("CDN-WSS ingress chain timed out");
}

#[tokio::test]
async fn boxed_cdn_wss_udp_egress_returns_delayed_datagram_after_request_fin() {
    timeout(WAIT, async {
        let link = cdn_wss();
        let listener = link.listen.listen(&link.config()).await.unwrap();
        let endpoint = link.endpoint(listener.local_addr().unwrap());
        let origin = UdpSocket::bind(BIND).await.unwrap();
        let addr = origin.local_addr().unwrap();
        let socket = UdpSocket::bind(BIND).await.unwrap();
        socket.connect(addr).await.unwrap();
        let expected = header(FrameCmd::UdpStream, addr.port(), DEFAULT_HOP_TTL);
        let exchange = async {
            let session = link.dial.connect(&endpoint).await.unwrap();
            let mut stream = session.open_stream().await.unwrap();
            write_header(&mut stream, &expected).await.unwrap();
            write_udp_dgram(&mut stream, REQUEST).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut packet = [0; 128];
            let (size, peer) = origin.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..size], REQUEST);
            sleep(DELAY).await;
            origin.send_to(REPLY, peer).await.unwrap();
            let mut reply = Vec::new();
            let size = read_udp_dgram(&mut stream, &mut reply).await.unwrap();
            assert_eq!(size, Some(REPLY.len()));
            assert_eq!(reply, REPLY);
            assert_eq!(read_udp_dgram(&mut stream, &mut reply).await.unwrap(), None);
        };
        let egress = serve_final(listener.as_ref(), EgressSocket::Udp(socket), &expected);
        tokio::join!(egress, exchange);
    })
    .await
    .expect("CDN-WSS UDP egress timed out");
}
