use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use relvo_core::dns::DnsResolver;
use relvo_core::tunnel_server::diagnostic::{AcceptedDiag, ConnectedLeg};
use relvo_core::tunnel_server::{TunnelListener, TunnelPolicy, TunnelServerModule};
use relvo_core::{
    BoxedSessionAcceptor, CoreError, ListenerConfig, TransportError, TransportFactory,
    TunnelEndpoint, TunnelSession,
};
use relvo_crypto::ca::{RootCa, root_store};
use relvo_crypto::ed25519::generate_keypair;
use relvo_transport::cdn_wss::CdnWssTransportModule;
use relvo_transport::frame::{FrameCmd, NextHopSpec, RvFrameHeader, write_header};
use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use uuid::Uuid;

const BIND: &str = "127.0.0.1:0";
const FIRST: &str = "first.example.test:443";
const SECOND: &str = "second.example.test:443";
const CDN_NAME: &str = "cdn.example.test";
const CDN: &str = "cdn_wss://cdn.example.test/diag";
const WAIT: Duration = Duration::from_secs(5);

fn registry(factory: Arc<dyn TransportFactory>) -> TransportRegistry {
    let mut registry = TransportRegistry::new();
    registry.register(factory);
    registry
}

fn server(registry: TransportRegistry, policy: impl TunnelPolicy + 'static) -> TunnelServerModule {
    let dns = DnsResolver::new().unwrap();
    TunnelServerModule::new(registry, dns, Arc::new(policy), None)
}

async fn serve_registered(
    listener: &relvo_core::tunnel_server::diagnostic::RegisteredListener<'_>,
) -> Result<(), CoreError> {
    match listener.accept_registered().await {
        Ok(handle) => handle.await.unwrap(),
        Err(error) => Err(error),
    }
}

async fn serve_accept(
    server: &TunnelServerModule,
    listener: &TunnelListener,
) -> Result<(), CoreError> {
    match server.accept(listener).await {
        Ok(handle) => handle.await.unwrap(),
        Err(error) => Err(error),
    }
}

fn config(scheme: &str) -> ListenerConfig {
    ListenerConfig {
        scheme: scheme.into(),
        listen_addr: BIND.parse().unwrap(),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    }
}

fn target(scheme: &str, endpoint: &str, via: SocketAddr) -> TunnelEndpoint {
    TunnelEndpoint {
        scheme: scheme.into(),
        endpoint: endpoint.into(),
        via_endpoint: Some(via.to_string()),
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    }
}

fn header() -> RvFrameHeader {
    RvFrameHeader {
        flags: 0,
        hop_ttl: 1,
        rule_id: Uuid::from_u128(17),
        cmd: FrameCmd::DiagThroughput,
        remaining_hops: vec![],
        target: "service.example.test:443".into(),
        grant: None,
    }
}

#[derive(Default)]
struct RecordingRaw(Mutex<Option<Arc<dyn TunnelSession>>>);

#[async_trait]
impl TransportFactory for RecordingRaw {
    fn scheme(&self) -> &'static str {
        "raw"
    }

    async fn connect(
        &self,
        target: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        let session = RawTransportModule.connect(target).await?;
        *self.0.lock().unwrap() = Some(session.clone());
        Ok(session)
    }

    async fn listen(&self, cfg: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        RawTransportModule.listen(cfg).await
    }
}

#[tokio::test]
async fn connected_leg_retains_the_exact_registry_session_not_the_via_label() {
    timeout(WAIT, async {
        let listener = TcpListener::bind(BIND).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dial = Arc::new(RecordingRaw::default());
        let registry = registry(dial.clone());
        let mut legs = vec![];
        for endpoint in [FIRST, SECOND] {
            let target = target("raw", endpoint, addr);
            let leg = ConnectedLeg::connect(&registry, &target, None)
                .await
                .unwrap();
            let recorded = dial.0.lock().unwrap().take().unwrap();
            assert!(std::ptr::eq(leg.session(), recorded.as_ref()));
            assert_eq!((leg.endpoint(), leg.scheme()), (endpoint, "raw"));
            assert_eq!(leg.session().remote_addr(), Some(addr));
            legs.push(leg);
        }
        assert!(!std::ptr::eq(legs[0].session(), legs[1].session()));
        assert!(matches!(
            ConnectedLeg::connect(&registry, &target("absent", FIRST, addr), None).await,
            Err(TransportError::UnsupportedScheme(_))
        ));
        // An explicit expected node must fail closed on a plain (non-private)
        // registration instead of silently downgrading to connect().
        assert!(matches!(
            ConnectedLeg::connect(
                &registry,
                &target("raw", FIRST, addr),
                Some(uuid::Uuid::from_u128(9)),
            )
            .await,
            Err(TransportError::Auth(_))
        ));
        assert!(matches!(
            ConnectedLeg::connect_hop(
                &registry,
                &target("raw", FIRST, addr),
                uuid::Uuid::from_u128(9),
            )
            .await,
            Err(TransportError::Auth(_))
        ));
    })
    .await
    .unwrap();
}

struct EndpointPolicy;

#[async_trait]
impl TunnelPolicy for EndpointPolicy {
    async fn diagnostic_throughput(&self, mut diag: AcceptedDiag<'_>) -> Result<(), CoreError> {
        let mut consumed = header();
        consumed.hop_ttl = 0;
        assert_eq!(diag.header(), &consumed);
        let id = match (diag.endpoint(), diag.scheme()) {
            (FIRST, "raw") => 1,
            (SECOND, "raw") => 2,
            (CDN, "cdn_wss") => 3,
            _ => return Err(CoreError::PolicyDenied("unknown local registration".into())),
        };
        // Report which registration and physical source carried this byte.
        let peer = diag.peer();
        assert!(peer.ip().is_loopback());
        let io = diag.stream();
        let byte = io.read_u8().await?;
        io.write_u8(id).await?;
        io.write_u16(peer.port()).await?;
        io.write_u8(byte).await?;
        io.flush().await?;
        if id == 3 {
            // Keep the origin stream open until the client has checked the complete reply.
            assert_eq!(io.read_u8().await?, byte);
        }
        Ok(())
    }
}

async fn check_raw_listener(addr: SocketAddr, id: u8) {
    let mut client = TcpStream::connect(addr).await.unwrap();
    write_header(&mut client, &header()).await.unwrap();
    client.write_u8(!id).await.unwrap();
    assert_eq!(client.read_u8().await.unwrap(), id);
    let source = client.local_addr().unwrap();
    assert_eq!(client.read_u16().await.unwrap(), source.port());
    assert_eq!(client.read_u8().await.unwrap(), !id);
}

#[tokio::test]
async fn two_registered_listeners_bind_independent_endpoints_peers_and_streams() {
    timeout(WAIT, async {
        let server = server(registry(Arc::new(RawTransportModule)), EndpointPolicy);
        let cfg = config("raw");
        let first = server.listen_registered(&cfg, FIRST).await.unwrap();
        let second = server.listen_registered(&cfg, SECOND).await.unwrap();
        let (a, b, (), ()) = tokio::join!(
            serve_registered(&first),
            serve_registered(&second),
            check_raw_listener(second.local_addr().unwrap(), 2),
            check_raw_listener(first.local_addr().unwrap(), 1),
        );
        a.unwrap();
        b.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cdn_connect_and_listener_retain_the_logical_path_across_a_physical_via() {
    let now = SystemTime::now().into();
    let root = RootCa::generate("diagnostic test CA", now).unwrap();
    let roots = root_store(&root.certificate_pem()).unwrap();
    let transport = CdnWssTransportModule::new(roots).unwrap();
    let key = generate_keypair().unwrap();
    let cert = root
        .issue_node_for_key([1; 16], &[CDN_NAME], &[], now, &key.verifying_key())
        .unwrap();
    // RFC 8410 PKCS#8 PrivateKeyInfo for this test's freshly generated Ed25519 key.
    let mut der = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
    der.extend_from_slice(key.as_bytes());
    let signer = generate_keypair().unwrap();
    let enrolled = signer.verifying_key();
    let origin = transport
        .clone()
        .with_listener(
            vec![cert.der().clone()],
            der.try_into().unwrap(),
            "/diag",
            move |id| (id == [2; 16]).then_some(enrolled),
        )
        .unwrap();
    let dial = registry(Arc::new(transport.with_client_identity([2; 16], signer)));
    let server = server(registry(Arc::new(origin)), EndpointPolicy);
    let mut cfg = config("cdn_wss");
    cfg.tls_server_name = Some(CDN_NAME.into());
    let listener = server.listen_registered(&cfg, CDN).await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let via = TcpListener::bind(BIND).await.unwrap();
    let addr = via.local_addr().unwrap();
    let (source_tx, source_rx) = tokio::sync::oneshot::channel();
    let forward = async {
        let (mut edge, _) = via.accept().await.unwrap();
        let mut origin = TcpStream::connect(origin_addr).await.unwrap();
        source_tx.send(origin.local_addr().unwrap().port()).unwrap();
        tokio::io::copy_bidirectional(&mut edge, &mut origin).await
    };
    let connect = async {
        let target = target("cdn_wss", CDN, addr);
        let leg = ConnectedLeg::connect(&dial, &target, None).await.unwrap();
        assert_eq!((leg.endpoint(), leg.scheme()), (CDN, "cdn_wss"));
        assert_eq!(leg.session().remote_addr(), Some(addr));
        let mut io = leg.session().open_stream().await.unwrap();
        write_header(&mut io, &header()).await.unwrap();
        io.write_u8(41).await.unwrap();
        io.flush().await.unwrap();
        assert_eq!(io.read_u8().await.unwrap(), 3);
        assert_eq!(io.read_u16().await.unwrap(), source_rx.await.unwrap());
        assert_eq!(io.read_u8().await.unwrap(), 41);
        io.write_u8(41).await.unwrap();
        io.flush().await.unwrap();
        io // Keep the client open until the origin confirms it received the receipt.
    };
    timeout(WAIT, async {
        let exchange = async {
            let (outcome, _client) = tokio::join!(serve_registered(&listener), connect);
            outcome.unwrap();
        };
        tokio::select! {
            biased;
            () = exchange => {},
            ended = forward => panic!("forwarder ended before the verified exchange: {ended:?}"),
        }
    })
    .await
    .unwrap();
}

struct DefaultPolicy;
impl TunnelPolicy for DefaultPolicy {}

struct NoDispatch;

#[async_trait]
impl TunnelPolicy for NoDispatch {
    async fn diagnostic(&self, _: AcceptedDiag<'_>) -> Result<(), CoreError> {
        panic!("unregistered throughput reached the Echo callback")
    }

    async fn diagnostic_throughput(&self, _: AcceptedDiag<'_>) -> Result<(), CoreError> {
        panic!("unregistered throughput reached the registered callback")
    }
}

async fn send_header(addr: SocketAddr, frame: &RvFrameHeader) {
    let mut client = TcpStream::connect(addr).await.unwrap();
    write_header(&mut client, frame).await.unwrap();
}

#[tokio::test]
async fn registered_throughput_requires_single_consumed_hop_before_relay() {
    timeout(WAIT, async {
        let server = server(registry(Arc::new(RawTransportModule)), EndpointPolicy);
        let cfg = config("raw");
        let listener = server.listen_registered(&cfg, FIRST).await.unwrap();
        let addr = listener.local_addr().unwrap();
        for (ttl, remaining) in [(2, false), (1, true), (2, true)] {
            let mut frame = header();
            frame.hop_ttl = ttl;
            if remaining {
                frame.remaining_hops.push(NextHopSpec {
                    scheme_code: 1,
                    next_node_id: Uuid::nil(),
                    endpoint: SECOND.into(),
                    via_endpoint: None,
                });
            }
            let (result, ()) = tokio::join!(serve_registered(&listener), send_header(addr, &frame));
            assert!(
                matches!(result, Err(CoreError::PolicyDenied(s)) if s.contains("one adjacent hop"))
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn registered_listener_still_requires_explicit_throughput_policy() {
    let server = server(registry(Arc::new(RawTransportModule)), DefaultPolicy);
    let cfg = config("raw");
    assert!(server.listen_registered(&cfg, " ").await.is_err());
    let listener = server.listen_registered(&cfg, FIRST).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let frame = header();
    let (result, ()) = timeout(WAIT, async {
        tokio::join!(serve_registered(&listener), send_header(addr, &frame))
    })
    .await
    .unwrap();
    assert!(
        matches!(result, Err(CoreError::PolicyDenied(s)) if s == "diagnostic throughput scope was not approved")
    );
}

#[tokio::test]
async fn unregistered_listener_has_no_throughput_scope_even_with_a_policy() {
    let server = server(registry(Arc::new(RawTransportModule)), NoDispatch);
    let listener = server.listen(&config("raw")).await.unwrap();
    let TunnelListener::Transport(acceptor) = &listener else {
        panic!("expected transport")
    };
    let addr = acceptor.local_addr().unwrap();
    let frame = header();
    let (result, ()) = timeout(WAIT, async {
        tokio::join!(serve_accept(&server, &listener), send_header(addr, &frame))
    })
    .await
    .unwrap();
    assert!(
        matches!(result, Err(CoreError::PolicyDenied(s)) if s == "unregistered diagnostic scope")
    );
}

const FAKE_NODE: Uuid = Uuid::from_u128(77);

struct FakeSession {
    stream: Mutex<Option<TcpStream>>,
    peer: SocketAddr,
}

#[async_trait]
impl TunnelSession for FakeSession {
    async fn open_stream(&self) -> Result<relvo_transport::BoxedStream, TransportError> {
        let stream = self
            .stream
            .lock()
            .unwrap()
            .take()
            .ok_or(TransportError::Closed)?;
        Ok(Box::new(stream))
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }

    fn peer_node_id(&self) -> Option<Uuid> {
        Some(FAKE_NODE)
    }

    fn is_multiplexed(&self) -> bool {
        false
    }

    async fn close(&self) -> Result<(), TransportError> {
        Ok(())
    }
}

struct FakeAcceptor(TcpListener);

#[async_trait]
impl relvo_core::SessionAcceptor for FakeAcceptor {
    async fn accept_session(&self) -> Result<Arc<dyn TunnelSession>, TransportError> {
        let (tcp, peer) = self.0.accept().await?;
        Ok(Arc::new(FakeSession {
            stream: Mutex::new(Some(tcp)),
            peer,
        }))
    }

    fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.0.local_addr()?)
    }
}

struct FakeFactory;

#[async_trait]
impl TransportFactory for FakeFactory {
    fn scheme(&self) -> &'static str {
        "raw"
    }

    async fn connect(&self, _: &TunnelEndpoint) -> Result<Arc<dyn TunnelSession>, TransportError> {
        Err(TransportError::Unsupported)
    }

    async fn listen(&self, cfg: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        let listener = TcpListener::bind(cfg.listen_addr).await?;
        Ok(Box::new(FakeAcceptor(listener)))
    }
}

struct PeerPolicy;

#[async_trait]
impl TunnelPolicy for PeerPolicy {
    async fn diagnostic_throughput(&self, mut diag: AcceptedDiag<'_>) -> Result<(), CoreError> {
        assert_eq!(diag.peer_node_id(), Some(FAKE_NODE));
        let has_peer = diag.peer_node_id().is_some();
        let io = diag.stream();
        let byte = io.read_u8().await?;
        io.write_u8(byte).await?;
        io.write_u8(u8::from(has_peer)).await?;
        io.flush().await?;
        Ok(())
    }
}

#[tokio::test]
async fn accepted_diag_carries_the_transports_verified_peer_node_id() {
    timeout(WAIT, async {
        let server = server(registry(Arc::new(FakeFactory)), PeerPolicy);
        let listener = server
            .listen_registered(&config("raw"), FIRST)
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = async {
            let mut client = TcpStream::connect(addr).await.unwrap();
            write_header(&mut client, &header()).await.unwrap();
            client.write_u8(7).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), 7);
            assert_eq!(
                client.read_u8().await.unwrap(),
                1,
                "session peer_node_id must reach AcceptedDiag"
            );
        };
        let (dispatch_outcome, ()) = tokio::join!(serve_registered(&listener), client);
        dispatch_outcome.unwrap();
    })
    .await
    .unwrap();
}
