// The ingress only knows the receiver's identity and plan. Only the relay
// knows which next node to dial and which physical socket reaches it.
use relvo_proto::stage::Stage;
use relvo_transport::BoxedStream;

const PLAN: [u8; 16] = [7; 16];
const PREVIOUS: Uuid = Uuid::from_u128(15);
const RELAY: Uuid = Uuid::from_u128(16);
const NEXT: Uuid = Uuid::from_u128(17);
const SNI: &str = "shared.example.test";

fn identities() -> impl Fn(Uuid) -> TransportRegistry {
    use relvo_crypto::ca::{MtlsPeerPolicy, RootCa};
    use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
    use relvo_crypto::ed25519::generate_keypair;
    use relvo_transport::tls::TlsTransportModule;
    use relvo_transport::wss::WssTransportModule;

    let now = std::time::SystemTime::now().into();
    let root = RootCa::generate("private relay test CA", now).unwrap();
    let panel = generate_keypair().unwrap();
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    crl.update(&CrlSnapshot::sign(&panel, 1, now.timestamp(), &[]).unwrap())
        .unwrap();
    let mtls = MtlsPeerPolicy::new(crl);
    move |node| {
        let cert = root.issue_node(*node.as_bytes(), &[SNI], &[], now).unwrap();
        let tls = TlsTransportModule::new(&mtls, &root.certificate_pem(), &cert).unwrap();
        let wss = WssTransportModule::new(tls.clone(), "/").unwrap();
        let mut registry = TransportRegistry::new();
        registry.register_private(tls, wss);
        registry
    }
}

fn private_config(scheme: &str) -> ListenerConfig {
    ListenerConfig {
        scheme: scheme.into(),
        tls_server_name: Some(SNI.into()),
        ..listener_config()
    }
}

fn local_endpoint(scheme: &str, addr: SocketAddr) -> TunnelEndpoint {
    TunnelEndpoint {
        scheme: scheme.into(),
        endpoint: "logical.example.invalid:9443".into(),
        via_endpoint: Some(addr.to_string()),
        server_name: Some(SNI.into()),
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    }
}

fn staged_header(target: &str) -> RvFrameHeader {
    RvFrameHeader {
        plan: Some(PLAN),
        hop_ttl: 2,
        ..header(target)
    }
}

type Handler = tokio::task::JoinHandle<Result<(), CoreError>>;

async fn open_relay(
    server: &TunnelServerModule,
    listener: &TunnelListener,
    ingress: &TransportRegistry,
) -> (BoxedStream, Handler) {
    let endpoint = local_endpoint("tls", registered_addr(listener));
    let (session, handler) = tokio::join!(
        ingress.connect_hop(&endpoint, RELAY),
        server.accept(listener),
    );
    (
        session.unwrap().open_stream().await.unwrap(),
        handler.unwrap(),
    )
}

struct PrivateRelay {
    server: TunnelServerModule,
    ingress: TransportRegistry,
    exit: BoxedSessionAcceptor,
}

impl PrivateRelay {
    async fn new() -> Self {
        let registry = identities();
        let exit = registry(NEXT).listen(&private_config("tls")).await.unwrap();
        let endpoint = local_endpoint("tls", exit.local_addr().unwrap());
        let policy = Policy {
            relay: Some((NEXT, endpoint)),
            ..Default::default()
        };
        let server = TunnelServerModule::new(
            registry(RELAY),
            DnsResolver::new().unwrap(),
            Arc::new(policy),
            None,
        );
        Self {
            server,
            ingress: registry(PREVIOUS),
            exit,
        }
    }

    async fn connect(&self, target: &str) -> (BoxedStream, BoxedStream, Handler) {
        let listener = self.server.listen(&private_config("tls")).await.unwrap();
        let (mut client, handler) = open_relay(&self.server, &listener, &self.ingress).await;
        let mut frame = staged_header(target);
        write_header(&mut client, &frame).await.unwrap();
        let session = self.exit.accept_session().await.unwrap();
        let mut downstream = session.open_stream().await.unwrap();
        assert_eq!(session.peer_node_id(), Some(RELAY));
        frame.hop_ttl -= 1;
        assert_eq!(read_header(&mut downstream).await.unwrap(), frame);
        (client, downstream, handler)
    }
}

async fn assert_stream_closed(stream: &mut BoxedStream) {
    // A forced close may drop the TLS socket without a close_notify.
    match stream.read(&mut [0; 1]).await {
        Ok(size) => assert_eq!(size, 0),
        Err(error) => assert!(matches!(
            error.kind(),
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
        )),
    }
}
