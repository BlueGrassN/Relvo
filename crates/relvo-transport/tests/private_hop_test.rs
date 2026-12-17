use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use http::header::{HOST, SEC_WEBSOCKET_PROTOCOL};
use relvo_crypto::{
    ca::{MtlsPeerPolicy, NodeCertificate, RootCa, node_dns_name, root_store},
    crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex},
    ed25519::{SigningKey, generate_keypair, private_key_to_pem},
    pinning::spki_sha256,
};
use relvo_transport::{
    ListenerConfig, TransportError, TransportFactory, TunnelEndpoint, TunnelSession,
    cdn_wss::CdnWssTransportModule, registry::TransportRegistry, tls::TlsTransportModule,
    wss::WssTransportModule,
};
use rustls::{HandshakeKind, RootCertStore, ServerConfig, server::ServerSessionMemoryCache};
use rustls_pki_types::{PrivateKeyDer, pem::PemObject};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::server::LazyConfigAcceptor;
use tokio_tungstenite::tungstenite::{
    Message,
    handshake::server::{Request, Response},
};
use uuid::Uuid;

const NODE_A: Uuid = Uuid::from_bytes([1; 16]);
const NODE_B: Uuid = Uuid::from_bytes([2; 16]);
const SNI: &str = "shared.example.test";
const AUTHORITY: &str = "logical.invalid:9443";
const PATH: &str = "/private/hop";
const PROTOCOL: &str = "relvo-stream-fin-v1";
const DEADLINE: Duration = Duration::from_secs(5);

struct Credentials {
    root: RootCa,
    client: NodeCertificate,
    node_a: NodeCertificate,
    node_b: NodeCertificate,
    panel: SigningKey,
    crl: Arc<CrlVerifier>,
    policy: MtlsPeerPolicy,
    pin: String,
}

impl Credentials {
    fn new() -> Self {
        let now = SystemTime::now().into();
        let root = RootCa::generate("Private hop test CA", now).unwrap();
        let client = root.issue_node([3; 16], &[], &[], now).unwrap();
        let key = generate_keypair().unwrap();
        let pem = private_key_to_pem(&key).unwrap();
        let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
        let issue = |id: Uuid, aliases: &[&str]| {
            let leaf = root
                .issue_node_for_key(*id.as_bytes(), aliases, &[], now, &key.verifying_key())
                .unwrap();
            NodeCertificate::from_pem(&leaf.pem(), der.secret_der()).unwrap()
        };
        let node_a = issue(NODE_A, &[SNI]);
        // Even node A's canonical DNS name is a valid SAN on B. Only the subject assigns B.
        let node_b = issue(NODE_B, &[SNI, &node_dns_name(*NODE_A.as_bytes())]);
        let digest = spki_sha256(node_a.certificate_der().as_ref()).unwrap();
        assert_eq!(
            digest,
            spki_sha256(node_b.certificate_der().as_ref()).unwrap()
        );
        let mut pin = String::with_capacity(64);
        for byte in digest {
            write!(pin, "{byte:02x}").unwrap();
        }
        let panel = generate_keypair().unwrap();
        let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
        let policy = MtlsPeerPolicy::new(Arc::clone(&crl));
        let fixture = Self {
            root,
            client,
            node_a,
            node_b,
            panel,
            crl,
            policy,
            pin,
        };
        fixture.publish(1, &[]);
        fixture
    }

    fn publish(&self, version: u64, revoked: &[String]) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let update = CrlSnapshot::sign(
            &self.panel,
            version,
            now.as_secs().try_into().unwrap(),
            revoked,
        )
        .unwrap();
        self.crl.update(&update).unwrap();
    }

    fn tls(&self, identity: &NodeCertificate) -> TlsTransportModule {
        TlsTransportModule::new(&self.policy, &self.root.certificate_pem(), identity).unwrap()
    }

    fn registry(&self) -> TransportRegistry {
        let tls = self.tls(&self.client);
        let wss = WssTransportModule::new(tls.clone(), PATH).unwrap();
        let mut registry = TransportRegistry::new();
        registry.register_private(tls, wss);
        registry
    }

    fn server(&self, identity: &NodeCertificate) -> ServerConfig {
        let mut config = self
            .policy
            .server_config(&self.root.certificate_pem(), identity)
            .unwrap();
        config.session_storage = ServerSessionMemoryCache::new(16);
        config.send_tls13_tickets = 2;
        config
    }
}

struct Peer {
    listener: TcpListener,
    config: Arc<ServerConfig>,
}

impl Peer {
    async fn new(config: ServerConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self {
            listener,
            config: Arc::new(config),
        }
    }

    fn target(&self, scheme: &str, pin: &str) -> TunnelEndpoint {
        let path = if scheme == "wss" { PATH } else { "" };
        TunnelEndpoint {
            scheme: scheme.into(),
            endpoint: format!("{AUTHORITY}{path}"),
            via_endpoint: Some(self.listener.local_addr().unwrap().to_string()),
            server_name: Some(SNI.into()),
            pinned_spki_sha256: Some(pin.into()),
            auth_credential: None,
            pro_extensions: HashMap::new(),
        }
    }

    async fn accept_tls(
        &self,
    ) -> std::io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
        let (tcp, _) = self.listener.accept().await.unwrap();
        let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
            .await
            .unwrap();
        assert_eq!(hello.client_hello().server_name(), Some(SNI));
        hello.into_stream(Arc::clone(&self.config)).await
    }

    async fn exchange(
        &self,
        target: &TunnelEndpoint,
        connect: impl Future<Output = Result<Arc<dyn TunnelSession>, TransportError>>,
        client_leaf: &NodeCertificate,
    ) -> HandshakeKind {
        let client = async {
            let session = connect.await.unwrap();
            assert_eq!(
                session.remote_addr(),
                Some(self.listener.local_addr().unwrap())
            );
            let mut stream = session.open_stream().await.unwrap();
            let mut greeting = [0; 2];
            // Reading the greeting also processes the TLS 1.3 NewSessionTicket records.
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"ok");
            stream.write_all(b"!").await.unwrap();
            stream.flush().await.unwrap();
        };
        let server = async {
            let mut tls = self.accept_tls().await.unwrap();
            let connection = tls.get_ref().1;
            let kind = connection.handshake_kind().unwrap();
            assert_eq!(
                &connection.peer_certificates().unwrap()[0],
                client_leaf.certificate_der()
            );
            if target.scheme == "wss" {
                let mut ws =
                    tokio_tungstenite::accept_hdr_async(tls, |req: &Request, mut res: Response| {
                        assert_eq!(req.headers()[HOST], AUTHORITY);
                        assert_eq!(req.uri().path(), PATH);
                        assert_eq!(req.headers()[SEC_WEBSOCKET_PROTOCOL], PROTOCOL);
                        res.headers_mut()
                            .insert(SEC_WEBSOCKET_PROTOCOL, PROTOCOL.parse().unwrap());
                        Ok(res)
                    })
                    .await
                    .unwrap();
                ws.send(Message::Binary(b"ok".as_slice().into()))
                    .await
                    .unwrap();
                assert_eq!(
                    ws.next().await.unwrap().unwrap(),
                    Message::Binary(b"!".as_slice().into())
                );
            } else {
                tls.write_all(b"ok").await.unwrap();
                tls.flush().await.unwrap();
                assert_eq!(tls.read_u8().await.unwrap(), b'!');
            }
            kind
        };
        let (client, server) = (Box::pin(client), Box::pin(server));
        let ((), kind) = timeout(DEADLINE, async { tokio::join!(client, server) })
            .await
            .expect("private hop exchange timed out");
        kind
    }

    async fn expect_rejection(
        &self,
        registry: &TransportRegistry,
        target: &TunnelEndpoint,
        expected_node: Uuid,
    ) -> (TransportError, Option<HandshakeKind>) {
        let client = async {
            match registry.connect_hop(target, expected_node).await {
                Err(err @ (TransportError::Auth(_) | TransportError::Tls(_))) => err,
                Err(err) => panic!("unexpected rejection for {}: {err}", target.scheme),
                Ok(_) => panic!("{} returned a session for a rejected hop", target.scheme),
            }
        };
        let server = async {
            // A full-handshake verifier may send a TLS alert before Finished. Otherwise read the
            // first decrypted byte while the dial is in flight so even an unanswered Upgrade fails.
            let Ok(mut tls) = self.accept_tls().await else {
                return None;
            };
            let kind = tls.get_ref().1.handshake_kind().unwrap();
            match tls.read_u8().await {
                Ok(byte) => panic!(
                    "{} sent application byte {byte:#04x} to a rejected peer",
                    target.scheme
                ),
                Err(err) => assert!(
                    // Windows can report WSAECONNABORTED on a read after rejection.
                    matches!(
                        err.kind(),
                        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                    ) || (cfg!(windows) && err.kind() == ErrorKind::ConnectionAborted),
                    "reading the rejected {} connection: {err}",
                    target.scheme
                ),
            }
            Some(kind)
        };
        let (client, server) = (Box::pin(client), Box::pin(server));
        timeout(DEADLINE, async { tokio::join!(client, server) })
            .await
            .expect("rejected hop did not close")
    }
}

async fn check_assignment(scheme: &str) {
    let fixture = Credentials::new();
    let registry = fixture.registry();
    let peer = Peer::new(fixture.server(&fixture.node_b)).await;
    let mut target = peer.target(scheme, &fixture.pin);
    for pin in [target.pinned_spki_sha256.take(), None] {
        target.pinned_spki_sha256 = pin;
        peer.expect_rejection(&registry, &target, NODE_A).await;
        peer.exchange(
            &target,
            registry.connect_hop(&target, NODE_B),
            &fixture.client,
        )
        .await;
        // Repeat with the same endpoint and peer after processing a valid ticket for B.
        peer.expect_rejection(&registry, &target, NODE_A).await;
    }
}

#[tokio::test]
async fn tls_rejects_the_wrong_assignment_and_accepts_the_matching_node() {
    check_assignment("tls").await;
}

#[tokio::test]
async fn wss_checks_assignment_before_sending_the_upgrade() {
    check_assignment("wss").await;
}

#[tokio::test]
async fn builtin_private_tls_and_wss_check_assignment_at_the_same_endpoint() {
    let fixture = Credentials::new();
    let tls = fixture.tls(&fixture.client);
    let wss = WssTransportModule::new(tls.clone(), PATH).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(fixture.root.certificate_der().clone()).unwrap();
    let cdn_wss = CdnWssTransportModule::new(roots).unwrap();
    let registry = TransportRegistry::with_builtins(tls, wss, cdn_wss);
    let peer = Peer::new(fixture.server(&fixture.node_b)).await;

    for scheme in ["tls", "wss"] {
        let target = peer.target(scheme, &fixture.pin);
        peer.exchange(
            &target,
            registry.connect_hop(&target, NODE_B),
            &fixture.client,
        )
        .await;
        peer.expect_rejection(&registry, &target, NODE_A).await;
        peer.exchange(&target, registry.connect(&target), &fixture.client)
            .await;
    }
}

#[tokio::test]
async fn resumed_private_hops_recheck_the_current_signed_crl() {
    for scheme in ["tls", "wss"] {
        let fixture = Credentials::new();
        let registry = fixture.registry();
        let peer = Peer::new(fixture.server(&fixture.node_a)).await;
        let target = peer.target(scheme, &fixture.pin);
        for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
            assert_eq!(
                peer.exchange(
                    &target,
                    registry.connect_hop(&target, NODE_A),
                    &fixture.client
                )
                .await,
                kind
            );
        }
        let serial = certificate_serial_hex(fixture.node_a.certificate_der().as_ref()).unwrap();
        fixture.publish(2, &[serial]);
        let (err, kind) = peer.expect_rejection(&registry, &target, NODE_A).await;
        assert_eq!(kind, Some(HandshakeKind::Resumed));
        assert!(
            err.to_string().to_ascii_lowercase().contains("revoked"),
            "{err}"
        );
    }
}

async fn check_ticket_isolation(scheme: &str) {
    let fixture = Credentials::new();
    let registry = fixture.registry();
    let mut peer = Peer::new(fixture.server(&fixture.node_a)).await;
    let target = peer.target(scheme, &fixture.pin);
    assert_eq!(
        peer.exchange(
            &target,
            registry.connect_hop(&target, NODE_A),
            &fixture.client
        )
        .await,
        HandshakeKind::Full
    );

    // B now serves the same socket with A's ticket store, CA, key and SNI alias.
    let mut next = fixture.server(&fixture.node_b);
    next.session_storage = Arc::clone(&peer.config.session_storage);
    peer.config = Arc::new(next);
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        assert_eq!(
            peer.exchange(
                &target,
                registry.connect_hop(&target, NODE_B),
                &fixture.client
            )
            .await,
            kind
        );
    }
}

#[tokio::test]
async fn different_expected_nodes_do_not_reuse_each_others_tls_tickets() {
    check_ticket_isolation("tls").await;
}

#[tokio::test]
async fn different_expected_nodes_do_not_reuse_each_others_wss_tickets() {
    check_ticket_isolation("wss").await;
}

#[tokio::test]
async fn full_peer_cache_admits_new_nodes_and_evicts_the_least_recently_used_group() {
    let fixture = Credentials::new();
    let registry = fixture.registry();
    let peer_a = Peer::new(fixture.server(&fixture.node_a)).await;
    let pinned = peer_a.target("tls", &fixture.pin);
    let mut unpinned = pinned.clone();
    unpinned.pinned_spki_sha256 = None;
    let exchange_a = async |target: &TunnelEndpoint| {
        peer_a
            .exchange(
                target,
                registry.connect_hop(target, NODE_A),
                &fixture.client,
            )
            .await
    };
    assert_eq!(exchange_a(&unpinned).await, HandshakeKind::Full);
    assert_eq!(exchange_a(&pinned).await, HandshakeKind::Full);

    // Fill the remaining 62 slots by closing each dial after ClientHello, before certificate exchange.
    for id in 0..62 {
        let dial = registry.connect_hop(&pinned, Uuid::from_u128(id));
        let drop_after_hello = async {
            let (tcp, _) = peer_a.listener.accept().await.unwrap();
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
                .await
                .unwrap();
        };
        let (result, ()) = timeout(DEADLINE, async { tokio::join!(dial, drop_after_hello) })
            .await
            .unwrap();
        assert!(matches!(result, Err(TransportError::Tls(_))));
    }
    assert_eq!(exchange_a(&unpinned).await, HandshakeKind::Resumed);

    let peer_b = Peer::new(fixture.server(&fixture.node_b)).await;
    let target = peer_b.target("tls", &fixture.pin);
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        assert_eq!(
            peer_b
                .exchange(
                    &target,
                    registry.connect_hop(&target, NODE_B),
                    &fixture.client,
                )
                .await,
            kind
        );
    }
    assert_eq!(exchange_a(&unpinned).await, HandshakeKind::Resumed);
    assert_eq!(exchange_a(&pinned).await, HandshakeKind::Full);
}

#[tokio::test]
async fn plain_register_does_not_downgrade_a_private_registration() {
    for scheme in ["tls", "wss"] {
        let fixture = Credentials::new();
        let mut registry = fixture.registry();
        let peer = Peer::new(fixture.server(&fixture.node_b)).await;
        let target = peer.target(scheme, &fixture.pin);
        peer.expect_rejection(&registry, &target, NODE_A).await;
        peer.exchange(&target, registry.connect(&target), &fixture.client)
            .await;

        // A plain register() must not clear or replace the private binding:
        // the original registration keeps enforcing the node assignment and
        // keeps presenting the original client identity on both paths.
        let replacement = fixture.tls(&fixture.node_a);
        if scheme == "wss" {
            registry.register(Arc::new(
                WssTransportModule::new(replacement, PATH).unwrap(),
            ));
        } else {
            registry.register(Arc::new(replacement));
        }
        peer.expect_rejection(&registry, &target, NODE_A).await;
        peer.exchange(
            &target,
            registry.connect_hop(&target, NODE_B),
            &fixture.client,
        )
        .await;
        peer.exchange(&target, registry.connect(&target), &fixture.client)
            .await;

        // register_private, by contrast, replaces the registration normally.
        let replacement = fixture.tls(&fixture.node_a);
        let replacement_wss = WssTransportModule::new(replacement.clone(), PATH).unwrap();
        registry.register_private(replacement, replacement_wss);
        peer.exchange(&target, registry.connect(&target), &fixture.node_a)
            .await;
    }
}

#[tokio::test]
async fn connect_hop_fails_closed_without_a_private_registration() {
    let fixture = Credentials::new();
    let mut registry = TransportRegistry::new();
    let tls = fixture.tls(&fixture.client);
    registry.register(Arc::new(tls.clone()));
    registry.register(Arc::new(WssTransportModule::new(tls, PATH).unwrap()));
    registry.register(Arc::new(relvo_transport::raw::RawTransportModule));
    let mut roots = RootCertStore::empty();
    roots.add(fixture.root.certificate_der().clone()).unwrap();
    registry.register(Arc::new(CdnWssTransportModule::new(roots).unwrap()));

    for scheme in ["tls", "wss", "raw", "cdn_wss"] {
        let target = TunnelEndpoint {
            scheme: scheme.into(),
            endpoint: format!("{AUTHORITY}{PATH}"),
            via_endpoint: None,
            server_name: None,
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: HashMap::new(),
        };
        let Err(err) = registry.connect_hop(&target, NODE_A).await else {
            panic!("connect_hop without a private registration must fail closed")
        };
        assert!(matches!(err, TransportError::Auth(_)), "{scheme}: {err}");
        let message = err.to_string();
        assert!(message.contains("expected_node"), "{message}");
        assert!(message.contains("register_private"), "{message}");
    }
}

fn loopback_listener(scheme: &str, tls_server_name: Option<&str>) -> ListenerConfig {
    ListenerConfig {
        scheme: scheme.into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: tls_server_name.map(str::to_owned),
        pro_extensions: HashMap::new(),
    }
}

const CLIENT_NODE: Uuid = Uuid::from_bytes([3; 16]);

#[tokio::test]
async fn tls_and_wss_sessions_report_the_authenticated_peer_node() {
    for scheme in ["tls", "wss"] {
        let fixture = Credentials::new();
        let server_tls = fixture.tls(&fixture.node_a);
        let client_tls = fixture.tls(&fixture.client);
        let (server, client): (Arc<dyn TransportFactory>, Arc<dyn TransportFactory>) =
            if scheme == "wss" {
                (
                    Arc::new(WssTransportModule::new(server_tls, PATH).unwrap()),
                    Arc::new(WssTransportModule::new(client_tls, PATH).unwrap()),
                )
            } else {
                (Arc::new(server_tls), Arc::new(client_tls))
            };
        let acceptor = server
            .listen(&loopback_listener(scheme, Some(SNI)))
            .await
            .unwrap();
        let address = acceptor.local_addr().unwrap();
        let path = if scheme == "wss" { PATH } else { "" };
        let target = TunnelEndpoint {
            scheme: scheme.into(),
            endpoint: format!("{address}{path}"),
            via_endpoint: None,
            server_name: Some(SNI.into()),
            pinned_spki_sha256: None,
            auth_credential: None,
            pro_extensions: HashMap::new(),
        };
        let (dialed, accepted) =
            tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
        let _stream = accepted.open_stream().await.unwrap();
        assert_eq!(dialed.peer_node_id(), Some(NODE_A), "{scheme} client");
        assert_eq!(
            accepted.peer_node_id(),
            Some(CLIENT_NODE),
            "{scheme} server"
        );
    }
}

#[tokio::test]
async fn tls_listener_accepts_dotless_sni_when_configured_with_a_trailing_dot() {
    let fixture = Credentials::new();
    let server = fixture.tls(&fixture.node_a);
    let client = fixture.tls(&fixture.client);
    let acceptor = server
        .listen(&loopback_listener("tls", Some("shared.example.test.")))
        .await
        .unwrap();
    let target = TunnelEndpoint {
        scheme: "tls".into(),
        endpoint: acceptor.local_addr().unwrap().to_string(),
        via_endpoint: None,
        server_name: Some(SNI.into()),
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    };
    let (dialed, accepted) =
        tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
    let _stream = accepted.open_stream().await.unwrap();
    assert_eq!(dialed.peer_node_id(), Some(NODE_A));
    assert_eq!(accepted.peer_node_id(), Some(CLIENT_NODE));
}

#[tokio::test]
async fn cdn_wss_server_session_reports_the_verified_token_node() {
    const CDN_NODE: [u8; 16] = [17; 16];
    const CDN_HOST: &str = "cdn.example.test";
    let fixture = Credentials::new();
    let signing = generate_keypair().unwrap();
    let enrolled = signing.verifying_key();
    let origin_key = generate_keypair().unwrap();
    let origin = fixture
        .root
        .issue_node_for_key(
            [9; 16],
            &[CDN_HOST],
            &[],
            std::time::SystemTime::now().into(),
            &origin_key.verifying_key(),
        )
        .unwrap();
    let origin_pem = private_key_to_pem(&origin_key).unwrap();
    let server = CdnWssTransportModule::new(root_store(&fixture.root.certificate_pem()).unwrap())
        .unwrap()
        .with_listener(
            vec![origin.der().clone()],
            PrivateKeyDer::from_pem_slice(origin_pem.as_bytes()).unwrap(),
            PATH,
            move |node| (node == CDN_NODE).then_some(enrolled),
        )
        .unwrap();
    let client = CdnWssTransportModule::new(root_store(&fixture.root.certificate_pem()).unwrap())
        .unwrap()
        .with_client_identity(CDN_NODE, signing.clone());
    let acceptor = server
        .listen(&loopback_listener("cdn_wss", Some(CDN_HOST)))
        .await
        .unwrap();
    let mut target = TunnelEndpoint {
        scheme: "cdn_wss".into(),
        endpoint: format!("{CDN_HOST}:9443{PATH}"),
        via_endpoint: Some(acceptor.local_addr().unwrap().to_string()),
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    };
    let (dialed, accepted) =
        tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
    assert_eq!(accepted.peer_node_id(), Some(Uuid::from_bytes(CDN_NODE)));
    assert_eq!(dialed.peer_node_id(), None);

    // The token is bound to the logical authority AND listener path: a
    // credential signed by the enrolled key but minted for a different
    // path on the same authority is rejected (cross-path replay).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap();
    let foreign = relvo_crypto::cdn_token::mint(
        &signing,
        CDN_NODE,
        now,
        &[5; 16],
        &format!("{CDN_HOST}:9443|/elsewhere"),
    )
    .unwrap();
    target.auth_credential = Some(foreign.into());
    let (dialed, accepted) = tokio::join!(client.connect(&target), acceptor.accept_session());
    assert!(
        matches!(dialed, Err(TransportError::Protocol(_))),
        "dialed peer: {:?}",
        dialed.as_ref().ok().map(|session| session.peer_node_id())
    );
    if let Ok(session) = accepted {
        assert!(
            session.open_stream().await.is_err(),
            "accepted peer: {:?}",
            session.peer_node_id()
        );
    }
}
