//! E2E-08 transport slice: private mTLS single hop (echo both ways,
//! delayed-FIN half-close, `via_endpoint` dial through a logical
//! endpoint, wrong-root / missing client cert rejection, live CRL
//! revocation). This crate cannot build the RV-frame multi-hop chain —
//! the 2-hop+ core coverage lives in `relvo-core` tests
//! (`w3_ws_chain_test.rs` ingress chains and
//! `tunnel_server/policy.rs` approved-via relay + final-hop DNS), which
//! are the canonical homes for that slice.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use relvo_crypto::{
    ca::{MtlsPeerPolicy, NodeCertificate, RootCa, root_store},
    crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex},
    ed25519::{SigningKey, generate_keypair},
};
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::{
    BoxedStream, ListenerConfig, TransportError, TransportFactory, TunnelEndpoint,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

const DNS: &str = "tunnel.example.test";
const IO_DEADLINE: Duration = Duration::from_secs(5);

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap()
}

struct Certificates {
    root: RootCa,
    client: NodeCertificate,
    server: NodeCertificate,
    panel: SigningKey,
    crl: Arc<CrlVerifier>,
    policy: MtlsPeerPolicy,
}

impl Certificates {
    fn new() -> Self {
        let now = SystemTime::now().into();
        let root = RootCa::generate("Loopback test CA", now).unwrap();
        let client = root.issue_node([1; 16], &[], &[], now).unwrap();
        let server = root.issue_node([2; 16], &[DNS], &[], now).unwrap();
        let panel = generate_keypair().unwrap();
        let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
        let policy = MtlsPeerPolicy::new(Arc::clone(&crl));
        let fixture = Self {
            root,
            client,
            server,
            panel,
            crl,
            policy,
        };
        fixture.publish(1, &[]);
        fixture
    }

    fn publish(&self, version: u64, revoked: &[String]) {
        self.crl
            .update(&CrlSnapshot::sign(&self.panel, version, now(), revoked).unwrap())
            .unwrap();
    }

    fn private(&self, identity: &NodeCertificate) -> TlsTransportModule {
        TlsTransportModule::new(&self.policy, &self.root.certificate_pem(), identity).unwrap()
    }
}

fn serial(cert: &NodeCertificate) -> String {
    certificate_serial_hex(cert.certificate_der().as_ref()).unwrap()
}

fn listener(scheme: &str) -> ListenerConfig {
    ListenerConfig {
        scheme: scheme.into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: Some(DNS.into()),
        pro_extensions: HashMap::new(),
    }
}

fn endpoint(scheme: &str, endpoint: impl Into<String>) -> TunnelEndpoint {
    TunnelEndpoint {
        scheme: scheme.into(),
        endpoint: endpoint.into(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    }
}

/// Logical endpoint dialed *through* the listening socket via
/// `via_endpoint` — the transport-level shape of a static multi-hop leg.
fn via(scheme: &str, address: SocketAddr) -> TunnelEndpoint {
    let mut target = endpoint(scheme, "logical.example.test:9443");
    target.server_name = Some(DNS.into());
    target.via_endpoint = Some(address.to_string());
    target
}

async fn read_bytes(stream: &mut BoxedStream, expected: &[u8]) {
    let mut received = vec![0; expected.len()];
    timeout(IO_DEADLINE, stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected);
}

async fn read_eof(stream: &mut BoxedStream) {
    for _ in 0..2 {
        assert_eq!(
            timeout(IO_DEADLINE, stream.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn mtls_single_hop_via_echo_preserves_half_close_in_both_orders() {
    let fixture = Certificates::new();
    let server = fixture.private(&fixture.server);
    let client = fixture.private(&fixture.client);
    let acceptor = server.listen(&listener("tls")).await.unwrap();
    let target = via("tls", acceptor.local_addr().unwrap());
    for client_first in [true, false] {
        let (dialed, accepted) =
            tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
        let mut outgoing = dialed.open_stream().await.unwrap();
        let mut incoming = accepted.open_stream().await.unwrap();
        let (first, last) = if client_first {
            (&mut outgoing, &mut incoming)
        } else {
            (&mut incoming, &mut outgoing)
        };
        timeout(IO_DEADLINE, async {
            first.write_all(b"request").await.unwrap();
            first.shutdown().await.unwrap();
            first.shutdown().await.unwrap();
            read_bytes(last, b"request").await;
            read_eof(last).await;
            // Delayed reverse traffic after the first side's FIN must
            // still flow: half-close, not full close.
            sleep(Duration::from_millis(300)).await;
            last.write_all(b"response").await.unwrap();
            last.flush().await.unwrap();
            read_bytes(first, b"response").await;
            last.shutdown().await.unwrap();
            read_eof(first).await;
        })
        .await
        .unwrap_or_else(|_| panic!("mtls half-close failed, client_first={client_first}"));
    }
}

#[tokio::test]
async fn mtls_direct_endpoint_echoes_in_both_directions() {
    let fixture = Certificates::new();
    let server = fixture.private(&fixture.server);
    let client = fixture.private(&fixture.client);
    let acceptor = server.listen(&listener("tls")).await.unwrap();
    let mut target = endpoint("tls", acceptor.local_addr().unwrap().to_string());
    target.server_name = Some(DNS.into());
    for _ in 0..2 {
        let (dialed, accepted) =
            tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
        let mut outgoing = dialed.open_stream().await.unwrap();
        let mut incoming = accepted.open_stream().await.unwrap();
        incoming.write_all(b"authenticated").await.unwrap();
        incoming.flush().await.unwrap();
        read_bytes(&mut outgoing, b"authenticated").await;
        outgoing.write_all(b"accepted").await.unwrap();
        outgoing.flush().await.unwrap();
        read_bytes(&mut incoming, b"accepted").await;
    }
}

#[tokio::test]
async fn mtls_wrong_root_and_missing_client_cert_rejected_acceptor_survives() {
    let fixture = Certificates::new();
    let server = fixture.private(&fixture.server);
    let client = fixture.private(&fixture.client);
    let acceptor = server.listen(&listener("tls")).await.unwrap();
    let address = acceptor.local_addr().unwrap();
    let target = via("tls", address);

    // Client certificate issued by a different root CA.
    let other = Certificates::new();
    let other_client = other.private(&other.client);
    let (dialed, accepted) = timeout(IO_DEADLINE, async {
        tokio::join!(other_client.connect(&target), acceptor.accept_session())
    })
    .await
    .expect("wrong-root dial must settle promptly");
    assert!(matches!(dialed, Err(TransportError::Tls(_))));
    // Server-side enforcement too: if the accept itself succeeded, the
    // session must not be able to open a stream (the presented client
    // certificate chains to the wrong root).
    if let Ok(session) = accepted {
        assert!(matches!(
            session.open_stream().await,
            Err(TransportError::Tls(_))
        ));
    }
    // No client certificate at all: raw TLS handshake with no client auth.
    #[expect(deprecated, reason = "test uses the workspace ring provider")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(root_store(&fixture.root.certificate_pem()).unwrap())
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let probe = async {
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        connector
            .connect(rustls_pki_types::ServerName::try_from(DNS).unwrap(), tcp)
            .await
    };
    let (probe, accepted) = timeout(IO_DEADLINE, async {
        tokio::join!(probe, acceptor.accept_session())
    })
    .await
    .expect("missing-cert probe must settle promptly");
    // TLS 1.3 lets the client finish before the server rejects the
    // missing certificate, so enforcement lands at stream creation:
    // either the accept itself fails, or the session cannot open a
    // stream. A certless peer must never get a usable stream.
    match accepted {
        Ok(session) => assert!(matches!(
            session.open_stream().await,
            Err(TransportError::Tls(_))
        )),
        Err(_) => assert!(probe.is_err()),
    }

    // The acceptor is still live for a properly certified client.
    let (dialed, accepted) =
        tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
    let mut outgoing = dialed.open_stream().await.unwrap();
    let mut incoming = accepted.open_stream().await.unwrap();
    incoming.write_all(b"still alive").await.unwrap();
    incoming.flush().await.unwrap();
    read_bytes(&mut outgoing, b"still alive").await;
}

#[tokio::test]
async fn mtls_crl_revoked_client_rejected_then_restored_by_new_snapshot() {
    let fixture = Certificates::new();
    let server = fixture.private(&fixture.server);
    let client = fixture.private(&fixture.client);
    let acceptor = server.listen(&listener("tls")).await.unwrap();
    let target = via("tls", acceptor.local_addr().unwrap());

    let (dialed, accepted) =
        tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
    let mut outgoing = dialed.open_stream().await.unwrap();
    let mut incoming = accepted.open_stream().await.unwrap();
    incoming.write_all(b"before revocation").await.unwrap();
    incoming.flush().await.unwrap();
    read_bytes(&mut outgoing, b"before revocation").await;
    drop((outgoing, incoming, dialed, accepted));

    fixture.publish(2, &[serial(&fixture.client)]);
    let (_, accepted) = timeout(IO_DEADLINE, async {
        tokio::join!(client.connect(&target), acceptor.accept_session())
    })
    .await
    .expect("revoked dial must settle promptly");
    assert!(matches!(
        accepted.unwrap().open_stream().await,
        Err(TransportError::Tls(_))
    ));

    // A newer signed snapshot without the revocation restores access,
    // proving rejection came from the live CRL, not a latched failure.
    fixture.publish(3, &[]);
    let (dialed, accepted) =
        tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
    let mut outgoing = dialed.open_stream().await.unwrap();
    let mut incoming = accepted.open_stream().await.unwrap();
    incoming.write_all(b"after restore").await.unwrap();
    incoming.flush().await.unwrap();
    read_bytes(&mut outgoing, b"after restore").await;
}

#[tokio::test]
async fn verified_alias_cannot_change_the_assigned_node() {
    use relvo_crypto::ca::node_dns_name;
    use relvo_transport::tls::AssignedPeer;
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use uuid::Uuid;

    let fixture = Certificates::new();
    let alias = node_dns_name([3; 16]);
    let leaf = fixture
        .root
        .issue_node([2; 16], &[&alias], &[], SystemTime::now().into())
        .unwrap();
    let roots = fixture.root.certificate_pem();
    let server = fixture.policy.server_config(&roots, &leaf).unwrap();
    let client = fixture
        .policy
        .client_config(&roots, &fixture.client)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let connector = TlsConnector::from(Arc::new(client));
    let (left, right) = tokio::io::duplex(8192);
    let (outbound, inbound) = timeout(IO_DEADLINE, async {
        tokio::join!(
            connector.connect(alias.clone().try_into().unwrap(), left),
            acceptor.accept(right)
        )
    })
    .await
    .unwrap();
    let outbound = outbound.unwrap();
    let inbound = inbound.unwrap();
    assert_eq!(
        AssignedPeer::default()
            .verify(inbound.get_ref().1.peer_certificates())
            .unwrap(),
        Uuid::from_bytes([1; 16])
    );
    let chain = outbound.get_ref().1.peer_certificates();
    let mut target = endpoint("tls", &alias);
    target.server_name = Some(alias);
    let expected = AssignedPeer::for_endpoint(&target).unwrap();
    assert!(matches!(
        expected.verify(chain),
        Err(TransportError::Auth(_))
    ));
    let assigned = AssignedPeer::default()
        .bind(Uuid::from_bytes([2; 16]))
        .unwrap();
    assert_eq!(assigned.verify(chain).unwrap(), Uuid::from_bytes([2; 16]));
    assert!(assigned.verify(None).is_err());
    assert!(assigned.bind(Uuid::nil()).is_err());
    target.via_endpoint = Some(DNS.into());
    assert!(AssignedPeer::for_endpoint(&target).is_err());
}
