//! E2E-09: WSS mTLS on a custom path — valid path echoes large binary
//! and preserves half-close; wrong path, plain unauthenticated HTTP, and
//! missing/wrong client certs all fail disguised (404 fallback or TLS
//! rejection) while the acceptor stays live. Multi-hop/core coverage for
//! E2E-08 lives in `relvo-core` tests; see `tunnel_mtls.rs` header.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use relvo_crypto::{
    ca::{MtlsPeerPolicy, NodeCertificate, RootCa, root_store},
    crl::{CrlSnapshot, CrlVerifier},
    ed25519::{SigningKey, generate_keypair},
};
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use relvo_transport::{
    BoxedStream, ListenerConfig, TransportError, TransportFactory, TunnelEndpoint,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const DNS: &str = "tunnel.example.test";
const PATH: &str = "/a/custom/path";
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

    fn probe_connector(&self) -> TlsConnector {
        let config = self
            .policy
            .client_config(&self.root.certificate_pem(), &self.client)
            .unwrap();
        TlsConnector::from(Arc::new(config))
    }

    async fn http_probe(&self, addr: SocketAddr, request: &[u8]) -> String {
        let connector = self.probe_connector();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(rustls_pki_types::ServerName::try_from(DNS).unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(request).await.unwrap();
        let mut response = String::new();
        timeout(
            Duration::from_secs(3),
            tls.take(4096).read_to_string(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        response
    }
}

fn listener(scheme: &str) -> ListenerConfig {
    ListenerConfig {
        scheme: scheme.into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: Some(DNS.into()),
        pro_extensions: HashMap::new(),
    }
}

fn via(scheme: &str, address: SocketAddr, path: &str) -> TunnelEndpoint {
    TunnelEndpoint {
        scheme: scheme.into(),
        endpoint: format!("logical.example.test:9443{path}"),
        via_endpoint: Some(address.to_string()),
        server_name: Some(DNS.into()),
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    }
}

async fn read_bytes(stream: &mut BoxedStream, expected: &[u8]) {
    let mut received = vec![0; expected.len()];
    timeout(IO_DEADLINE, stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected);
}

async fn valid_echo(
    client: &WssTransportModule,
    acceptor: &relvo_transport::BoxedSessionAcceptor,
    target: &TunnelEndpoint,
) {
    let (dialed, accepted) =
        tokio::try_join!(client.connect(target), acceptor.accept_session()).unwrap();
    let mut outgoing = dialed.open_stream().await.unwrap();
    let mut incoming = accepted.open_stream().await.unwrap();
    incoming.write_all(b"authenticated").await.unwrap();
    incoming.flush().await.unwrap();
    read_bytes(&mut outgoing, b"authenticated").await;
    outgoing.write_all(b"accepted").await.unwrap();
    outgoing.flush().await.unwrap();
    read_bytes(&mut incoming, b"accepted").await;
}

#[tokio::test]
async fn wss_valid_custom_path_echoes_large_binary_and_preserves_half_close() {
    let fixture = Certificates::new();
    let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
    let client = WssTransportModule::new(fixture.private(&fixture.client), PATH).unwrap();
    let acceptor = server.listen(&listener("wss")).await.unwrap();
    let target = via("wss", acceptor.local_addr().unwrap(), PATH);
    let (dialed, accepted) =
        tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
    let mut outgoing = dialed.open_stream().await.unwrap();
    let mut incoming = accepted.open_stream().await.unwrap();
    let binary: Vec<u8> = (0..=255u8).cycle().take(100_019).collect();
    let (sent, ()) = tokio::join!(
        async {
            outgoing.write_all(&binary).await?;
            outgoing.flush().await
        },
        read_bytes(&mut incoming, &binary)
    );
    sent.unwrap();
    incoming.write_all(b"response").await.unwrap();
    incoming.flush().await.unwrap();
    read_bytes(&mut outgoing, b"response").await;
    // Half-close: client FINs its direction; the server still replies.
    outgoing.shutdown().await.unwrap();
    assert_eq!(
        timeout(IO_DEADLINE, incoming.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    incoming.write_all(b"after-eof").await.unwrap();
    incoming.flush().await.unwrap();
    read_bytes(&mut outgoing, b"after-eof").await;
    incoming.shutdown().await.unwrap();
    assert_eq!(
        timeout(IO_DEADLINE, outgoing.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn wss_wrong_path_and_plain_probes_are_disguised_and_acceptor_survives() {
    let fixture = Certificates::new();
    let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
    let client = WssTransportModule::new(fixture.private(&fixture.client), PATH).unwrap();
    let acceptor = server.listen(&listener("wss")).await.unwrap();
    let address = acceptor.local_addr().unwrap();

    // Authenticated TLS probe to a wrong path: disguised 404, no brand leak.
    let (rejected, probe) = tokio::join!(
        acceptor.accept_session(),
        fixture.http_probe(
            address,
            b"GET / HTTP/1.1\r\nHost: tunnel.example.test\r\n\r\n"
        )
    );
    assert!(rejected.unwrap().open_stream().await.is_err());
    assert_eq!(
        probe,
        concat!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n",
            "Content-Length: 10\r\nConnection: close\r\n\r\nNot Found\n"
        )
    );

    // WS dial to a wrong path fails while the acceptor stays live.
    let target = via("wss", address, "/wrong");
    let (dialed, accepted) = timeout(IO_DEADLINE, async {
        tokio::join!(client.connect(&target), acceptor.accept_session())
    })
    .await
    .expect("wrong-path dial must settle promptly");
    assert!(dialed.is_err());
    assert!(accepted.unwrap().open_stream().await.is_err());

    // Plain unauthenticated HTTP (no TLS at all) to the WSS listener: the
    // response, if any, must not leak the service identity, and no WS
    // session may result.
    let plain_probe = async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /a/custom/path HTTP/1.1\r\nHost: tunnel.example.test\r\n\r\n")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        if let Err(error) = stream.take(256).read_to_end(&mut response).await {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        response
    };
    let (response, accepted) = timeout(IO_DEADLINE, async {
        tokio::join!(plain_probe, acceptor.accept_session())
    })
    .await
    .expect("plain probe must settle promptly");
    // A TLS-only socket may close or emit a fatal TLS alert. An
    // unauthenticated cleartext request must never get HTTP content.
    assert!(matches!(
        response.as_slice(),
        [] | [21, 3, 1..=3, 0, 2, 2, _]
    ));
    if let Ok(session) = accepted {
        assert!(session.open_stream().await.is_err());
    }

    // Valid custom path still serves afterwards.
    valid_echo(&client, &acceptor, &via("wss", address, PATH)).await;
}

#[tokio::test]
async fn wss_wrong_or_missing_client_cert_rejected_acceptor_survives() {
    let fixture = Certificates::new();
    let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
    let client = WssTransportModule::new(fixture.private(&fixture.client), PATH).unwrap();
    let acceptor = server.listen(&listener("wss")).await.unwrap();
    let address = acceptor.local_addr().unwrap();
    let target = via("wss", address, PATH);

    // Client presenting a certificate from a different root.
    let other = Certificates::new();
    let other_client = WssTransportModule::new(other.private(&other.client), PATH).unwrap();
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

    // No client certificate: raw TLS handshake without client auth.
    #[expect(deprecated, reason = "test uses the workspace ring provider")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(root_store(&fixture.root.certificate_pem()).unwrap())
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let probe = async {
        let tcp = TcpStream::connect(address).await.unwrap();
        connector
            .connect(rustls_pki_types::ServerName::try_from(DNS).unwrap(), tcp)
            .await
    };
    let (probe, accepted) = timeout(IO_DEADLINE, async {
        tokio::join!(probe, acceptor.accept_session())
    })
    .await
    .expect("missing-cert probe must settle promptly");
    // As with the raw mTLS module, TLS 1.3 may let the client finish
    // before the server rejects the missing certificate; enforcement
    // lands at accept/stream creation. A certless peer must never get
    // a usable stream.
    match accepted {
        Ok(session) => assert!(matches!(
            session.open_stream().await,
            Err(TransportError::Tls(_))
        )),
        Err(_) => assert!(probe.is_err()),
    }

    valid_echo(&client, &acceptor, &target).await;
}
