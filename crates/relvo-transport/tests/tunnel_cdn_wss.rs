//! E2E-10: CDN-WSS one-way TLS + Ed25519 header token — a valid token
//! echoes and preserves half-close; expired, replayed, tampered
//! (signature byte-flipped), wrong-path-audience, and wrong-key tokens
//! are all rejected behind the disguised fallback while the acceptor
//! stays live for fresh tokens. Multi-hop/core coverage for E2E-08
//! lives in `relvo-core` tests; see `tunnel_mtls.rs` header.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use relvo_crypto::{
    ca::{RootCa, root_store},
    cdn_token,
    ed25519::{SigningKey, generate_keypair, private_key_to_pem},
};
use relvo_transport::cdn_wss::CdnWssTransportModule;
use relvo_transport::{
    BoxedSessionAcceptor, BoxedStream, ListenerConfig, TransportError, TransportFactory,
    TunnelEndpoint,
};
use rustls_pki_types::PrivateKeyDer;
use rustls_pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const DNS: &str = "tunnel.example.test";
const PATH: &str = "/a/custom/path";
const CDN_NODE: [u8; 16] = [17; 16];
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
}

impl Certificates {
    fn new() -> Self {
        let root = RootCa::generate("Loopback test CA", SystemTime::now().into()).unwrap();
        Self { root }
    }

    fn cdn(&self, signing: &SigningKey) -> CdnWssTransportModule {
        let enrolled = signing.verifying_key();
        let (chain, key) = self.cdn_identity();
        CdnWssTransportModule::new(root_store(&self.root.certificate_pem()).unwrap())
            .unwrap()
            .with_listener(chain, key, PATH, move |node| {
                (node == CDN_NODE).then_some(enrolled)
            })
            .unwrap()
    }

    fn cdn_identity(
        &self,
    ) -> (
        Vec<rustls_pki_types::CertificateDer<'static>>,
        PrivateKeyDer<'static>,
    ) {
        let server_key = generate_keypair().unwrap();
        let cert = self
            .root
            .issue_node_for_key(
                [3; 16],
                &[DNS],
                &[],
                SystemTime::now().into(),
                &server_key.verifying_key(),
            )
            .unwrap();
        let pem = private_key_to_pem(&server_key).unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap(),
        )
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

/// A dial that must succeed and echo one round-trip.
async fn assert_valid_echo(
    client: &CdnWssTransportModule,
    acceptor: &BoxedSessionAcceptor,
    target: &TunnelEndpoint,
) {
    let (dialed, accepted) =
        tokio::try_join!(client.connect(target), acceptor.accept_session()).unwrap();
    let mut outgoing = dialed.open_stream().await.unwrap();
    let mut incoming = accepted.open_stream().await.unwrap();
    incoming.write_all(b"one-way TLS").await.unwrap();
    incoming.flush().await.unwrap();
    read_bytes(&mut outgoing, b"one-way TLS").await;
    outgoing.write_all(b"client reply").await.unwrap();
    outgoing.flush().await.unwrap();
    read_bytes(&mut incoming, b"client reply").await;
}

/// A dial that must be rejected (token failure surfaces as a protocol
/// error on the client and a dead stream on the acceptor).
async fn assert_rejected(
    fixture: &Certificates,
    client: &CdnWssTransportModule,
    acceptor: &BoxedSessionAcceptor,
    target: &TunnelEndpoint,
    expect_protocol: bool,
) {
    let (dialed, accepted) = timeout(IO_DEADLINE, async {
        tokio::join!(client.connect(target), acceptor.accept_session())
    })
    .await
    .expect("token-rejected dial must settle promptly");
    if expect_protocol {
        assert!(matches!(dialed, Err(TransportError::Protocol(_))));
    } else {
        assert!(dialed.is_err());
    }
    assert!(accepted.unwrap().open_stream().await.is_err());
    verify_http(fixture, acceptor, target, false).await;
}

/// Observe the complete fallback on the same TLS listener. The ordinary
/// transport dial reports a protocol error and deliberately hides HTTP bytes.
async fn verify_http(
    fixture: &Certificates,
    acceptor: &BoxedSessionAcceptor,
    target: &TunnelEndpoint,
    success: bool,
) {
    #[expect(deprecated, reason = "test uses the workspace ring provider")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(root_store(&fixture.root.certificate_pem()).unwrap())
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let request = async {
        let tcp = TcpStream::connect(acceptor.local_addr().unwrap())
            .await
            .unwrap();
        let mut stream = connector
            .connect(rustls_pki_types::ServerName::try_from(DNS).unwrap(), tcp)
            .await
            .unwrap();
        let mut headers = format!(
            "GET {PATH} HTTP/1.1\r\nHost: logical.example.test:9443\r\n\
             Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Protocol: relvo-stream-fin-v1\r\n{}: ",
            cdn_token::HEADER_NAME
        )
        .into_bytes();
        headers.extend_from_slice(target.auth_credential.as_ref().unwrap());
        headers.extend_from_slice(b"\r\n\r\n");
        stream.write_all(&headers).await.unwrap();
        if success {
            let mut prefix = [0; 12];
            stream.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"HTTP/1.1 101");
        } else {
            let mut bytes = Vec::new();
            stream.take(4096).read_to_end(&mut bytes).await.unwrap();
            let expected = concat!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n",
                "Content-Length: 10\r\nConnection: close\r\n\r\nNot Found\n"
            );
            assert!(bytes == expected.as_bytes(), "unexpected fallback response");
        }
    };
    let serve = async {
        let session = acceptor.accept_session().await.unwrap();
        assert_eq!(session.open_stream().await.is_ok(), success);
    };
    timeout(IO_DEADLINE, async { tokio::join!(request, serve) })
        .await
        .unwrap();
}

/// Flip the first character of the base64url signature field of an
/// otherwise valid token, keeping its length and alphabet valid so the
/// rejection can only come from signature verification.
fn tamper_signature(token: &str) -> String {
    let (head, signature) = token.rsplit_once('.').unwrap();
    assert_ne!(signature, "");
    let replacement = if signature.starts_with('A') { "B" } else { "A" };
    format!("{head}.{replacement}{}", &signature[1..])
}

#[tokio::test]
async fn cdn_wss_valid_token_echoes_and_preserves_half_close() {
    let fixture = Certificates::new();
    let key = generate_keypair().unwrap();
    let server = fixture.cdn(&key);
    let client = server.clone().with_client_identity(CDN_NODE, key);
    let acceptor = server.listen(&listener("cdn_wss")).await.unwrap();
    let target = via("cdn_wss", acceptor.local_addr().unwrap(), PATH);
    let (dialed, accepted) =
        tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
    let mut outgoing = dialed.open_stream().await.unwrap();
    let mut incoming = accepted.open_stream().await.unwrap();
    outgoing.write_all(b"request").await.unwrap();
    outgoing.shutdown().await.unwrap();
    read_bytes(&mut incoming, b"request").await;
    assert_eq!(
        timeout(IO_DEADLINE, incoming.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    // Reverse direction survives the client's FIN.
    incoming.write_all(b"response").await.unwrap();
    incoming.flush().await.unwrap();
    read_bytes(&mut outgoing, b"response").await;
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
async fn cdn_wss_expired_replay_tampered_wrong_path_tokens_rejected_acceptor_live() {
    let fixture = Certificates::new();
    let key = generate_keypair().unwrap();
    let bad_key = generate_keypair().unwrap();
    let server = fixture.cdn(&key);
    let client = server.clone().with_client_identity(CDN_NODE, key.clone());
    let acceptor = server.listen(&listener("cdn_wss")).await.unwrap();
    let address = acceptor.local_addr().unwrap();
    let mut target = via("cdn_wss", address, PATH);
    // Audience = "{normalized_authority}|{path}" for the PATH listener.
    let audience = format!("logical.example.test:9443|{PATH}");
    let timestamp = now();

    // The raw HTTP observer must negotiate the same protocol successfully
    // before its rejection checks can be trusted.
    let control = cdn_token::mint(&key, CDN_NODE, timestamp, &[41; 16], &audience).unwrap();
    target.auth_credential = Some(control.into());
    verify_http(&fixture, &acceptor, &target, true).await;

    // Explicit valid token succeeds (and burns its nonce).
    let replay = cdn_token::mint(&key, CDN_NODE, timestamp, &[42; 16], &audience).unwrap();
    target.auth_credential = Some(replay.clone().into());
    assert_valid_echo(&client, &acceptor, &target).await;

    // Replay of the same token is rejected; a fresh valid dial still works.
    target.auth_credential = Some(replay.into());
    assert_rejected(&fixture, &client, &acceptor, &target, true).await;
    target.auth_credential = None;
    assert_valid_echo(&client, &acceptor, &target).await;

    // Expired token (minted 61 s ago, outside the 60 s window).
    let expired = cdn_token::mint(&key, CDN_NODE, timestamp - 61, &[45; 16], &audience).unwrap();
    target.auth_credential = Some(expired.into());
    assert_rejected(&fixture, &client, &acceptor, &target, true).await;
    target.auth_credential = None;
    assert_valid_echo(&client, &acceptor, &target).await;

    // Tampered signature: flip a byte of a valid token's signature.
    // The rejection must not burn the nonce — the pristine token with
    // the same nonce still succeeds right after.
    let pristine = cdn_token::mint(&key, CDN_NODE, timestamp, &[46; 16], &audience).unwrap();
    let tampered = tamper_signature(&pristine);
    assert_ne!(tampered, pristine);
    target.auth_credential = Some(tampered.into());
    assert_rejected(&fixture, &client, &acceptor, &target, false).await;
    target.auth_credential = Some(pristine.into());
    assert_valid_echo(&client, &acceptor, &target).await;

    // Token minted for a different path (cross-path audience replay).
    let cross_path = cdn_token::mint(
        &key,
        CDN_NODE,
        timestamp,
        &[47; 16],
        "logical.example.test:9443|/other/path",
    )
    .unwrap();
    target.auth_credential = Some(cross_path.into());
    assert_rejected(&fixture, &client, &acceptor, &target, true).await;
    target.auth_credential = None;
    assert_valid_echo(&client, &acceptor, &target).await;

    // Token signed by an unenrolled key.
    let bad = cdn_token::mint(&bad_key, CDN_NODE, timestamp, &[43; 16], &audience).unwrap();
    target.auth_credential = Some(bad.into());
    assert_rejected(&fixture, &client, &acceptor, &target, true).await;
    target.auth_credential = None;
    assert_valid_echo(&client, &acceptor, &target).await;
}
