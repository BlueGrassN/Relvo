//! Normal, authenticated loopback clients; no malformed TLS or remote target.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::*;

fn fixture() -> (TlsSource, TlsConnector) {
    #[expect(deprecated, reason = "Relvo selects the ring provider")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let pair = rcgen::KeyPair::generate().expect("ephemeral key pair");
    let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("fixture parameters")
        .self_signed(&pair)
        .expect("fixture certificate");
    let mut roots = RootCertStore::empty();
    roots.add(leaf.der().clone()).expect("fixture trust root");
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("TLS protocols")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(pair.serialize_der()).into(),
        )
        .expect("fixture key-pair");
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS protocols")
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        TlsSource::Static(Arc::new(server)),
        TlsConnector::from(Arc::new(client)),
    )
}

#[tokio::test]
async fn ordinary_clients_can_complete_tls_in_a_different_order_from_tcp_accept() {
    let (tls, connector) = fixture();
    let name = ServerName::try_from("localhost").expect("fixture DNS name");
    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let addr = tcp.local_addr().expect("listener address");
    let mut listener = TlsListener::new(tcp, tls);

    // The first valid client has opened its connection and is preparing
    // its TLS session. Dropping the polled accept future must also not
    // abandon that pending connection (axum can re-poll on shutdown).
    let first = TcpStream::connect(addr).await.expect("first client TCP");
    let first_host = first.local_addr().expect("first client address");
    assert!(
        timeout(Duration::from_millis(35), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(listener.pending.len(), 1);

    let second = TcpStream::connect(addr).await.expect("second client TCP");
    let second_host = second.local_addr().expect("second client address");
    let ((mut second_server, who), second_client) = timeout(Duration::from_secs(2), async {
        tokio::join!(listener.accept(), connector.connect(name.clone(), second))
    })
    .await
    .expect("second ordinary TLS client completed while first prepares");
    assert_eq!(who, second_host);
    assert_eq!(listener.pending.len(), 1);
    let mut second_client = second_client.expect("valid TLS client");
    check_payload(&mut second_server, &mut second_client).await;

    let ((mut first_server, who), first_client) = timeout(Duration::from_secs(2), async {
        tokio::join!(listener.accept(), connector.connect(name, first))
    })
    .await
    .expect("the original staged client completes normally too");
    assert_eq!(who, first_host);
    let mut first_client = first_client.expect("valid staged TLS client");
    check_payload(&mut first_server, &mut first_client).await;
    assert_eq!(listener.pending.len(), 0);
    assert_eq!(listener.sources.0.len(), 0);
}

async fn check_payload(
    server: &mut Encrypted,
    client: &mut tokio_rustls::client::TlsStream<TcpStream>,
) {
    timeout(Duration::from_secs(2), async {
        server.write_all(b"ok").await.expect("reply over TLS");
        server.flush().await.expect("flush reply");
        let mut response = [0_u8; 2];
        client
            .read_exact(&mut response)
            .await
            .expect("read verified TLS response");
        assert_eq!(&response, b"ok");
    })
    .await
    .expect("payload round trip");
}

#[tokio::test]
async fn shutdown_cancels_a_pending_handshake_without_leaving_an_accept_task() {
    let (tls, connector) = fixture();
    let socket = TcpListener::bind("127.0.0.1:0").await.expect("loopback");
    let first = TcpStream::connect(socket.local_addr().expect("address"))
        .await
        .expect("starting TLS client");
    let mut listener = TlsListener::new(socket, tls);
    assert!(
        timeout(Duration::from_millis(35), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(listener.pending.len(), 1);
    // Axum drops the listener at the start of graceful shutdown. Its
    // in-progress TLS session should not outlive that resource boundary.
    drop(listener);
    let name = ServerName::try_from("localhost").expect("fixture DNS name");
    let result = timeout(Duration::from_secs(2), connector.connect(name, first))
        .await
        .expect("client learns promptly that the service shut down");
    assert!(result.is_err());
}

#[test]
fn canonical_quota_counts_only_pending_handshakes() {
    let mut slots = SourceCounts::default();
    let source = "192.0.2.20".parse().expect("documentation address");
    let mapped = "::ffff:192.0.2.20".parse().expect("documentation address");
    let other = "198.51.100.1".parse().expect("documentation address");
    for _ in 0..MAX_PER_SOURCE {
        assert!(slots.reserve(source));
    }
    assert!(!slots.reserve(mapped));
    assert!(slots.reserve(other));
    for _ in 0..MAX_PER_SOURCE {
        slots.release(mapped);
    }
    assert_eq!(slots.0.len(), 1);
    assert!(slots.reserve(source));
    slots.release(source);
    slots.release(other);
    assert_eq!(slots.0.len(), 0);
}

#[test]
fn admission_rejects_expired_identity_even_before_transport_deadline() {
    let started_at = Instant::now();
    let deadline = started_at + TLS_HANDSHAKE_TIMEOUT;
    assert!(within_admission_window(
        deadline,
        Some(101),
        started_at,
        100
    ));
    assert!(!within_admission_window(
        deadline,
        Some(101),
        started_at,
        101
    ));
    assert!(!within_admission_window(deadline, None, deadline, 100));
}
