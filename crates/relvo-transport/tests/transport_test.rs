use std::collections::HashMap;
use std::time::Duration;

use relvo_transport::raw::RawTransportModule;
use relvo_transport::registry::TransportRegistry;
use relvo_transport::{
    BoxedStream, ListenerConfig, TransportError, TransportFactory, TunnelEndpoint,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn listener(scheme: &str) -> ListenerConfig {
    ListenerConfig {
        scheme: scheme.into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: None,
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

async fn read_bytes(stream: &mut BoxedStream, expected: &[u8]) {
    let mut received = vec![0; expected.len()];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected);
}

#[tokio::test]
async fn raw_via_and_single_stream_preserve_half_close_and_stream_ownership() {
    let mut registry = TransportRegistry::new();
    registry.register(std::sync::Arc::new(RawTransportModule));
    let acceptor = registry.listen(&listener("raw")).await.unwrap();
    let address = acceptor.local_addr().unwrap();
    let mut target = endpoint("raw", "logical.invalid:12345");
    target.via_endpoint = Some(address.to_string());
    let (client, server) =
        tokio::try_join!(registry.connect(&target), acceptor.accept_session()).unwrap();
    assert_eq!(client.remote_addr(), Some(address));
    assert!(!client.is_multiplexed());
    assert!(!client.supports_native_datagram());

    let (first, second) = tokio::join!(client.open_stream(), client.open_stream());
    let ((Ok(mut client_stream), Err(TransportError::Closed))
    | (Err(TransportError::Closed), Ok(mut client_stream))) = (first, second)
    else {
        panic!("exactly one caller must acquire the stream");
    };
    drop(client);
    let mut server_stream = server.open_stream().await.unwrap();
    client_stream.write_all(b"one").await.unwrap();
    client_stream.shutdown().await.unwrap();
    read_bytes(&mut server_stream, b"one").await;
    assert_eq!(server_stream.read(&mut [0]).await.unwrap(), 0);
    server_stream.write_all(b"two").await.unwrap();
    read_bytes(&mut client_stream, b"two").await;
}

#[tokio::test]
async fn raw_session_close_releases_pending_and_open_streams() {
    let acceptor = RawTransportModule.listen(&listener("raw")).await.unwrap();
    let target = endpoint("raw", acceptor.local_addr().unwrap().to_string());
    for open in [false, true] {
        let (client, server) = tokio::try_join!(
            RawTransportModule.connect(&target),
            acceptor.accept_session()
        )
        .unwrap();
        let mut peer = server.open_stream().await.unwrap();
        if open {
            let mut claimed = client.open_stream().await.unwrap();
            let (read, closed) = tokio::join!(
                async {
                    tokio::time::timeout(Duration::from_secs(3), claimed.read(&mut [0]))
                        .await
                        .unwrap()
                },
                client.close()
            );
            assert_eq!(read.unwrap(), 0);
            closed.unwrap();
            assert!(claimed.write_all(b"closed").await.is_err());
        } else {
            client.close().await.unwrap();
        }
        client.close().await.unwrap();
        assert!(matches!(
            client.open_stream().await,
            Err(TransportError::Closed)
        ));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), peer.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn raw_session_concurrent_close_shares_one_result() {
    let acceptor = RawTransportModule.listen(&listener("raw")).await.unwrap();
    let target = endpoint("raw", acceptor.local_addr().unwrap().to_string());
    let (client, server) = tokio::try_join!(
        RawTransportModule.connect(&target),
        acceptor.accept_session()
    )
    .unwrap();
    drop(client);
    let mut claimed = server.open_stream().await.unwrap();
    let (first, second) = tokio::join!(server.close(), server.close());
    first.unwrap();
    second.unwrap();
    server.close().await.unwrap();
    assert!(matches!(
        server.open_stream().await,
        Err(TransportError::Closed)
    ));
    assert_eq!(claimed.read(&mut [0]).await.unwrap(), 0);
    assert!(claimed.write_all(b"closed").await.is_err());
}

#[tokio::test]
async fn registry_and_raw_validate_scheme_and_endpoint_before_dialing() {
    let registry = TransportRegistry::new();
    assert!(matches!(
        registry.connect(&endpoint("missing", "127.0.0.1:1")).await,
        Err(TransportError::UnsupportedScheme(scheme)) if scheme == "missing"
    ));
    assert!(matches!(
        RawTransportModule.listen(&listener("tls")).await,
        Err(TransportError::UnsupportedScheme(_))
    ));
    for address in [
        "127.0.0.1:0",
        "localhost",
        "host:abc",
        "user@host:123",
        "raw://host:123/wrong",
    ] {
        assert!(matches!(
            RawTransportModule.connect(&endpoint("raw", address)).await,
            Err(TransportError::InvalidEndpoint(_))
        ));
    }
}

#[tokio::test]
async fn raw_ipv6_listener_roundtrips_over_ipv6_loopback() {
    let mut cfg = listener("raw");
    cfg.listen_addr = "[::1]:0".parse().unwrap();
    let acceptor = RawTransportModule.listen(&cfg).await.unwrap();
    let target = endpoint("raw", acceptor.local_addr().unwrap().to_string());
    let (dialed, accepted) = tokio::try_join!(
        RawTransportModule.connect(&target),
        acceptor.accept_session()
    )
    .unwrap();

    for peer in [dialed.remote_addr(), accepted.remote_addr()] {
        assert_eq!(peer.unwrap().ip(), std::net::Ipv6Addr::LOCALHOST);
    }
    let mut sender = dialed.open_stream().await.unwrap();
    let mut receiver = accepted.open_stream().await.unwrap();
    sender.write_all(b"IPv6").await.unwrap();
    read_bytes(&mut receiver, b"IPv6").await;
}

mod secure {
    use super::*;
    use std::fmt::Write as _;
    use std::io::ErrorKind;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use http::{HeaderMap, HeaderValue, StatusCode, header::SEC_WEBSOCKET_PROTOCOL};
    use relvo_crypto::{
        ca::{MtlsPeerPolicy, NodeCertificate, RootCa, root_store},
        cdn_token,
        crl::{CrlSnapshot, CrlVerifier, certificate_serial_hex},
        ed25519::{SigningKey, generate_keypair, private_key_to_pem},
        pinning::spki_sha256,
    };
    use relvo_transport::cdn_wss::CdnWssTransportModule;
    use relvo_transport::raw::LISTENER_HANDSHAKE_LIMIT;
    use relvo_transport::tls::TlsTransportModule;
    use relvo_transport::wss::WssTransportModule;
    use relvo_transport::{SessionAcceptor, TunnelSession};
    use rustls_pki_types::{PrivateKeyDer, ServerName, pem::PemObject};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{sleep, timeout};
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use tokio_tungstenite::{
        WebSocketStream,
        tungstenite::{
            Error as WsError, Message,
            client::IntoClientRequest,
            handshake::server::{Request, Response},
        },
    };

    const DNS: &str = "tunnel.example.test";
    const OTHER_DNS: &str = "other.example.test";
    const PATH: &str = "/a/custom/path";
    const CDN_NODE: [u8; 16] = [17; 16];
    const FIN_PROTOCOL: &str = "relvo-stream-fin-v1";
    const INVALID_PROTOCOLS: &[&[&str]] = &[
        &[],
        &["other-stream-v1"],
        &["Relvo-stream-fin-v1"],
        &[FIN_PROTOCOL, FIN_PROTOCOL],
        &[FIN_PROTOCOL, "other-stream-v1"],
        &["relvo-stream-fin-v1, relvo-stream-fin-v1"],
        &["relvo-stream-fin-v1, other-stream-v1"],
    ];
    const IO_DEADLINE: Duration = Duration::from_secs(5);

    type WsPeer = WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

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
            let server = root
                .issue_node([2; 16], &[DNS, OTHER_DNS], &[], now)
                .unwrap();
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

        fn probe_connector(&self) -> TlsConnector {
            let config = self
                .policy
                .client_config(&self.root.certificate_pem(), &self.client)
                .unwrap();
            TlsConnector::from(Arc::new(config))
        }

        async fn http_probe(&self, addr: SocketAddr, request: &[u8]) -> String {
            let mut tls = tls_probe(&self.probe_connector(), addr).await.unwrap();
            tls.write_all(request).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(3), tls.read_to_string(&mut response))
                .await
                .unwrap()
                .unwrap();
            response
        }
    }

    fn secure_listener(scheme: &str) -> ListenerConfig {
        let mut cfg = listener(scheme);
        cfg.tls_server_name = Some(DNS.into());
        cfg
    }

    fn via(scheme: &str, address: std::net::SocketAddr, path: &str) -> TunnelEndpoint {
        let mut target = endpoint(scheme, format!("logical.example.test:9443{path}"));
        target.server_name = Some(DNS.into());
        target.via_endpoint = Some(address.to_string());
        target
    }

    fn revoked_error() -> String {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked).to_string()
    }

    fn serial(cert: &NodeCertificate) -> String {
        certificate_serial_hex(cert.certificate_der().as_ref()).unwrap()
    }

    fn pin(cert: &NodeCertificate) -> String {
        let mut encoded = String::with_capacity(64);
        for byte in spki_sha256(cert.certificate_der().as_ref()).unwrap() {
            write!(encoded, "{byte:02x}").unwrap();
        }
        encoded
    }

    #[tokio::test]
    async fn private_tls_accepts_live_signed_crl_then_rejects_revoked_client_or_server() {
        for revoke_client in [true, false] {
            let fixture = Certificates::new();
            let server = fixture.private(&fixture.server);
            let client = fixture.private(&fixture.client);
            let acceptor = server.listen(&secure_listener("tls")).await.unwrap();
            let mut target = via("tls", acceptor.local_addr().unwrap(), "");
            target.pinned_spki_sha256 = Some(pin(&fixture.server));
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
            let revoked = if revoke_client {
                &fixture.client
            } else {
                &fixture.server
            };
            fixture.publish(2, &[serial(revoked)]);
            let (dialed, accepted) =
                tokio::join!(client.connect(&target), acceptor.accept_session());
            if revoke_client {
                assert!(matches!(
                    accepted.unwrap().open_stream().await,
                    Err(TransportError::Tls(_))
                ));
            } else {
                assert!(matches!(dialed, Err(TransportError::Tls(_))));
            }
        }
    }

    #[tokio::test]
    async fn private_tls_pin_cannot_override_name_or_ca_validation() {
        let fixture = Certificates::new();
        let client = fixture.private(&fixture.client);
        let acceptor = fixture
            .private(&fixture.server)
            .listen(&listener("tls"))
            .await
            .unwrap();
        let mut target = via("tls", acceptor.local_addr().unwrap(), "");
        target.pinned_spki_sha256 = Some("+1".repeat(32));
        assert!(matches!(
            client.connect(&target).await,
            Err(TransportError::InvalidEndpoint(_))
        ));
        for (name, spki) in [
            (DNS, "00".repeat(32)),
            ("wrong.example.test", pin(&fixture.server)),
        ] {
            target.server_name = Some(name.into());
            target.pinned_spki_sha256 = Some(spki);
            let (dialed, _) = tokio::join!(client.connect(&target), acceptor.accept_session());
            assert!(matches!(dialed, Err(TransportError::Tls(_))));
        }
        target.server_name = Some(DNS.into());
        target.pinned_spki_sha256 = Some(pin(&fixture.server));
        let other = Certificates::new();
        let other_client = other.private(&other.client);
        let (dialed, _) = tokio::join!(other_client.connect(&target), acceptor.accept_session());
        assert!(matches!(dialed, Err(TransportError::Tls(_))));
    }

    #[tokio::test]
    async fn wss_fallback_keeps_acceptor_live_and_valid_path_preserves_bytes() {
        let fixture = Certificates::new();
        let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let client = WssTransportModule::new(fixture.private(&fixture.client), PATH).unwrap();
        let acceptor = server.listen(&secure_listener("wss")).await.unwrap();
        let address = acceptor.local_addr().unwrap();

        let (_, probe) = tokio::join!(
            acceptor.accept_session(),
            fixture.http_probe(
                address,
                b"GET / HTTP/1.1\r\nHost: tunnel.example.test\r\n\r\n"
            )
        );
        assert!(probe.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(!probe.to_lowercase().contains("relvo"));
        let target = via("wss", address, "/wrong");
        let (dialed, accepted) = tokio::join!(client.connect(&target), acceptor.accept_session());
        assert!(dialed.is_err());
        assert!(accepted.unwrap().open_stream().await.is_err());

        let target = via("wss", address, PATH);
        let (dialed, accepted) =
            tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
        let mut outgoing = dialed.open_stream().await.unwrap();
        let mut incoming = accepted.open_stream().await.unwrap();
        let binary: Vec<_> = (0..=255u8).cycle().take(100_019).collect();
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
        let mut eof = [0u8; 1];
        let (closed, read) = tokio::join!(dialed.close(), incoming.read(&mut eof));
        closed.unwrap();
        assert_eq!(read.unwrap(), 0);
    }

    #[tokio::test]
    async fn cdn_wss_requires_current_enrolled_signature_and_fresh_nonce_per_upgrade() {
        let fixture = Certificates::new();
        let key = generate_keypair().unwrap();
        let bad_key = generate_keypair().unwrap();
        let cdn = fixture.cdn(&key);
        let client = cdn.clone().with_client_identity(CDN_NODE, key.clone());
        let acceptor = cdn.listen(&secure_listener("cdn_wss")).await.unwrap();
        let address = acceptor.local_addr().unwrap();

        for _ in 0..2 {
            let target = via("cdn_wss", address, PATH);
            let (dialed, accepted) =
                tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
            let mut outgoing = dialed.open_stream().await.unwrap();
            let mut incoming = accepted.open_stream().await.unwrap();
            incoming.write_all(b"one-way TLS").await.unwrap();
            incoming.flush().await.unwrap();
            read_bytes(&mut outgoing, b"one-way TLS").await;
        }

        let now = now();
        // Audience = "{normalized_authority}|{path}": the tokens below are
        // presented to the PATH listener at logical.example.test:9443, so
        // only tokens minted for exactly that authority|path can pass the
        // signature check (the cross-path token must fail there).
        let audience = format!("logical.example.test:9443|{PATH}");
        let replay = cdn_token::mint(&key, CDN_NODE, now, &[42; 16], &audience).unwrap();
        let bad_tokens = [
            cdn_token::mint(&bad_key, CDN_NODE, now, &[43; 16], &audience).unwrap(),
            cdn_token::mint(&key, [99; 16], now, &[44; 16], &audience).unwrap(),
            cdn_token::mint(&key, CDN_NODE, now - 61, &[45; 16], &audience).unwrap(),
            cdn_token::mint(
                &key,
                CDN_NODE,
                now,
                &[46; 16],
                "logical.example.test:9443|/other/path",
            )
            .unwrap(),
        ];
        let mut target = via("cdn_wss", address, PATH);
        target.auth_credential = Some(replay.clone().into());
        let accepted =
            tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
        drop(accepted);
        for token in bad_tokens.into_iter().chain([replay]) {
            target.auth_credential = Some(token.into());
            let (dialed, accepted) =
                tokio::join!(client.connect(&target), acceptor.accept_session());
            assert!(matches!(dialed, Err(TransportError::Protocol(_))));
            assert!(accepted.unwrap().open_stream().await.is_err());
        }
        target.auth_credential = None;
        assert!(matches!(
            cdn.connect(&target).await,
            Err(TransportError::Auth(_))
        ));
    }

    #[tokio::test]
    async fn cdn_wss_binds_tokens_to_path_and_normalizes_trailing_dot_host() {
        let fixture = Certificates::new();
        let key = generate_keypair().unwrap();
        let cdn = fixture.cdn(&key);
        let client = cdn.clone().with_client_identity(CDN_NODE, key.clone());
        let acceptor = cdn.listen(&secure_listener("cdn_wss")).await.unwrap();
        let address = acceptor.local_addr().unwrap();

        // A trailing-dot logical host normalizes to the same authority on
        // both sides, so the internally minted token still verifies.
        let mut dotted = via("cdn_wss", address, PATH);
        dotted.endpoint = format!("logical.example.test.:9443{PATH}");
        let (dialed, accepted) =
            tokio::try_join!(client.connect(&dotted), acceptor.accept_session()).unwrap();
        let mut outgoing = dialed.open_stream().await.unwrap();
        let mut incoming = accepted.open_stream().await.unwrap();
        incoming.write_all(b"dotted host").await.unwrap();
        incoming.flush().await.unwrap();
        read_bytes(&mut outgoing, b"dotted host").await;

        // A token minted for a different path on the same host (cross-path
        // replay) is rejected by this listener even though the key and
        // node are enrolled, and its nonce is not consumed by the failure.
        let cross_path = cdn_token::mint(
            &key,
            CDN_NODE,
            now(),
            &[47; 16],
            "logical.example.test:9443|/other/path",
        )
        .unwrap();
        let mut target = via("cdn_wss", address, PATH);
        target.auth_credential = Some(cross_path.into());
        let (dialed, accepted) = tokio::join!(client.connect(&target), acceptor.accept_session());
        assert!(matches!(dialed, Err(TransportError::Protocol(_))));
        assert!(accepted.unwrap().open_stream().await.is_err());
    }

    async fn read_eof(stream: &mut BoxedStream) {
        for _ in 0..2 {
            assert_eq!(
                timeout(IO_DEADLINE, stream.read(&mut [0]))
                    .await
                    .expect("peer shutdown must produce EOF")
                    .unwrap(),
                0
            );
        }
    }

    async fn check_fin_orders(
        client: &dyn TransportFactory,
        server: &dyn TransportFactory,
        path: &str,
        response_delay: Duration,
    ) {
        let scheme = server.scheme();
        let acceptor = server.listen(&secure_listener(scheme)).await.unwrap();
        let target = via(scheme, acceptor.local_addr().unwrap(), path);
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

                sleep(response_delay).await;
                for part in [b"response".as_slice(), b" continues", b" to EOF"] {
                    last.write_all(part).await.unwrap();
                    last.flush().await.unwrap();
                    read_bytes(first, part).await;
                }
                last.shutdown().await.unwrap();
                read_eof(first).await;
            })
            .await
            .unwrap_or_else(|_| panic!("{scheme} did not half-close, client_first={client_first}"));
        }
    }

    async fn check_simultaneous_fin(client: &dyn TransportFactory, server: &dyn TransportFactory) {
        let scheme = server.scheme();
        let acceptor = server.listen(&secure_listener(scheme)).await.unwrap();
        let target = via(scheme, acceptor.local_addr().unwrap(), PATH);
        let (dialed, accepted) =
            tokio::try_join!(client.connect(&target), acceptor.accept_session()).unwrap();
        let mut outgoing = dialed.open_stream().await.unwrap();
        let mut incoming = accepted.open_stream().await.unwrap();
        outgoing.write_all(b"client bytes").await.unwrap();
        incoming.write_all(b"server bytes").await.unwrap();
        timeout(IO_DEADLINE, async {
            tokio::try_join!(outgoing.shutdown(), incoming.shutdown()).unwrap();
            read_bytes(&mut outgoing, b"server bytes").await;
            read_bytes(&mut incoming, b"client bytes").await;
            tokio::join!(read_eof(&mut outgoing), read_eof(&mut incoming));
        })
        .await
        .expect("both FINs must complete without a concurrent application reader");
    }

    #[tokio::test]
    async fn wss_fin_preserves_delayed_reverse_stream_in_both_orders() {
        let fixture = Certificates::new();
        let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let client = WssTransportModule::new(fixture.private(&fixture.client), PATH).unwrap();
        // Exceed the baseline full-close deadline while the reverse direction remains open.
        check_fin_orders(&client, &server, PATH, Duration::from_millis(1_200)).await;
    }

    #[tokio::test]
    async fn wss_fin_handles_simultaneous_shutdown() {
        let fixture = Certificates::new();
        let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let client = WssTransportModule::new(fixture.private(&fixture.client), PATH).unwrap();
        check_simultaneous_fin(&client, &server).await;
    }

    #[tokio::test]
    async fn cdn_wss_fin_preserves_delayed_reverse_stream_in_both_orders() {
        let fixture = Certificates::new();
        let key = generate_keypair().unwrap();
        let server = fixture.cdn(&key);
        let client = server.clone().with_client_identity(CDN_NODE, key);
        check_fin_orders(&client, &server, PATH, Duration::from_millis(1_200)).await;
    }

    #[tokio::test]
    async fn cdn_wss_fin_handles_simultaneous_shutdown() {
        let fixture = Certificates::new();
        let key = generate_keypair().unwrap();
        let server = fixture.cdn(&key);
        let client = server.clone().with_client_identity(CDN_NODE, key);
        check_simultaneous_fin(&client, &server).await;
    }

    #[tokio::test]
    async fn private_tls_preserves_native_half_close_in_both_orders() {
        let fixture = Certificates::new();
        let server = fixture.private(&fixture.server);
        let client = fixture.private(&fixture.client);
        check_fin_orders(&client, &server, "", Duration::ZERO).await;
    }

    #[tokio::test]
    async fn raw_to_wss_copy_bidirectional_preserves_delayed_reply_after_eof() {
        let fixture = Certificates::new();
        let wss_server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let wss_client = WssTransportModule::new(fixture.private(&fixture.client), PATH).unwrap();
        let raw = RawTransportModule.listen(&listener("raw")).await.unwrap();
        let wss = wss_server.listen(&secure_listener("wss")).await.unwrap();
        let raw_target = endpoint("raw", raw.local_addr().unwrap().to_string());
        let wss_target = via("wss", wss.local_addr().unwrap(), PATH);
        let (raw_client, raw_relay, wss_relay, wss_server) = tokio::try_join!(
            RawTransportModule.connect(&raw_target),
            raw.accept_session(),
            wss_client.connect(&wss_target),
            wss.accept_session(),
        )
        .unwrap();
        let mut client = raw_client.open_stream().await.unwrap();
        let mut relay_in = raw_relay.open_stream().await.unwrap();
        let mut relay_out = wss_relay.open_stream().await.unwrap();
        let mut server = wss_server.open_stream().await.unwrap();
        let request = b"raw request";
        let reply = b"WSS response";
        let exchange = async {
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            read_bytes(&mut server, request).await;
            read_eof(&mut server).await;
            sleep(Duration::from_millis(30)).await;
            server.write_all(reply).await.unwrap();
            server.shutdown().await.unwrap();
            read_bytes(&mut client, reply).await;
            read_eof(&mut client).await;
        };
        let (copied, ()) = timeout(IO_DEADLINE, async {
            tokio::join!(
                tokio::io::copy_bidirectional(&mut relay_in, &mut relay_out),
                exchange
            )
        })
        .await
        .expect("relay did not finish after both peers sent FIN");
        assert_eq!(copied.unwrap(), (request.len() as u64, reply.len() as u64));
    }

    #[tokio::test]
    async fn resumed_private_server_rechecks_client_against_a_new_signed_crl() {
        let fixture = Certificates::new();
        let server = fixture.private(&fixture.server);
        let acceptor = server.listen(&secure_listener("tls")).await.unwrap();
        let address = acceptor.local_addr().unwrap();
        let mut config = fixture
            .policy
            .client_config(&fixture.root.certificate_pem(), &fixture.client)
            .unwrap();
        config.resumption = rustls::client::Resumption::in_memory_sessions(4);
        let connector = TlsConnector::from(Arc::new(config));

        for expected in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
            let (client, accepted) =
                tokio::try_join!(tls_probe(&connector, address), acceptor.accept_session())
                    .unwrap();
            assert_eq!(client.get_ref().1.handshake_kind(), Some(expected));
            let mut client = client;
            let mut stream = accepted.open_stream().await.unwrap();
            stream.write_all(b"ticket").await.unwrap();
            stream.flush().await.unwrap();
            let mut greeting = [0; 6];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"ticket");
        }

        fixture.publish(2, &[serial(&fixture.client)]);
        let (client, accepted) =
            tokio::join!(tls_probe(&connector, address), acceptor.accept_session());
        assert_eq!(
            client.unwrap().get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
        assert!(matches!(
            accepted.unwrap().open_stream().await,
            Err(TransportError::Tls(err)) if err == revoked_error()
        ));
    }

    #[tokio::test]
    async fn resumed_private_client_rechecks_server_against_a_new_signed_crl() {
        let fixture = Certificates::new();
        let client = fixture.private(&fixture.client);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut target = via("tls", listener.local_addr().unwrap(), "");
        target.pinned_spki_sha256 = Some(pin(&fixture.server));

        let mut config = fixture
            .policy
            .server_config(&fixture.root.certificate_pem(), &fixture.server)
            .unwrap();
        config.session_storage = rustls::server::ServerSessionMemoryCache::new(4);
        config.send_tls13_tickets = 2;
        let server = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let accept_probe = || async {
            let (tcp, _) = listener.accept().await.unwrap();
            server.accept(tcp).await.unwrap()
        };

        for expected in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
            let (client, mut peer) = tokio::join!(client.connect(&target), accept_probe());
            assert_eq!(peer.get_ref().1.handshake_kind(), Some(expected));
            let mut stream = client.unwrap().open_stream().await.unwrap();
            peer.write_all(b"ticket").await.unwrap();
            peer.flush().await.unwrap();
            read_bytes(&mut stream, b"ticket").await;
        }

        fixture.publish(2, &[serial(&fixture.server)]);
        let (dialed, peer) = tokio::join!(client.connect(&target), accept_probe());
        assert_eq!(
            peer.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
        assert!(matches!(dialed, Err(TransportError::Tls(err)) if err == revoked_error()));
    }

    async fn tls_probe(
        connector: &TlsConnector,
        address: std::net::SocketAddr,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TransportError> {
        tls_probe_for(connector, address, DNS).await
    }

    fn cdn_probe_acceptor(fixture: &Certificates) -> TlsAcceptor {
        let (chain, cert_key) = fixture.cdn_identity();
        #[expect(deprecated, reason = "test uses the workspace ring provider")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let configure = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, cert_key)
            .unwrap();
        TlsAcceptor::from(Arc::new(configure))
    }

    fn append_protocols(headers: &mut HeaderMap, protocols: &[&'static str]) {
        for &protocol in protocols {
            headers.append(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(protocol));
        }
    }

    fn assert_fin_protocol(headers: &HeaderMap) {
        let mut protocols = headers.get_all(SEC_WEBSOCKET_PROTOCOL).iter();
        assert_eq!(
            protocols.next(),
            Some(&HeaderValue::from_static(FIN_PROTOCOL))
        );
        assert_eq!(protocols.next(), None);
    }

    fn ws_request(protocols: &[&'static str]) -> Request {
        let mut request = format!("wss://{DNS}{PATH}").into_client_request().unwrap();
        append_protocols(request.headers_mut(), protocols);
        request
    }

    async fn check_invalid_offers(
        acceptor: &dyn SessionAcceptor,
        connector: &TlsConnector,
        token: Option<&str>,
    ) {
        let address = acceptor.local_addr().unwrap();
        for protocols in INVALID_PROTOCOLS
            .iter()
            .copied()
            .chain([&[FIN_PROTOCOL][..]])
        {
            let mut request = ws_request(protocols);
            if let Some(token) = token {
                request
                    .headers_mut()
                    .insert(cdn_token::HEADER_NAME, token.parse().unwrap());
            }
            let probe = async {
                let tls = tls_probe(connector, address).await.unwrap();
                tokio_tungstenite::client_async(request, tls).await
            };
            let (accepted, upgraded) = timeout(IO_DEADLINE, async {
                tokio::join!(acceptor.accept_session(), probe)
            })
            .await
            .unwrap();
            if protocols == [FIN_PROTOCOL] {
                assert!(accepted.is_ok(), "the valid upgrade must still succeed");
                assert_fin_protocol(upgraded.unwrap().1.headers());
            } else {
                assert!(
                    matches!(
                        accepted.unwrap().open_stream().await,
                        Err(TransportError::Protocol(_))
                    ),
                    "offered {protocols:?}"
                );
                assert!(
                    matches!(upgraded, Err(WsError::Http(response)) if response.status() == StatusCode::NOT_FOUND),
                    "offered {protocols:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn wss_rejects_missing_wrong_or_ambiguous_protocol_offers() {
        let fixture = Certificates::new();
        let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let acceptor = server.listen(&secure_listener("wss")).await.unwrap();
        check_invalid_offers(acceptor.as_ref(), &fixture.probe_connector(), None).await;
    }

    #[tokio::test]
    async fn cdn_wss_rejects_invalid_offers_without_consuming_a_valid_token() {
        let fixture = Certificates::new();
        let key = generate_keypair().unwrap();
        let origin = fixture.cdn(&key);
        let acceptor = origin.listen(&secure_listener("cdn_wss")).await.unwrap();
        // The final valid offer can only succeed if the earlier offers skipped nonce validation.
        // ws_request sends Host = DNS (no port) at PATH, so the valid token
        // must be minted for "{DNS}|{PATH}".
        let token =
            cdn_token::mint(&key, CDN_NODE, now(), &[33; 16], &format!("{DNS}|{PATH}")).unwrap();
        check_invalid_offers(acceptor.as_ref(), &fixture.probe_connector(), Some(&token)).await;
    }

    async fn next_tls_byte(tls: &mut tokio_rustls::server::TlsStream<TcpStream>) -> Option<u8> {
        match tls.read_u8().await {
            Ok(byte) => Some(byte),
            // A rejected upgrade may drop TLS without sending close_notify.
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => None,
            Err(error) => panic!("reading TLS application bytes: {error}"),
        }
    }

    async fn check_rejected_upgrade(mut tls: tokio_rustls::server::TlsStream<TcpStream>) {
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

        let Some(first) = next_tls_byte(&mut tls).await else {
            return;
        };
        assert_eq!(first, 0x88, "expected only a final WebSocket Close frame");
        let masked_len = tls.read_u8().await.unwrap();
        assert!(
            (0x80..=0xfd).contains(&masked_len),
            "client Close must be masked and at most 125 bytes"
        );
        let mut mask = [0; 4];
        tls.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0; (masked_len & 0x7f) as usize];
        tls.read_exact(&mut payload).await.unwrap();
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
        match payload.as_slice() {
            [] => {}
            [high, low, reason @ ..] => {
                assert!(CloseCode::from(u16::from_be_bytes([*high, *low])).is_allowed());
                std::str::from_utf8(reason).expect("invalid Close reason");
            }
            [_] => panic!("incomplete Close status code"),
        }

        // Complete the handshake if the client is waiting for our reply.
        let reply = async {
            tls.write_all(&[0x88, 0]).await?;
            tls.shutdown().await
        };
        if let Err(error) = reply.await {
            assert!(
                matches!(
                    error.kind(),
                    ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                ),
                "replying to Close: {error}"
            );
        }
        assert_eq!(next_tls_byte(&mut tls).await, None, "bytes after Close");
    }

    async fn check_invalid_selections(client: &dyn TransportFactory, accept_tls: &TlsAcceptor) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = via(client.scheme(), listener.local_addr().unwrap(), PATH);
        for &protocols in INVALID_PROTOCOLS {
            let server = async {
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = accept_tls.accept(tcp).await.unwrap();
                let peer = tokio_tungstenite::accept_hdr_async(
                    tls,
                    |request: &Request, mut response: Response| {
                        assert_fin_protocol(request.headers());
                        append_protocols(response.headers_mut(), protocols);
                        Ok(response)
                    },
                )
                .await
                .unwrap();
                check_rejected_upgrade(peer.into_inner()).await;
            };
            let dial = async {
                let connected = client.connect(&target).await;
                assert!(
                    matches!(connected, Err(TransportError::Protocol(_))),
                    "{} accepted selection {protocols:?}",
                    client.scheme()
                );
            };
            timeout(IO_DEADLINE, async { tokio::join!(dial, server) })
                .await
                .expect("rejected WebSocket upgrade did not finish");
        }
    }

    #[tokio::test]
    async fn wss_and_cdn_wss_reject_missing_wrong_or_ambiguous_protocol_selections() {
        let fixture = Certificates::new();
        let mtls = TlsAcceptor::from(Arc::new(
            fixture
                .policy
                .server_config(&fixture.root.certificate_pem(), &fixture.server)
                .unwrap(),
        ));
        let wss = WssTransportModule::new(fixture.private(&fixture.client), PATH).unwrap();
        check_invalid_selections(&wss, &mtls).await;

        let key = generate_keypair().unwrap();
        let cdn = CdnWssTransportModule::new(root_store(&fixture.root.certificate_pem()).unwrap())
            .unwrap()
            .with_client_identity(CDN_NODE, key);
        check_invalid_selections(&cdn, &cdn_probe_acceptor(&fixture)).await;
    }

    #[tokio::test]
    async fn cdn_resume_keeps_logical_host_and_authenticates_each_upgrade() {
        let fixture = Certificates::new();
        let address = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = via("cdn_wss", address.local_addr().unwrap(), PATH);
        let accept_tls = cdn_probe_acceptor(&fixture);
        let key = generate_keypair().unwrap();
        let verify = key.verifying_key();
        let nonces = relvo_crypto::ed25519::NonceCache::new(8);
        let mut seen = Vec::new();
        let client =
            CdnWssTransportModule::new(root_store(&fixture.root.certificate_pem()).unwrap())
                .unwrap()
                .with_client_identity(CDN_NODE, key);
        for expected in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
            let server = async {
                let (tcp, _) = address.accept().await.unwrap();
                let tls = accept_tls.accept(tcp).await.unwrap();
                let connection = tls.get_ref().1;
                assert_eq!(connection.handshake_kind(), Some(expected));
                assert_eq!(connection.server_name(), Some(DNS));
                assert!(connection.peer_certificates().is_none());
                tokio_tungstenite::accept_hdr_async(
                    tls,
                    |request: &Request, mut response: Response| {
                        assert_fin_protocol(request.headers());
                        assert_eq!(request.headers()["host"], "logical.example.test:9443");
                        assert_eq!(request.uri().path(), PATH);
                        let token = request.headers()[cdn_token::HEADER_NAME].to_str().unwrap();
                        let node = cdn_token::verify(
                            token,
                            now(),
                            &format!("logical.example.test:9443|{PATH}"),
                            &nonces,
                            |_| Some(verify),
                        )
                        .unwrap();
                        assert_eq!(node, CDN_NODE);
                        seen.push(token.to_owned());
                        append_protocols(response.headers_mut(), &[FIN_PROTOCOL]);
                        Ok(response)
                    },
                )
                .await
                .unwrap()
            };
            let (connected, mut server) = tokio::join!(client.connect(&target), server);
            let mut stream = connected.unwrap().open_stream().await.unwrap();
            SinkExt::send(
                &mut server,
                tokio_tungstenite::tungstenite::Message::Binary(b"ticket".as_slice().into()),
            )
            .await
            .unwrap();
            read_bytes(&mut stream, b"ticket").await;
        }
        assert_ne!(seen[0], seen[1]);
    }

    async fn wss_probe(
        fixture: &Certificates,
        acceptor: &dyn SessionAcceptor,
    ) -> (Arc<dyn TunnelSession>, WsPeer) {
        let probe = async {
            let tls = tls_probe(&fixture.probe_connector(), acceptor.local_addr().unwrap())
                .await
                .unwrap();
            let (peer, response) =
                tokio_tungstenite::client_async(ws_request(&[FIN_PROTOCOL]), tls)
                    .await
                    .unwrap();
            assert_fin_protocol(response.headers());
            peer
        };
        let (accepted, peer) = timeout(IO_DEADLINE, async {
            tokio::join!(acceptor.accept_session(), probe)
        })
        .await
        .unwrap();
        (accepted.unwrap(), peer)
    }

    #[tokio::test]
    async fn wss_sends_one_empty_binary_fin_then_automatically_closes_after_both_fins() {
        let fixture = Certificates::new();
        let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let acceptor = server.listen(&secure_listener("wss")).await.unwrap();
        let (accepted, mut peer) = wss_probe(&fixture, acceptor.as_ref()).await;
        let mut stream = accepted.open_stream().await.unwrap();
        timeout(IO_DEADLINE, async {
            assert_eq!(stream.write(&[]).await.unwrap(), 0);
            let payload = b"data before FIN";
            stream.write_all(payload).await.unwrap();
            stream.shutdown().await.unwrap();
            stream.shutdown().await.unwrap();
            assert!(stream.write_all(b"data after FIN").await.is_err());
            let mut received = Vec::new();
            loop {
                let Some(Ok(Message::Binary(bytes))) = peer.next().await else {
                    panic!("expected Binary data or FIN");
                };
                if bytes.is_empty() {
                    break;
                }
                assert!(received.len() + bytes.len() <= payload.len());
                received.extend_from_slice(&bytes);
            }
            assert_eq!(received, payload);

            peer.send(Message::Binary(b"reverse bytes".as_slice().into()))
                .await
                .unwrap();
            peer.send(Message::Binary(Bytes::new())).await.unwrap();
            let finish_peer = async {
                assert!(matches!(peer.next().await, Some(Ok(Message::Close(_)))));
                peer.flush().await.unwrap();
                assert_eq!(peer.into_inner().read(&mut [0]).await.unwrap(), 0);
            };
            let finish_stream = async {
                read_bytes(&mut stream, b"reverse bytes").await;
                read_eof(&mut stream).await;
            };
            tokio::join!(finish_peer, finish_stream);
        })
        .await
        .expect("both FINs must lead to a WebSocket Close and TLS shutdown");
    }

    #[tokio::test]
    async fn wss_reports_truncation_on_close_or_tls_eof_before_peer_fin() {
        let fixture = Certificates::new();
        let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let acceptor = server.listen(&secure_listener("wss")).await.unwrap();
        for send_close in [true, false] {
            let (accepted, mut peer) = wss_probe(&fixture, acceptor.as_ref()).await;
            let mut stream = accepted.open_stream().await.unwrap();
            peer.send(Message::Binary(b"partial".as_slice().into()))
                .await
                .unwrap();
            read_bytes(&mut stream, b"partial").await;
            if send_close {
                peer.send(Message::Close(None)).await.unwrap();
            } else {
                peer.get_mut().shutdown().await.unwrap();
            }
            let read = timeout(IO_DEADLINE, stream.read(&mut [0])).await.unwrap();
            assert!(
                matches!(read, Err(error) if matches!(error.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::InvalidData)),
                "termination before FIN must be an error, send_close={send_close}"
            );
        }
    }

    #[tokio::test]
    async fn wss_handles_ping_after_read_eof_then_reports_duplicate_fin_or_data() {
        let fixture = Certificates::new();
        let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let acceptor = server.listen(&secure_listener("wss")).await.unwrap();
        for extra in [b"".as_slice(), b"data after peer FIN"] {
            let (accepted, mut peer) = wss_probe(&fixture, acceptor.as_ref()).await;
            let mut stream = accepted.open_stream().await.unwrap();
            peer.send(Message::Binary(Bytes::new())).await.unwrap();
            read_eof(&mut stream).await;

            peer.send(Message::Ping(b"after FIN".as_slice().into()))
                .await
                .unwrap();
            let pong = timeout(IO_DEADLINE, peer.next())
                .await
                .expect("control handling must continue without an application read");
            assert!(
                matches!(pong, Some(Ok(Message::Pong(bytes))) if bytes.as_ref() == b"after FIN")
            );
            peer.send(Message::Binary(extra.into())).await.unwrap();

            let error = timeout(IO_DEADLINE, async {
                loop {
                    if let Err(error) = stream.flush().await {
                        break error;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("invalid input after peer FIN must fail the remaining direction");
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(
                stream.write(b"reply").await.unwrap_err().kind(),
                error.kind()
            );
        }
    }

    #[tokio::test]
    async fn wss_rejects_nonbinary_payloads_and_bounds_message_size() {
        let fixture = Certificates::new();
        let server = WssTransportModule::new(fixture.private(&fixture.server), PATH).unwrap();
        let acceptor = server.listen(&secure_listener("wss")).await.unwrap();
        let (accepted, mut peer) = wss_probe(&fixture, acceptor.as_ref()).await;
        let mut stream = accepted.open_stream().await.unwrap();
        peer.send(Message::Text("not stream bytes".into()))
            .await
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut [0]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            stream.write(b"late").await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        drop((stream, peer));

        let (accepted, mut peer) = wss_probe(&fixture, acceptor.as_ref()).await;
        let mut stream = accepted.open_stream().await.unwrap();
        peer.send(Message::Binary(vec![0; 65_537].into()))
            .await
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut [0]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    type OpenTask = tokio::task::JoinHandle<Result<BoxedStream, TransportError>>;

    async fn stalled_handshake(
        acceptor: &Arc<dyn SessionAcceptor>,
        config: &Arc<rustls::ClientConfig>,
    ) -> (OpenTask, TcpStream, rustls::ClientConnection) {
        let mut tcp = TcpStream::connect(acceptor.local_addr().unwrap())
            .await
            .unwrap();
        let mut tls =
            rustls::ClientConnection::new(Arc::clone(config), ServerName::try_from(DNS).unwrap())
                .unwrap();
        let mut hello = Vec::new();
        tls.write_tls(&mut hello).unwrap();
        tcp.write_all(&hello).await.unwrap();
        // Accept returns as soon as TCP is accepted; the handshake runs in a
        // semaphore-bounded background task owned by the returned session.
        let session = acceptor.accept_session().await.unwrap();
        let task = tokio::spawn(async move { session.open_stream().await });
        assert_eq!(
            tcp.peek(&mut [0]).await.unwrap(),
            1,
            "server must send its first flight before a slot is counted as occupied"
        );
        (task, tcp, tls)
    }

    async fn finish_handshake(tcp: &mut TcpStream, tls: &mut rustls::ClientConnection) {
        let mut buffer = [0; 4096];
        while tls.is_handshaking() {
            let read = tcp.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0, "server closed during the handshake");
            let mut incoming = &buffer[..read];
            while !incoming.is_empty() {
                assert_ne!(tls.read_tls(&mut incoming).unwrap(), 0);
                tls.process_new_packets().unwrap();
            }
            let mut outgoing = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut outgoing).unwrap();
            }
            tcp.write_all(&outgoing).await.unwrap();
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum HandshakeExit {
        Success,
        Error,
        Cancellation,
        Timeout,
    }

    #[tokio::test]
    async fn handshake_admission_is_bounded_and_releases_slots_on_every_exit() {
        use HandshakeExit::{Cancellation, Error, Success, Timeout};
        use tokio::time::{Instant, sleep, timeout, timeout_at};

        const SETUP: Duration = Duration::from_secs(3);
        const PROMPT: Duration = Duration::from_secs(1);

        let fixture = Certificates::new();
        let server = fixture.private(&fixture.server);
        let config = Arc::new(
            fixture
                .policy
                .client_config(&fixture.root.certificate_pem(), &fixture.client)
                .unwrap(),
        );
        let connector = TlsConnector::from(Arc::clone(&config));

        for exit in [Success, Error, Cancellation, Timeout] {
            let acceptor: Arc<dyn SessionAcceptor> =
                Arc::from(server.listen(&secure_listener("tls")).await.unwrap());
            let address = acceptor.local_addr().unwrap();
            let (exiting, mut peer, mut tls) =
                timeout(SETUP, stalled_handshake(&acceptor, &config))
                    .await
                    .expect("first handshake did not occupy a slot");
            let timeout_deadline = Instant::now() + Duration::from_secs(11);
            if matches!(exit, Timeout) {
                // Give only the selected accept a head start on its 10s handshake timer.
                sleep(Duration::from_secs(3)).await;
            }

            let stalled = timeout(SETUP, async {
                let mut stalled = Vec::with_capacity(LISTENER_HANDSHAKE_LIMIT - 1);
                for _ in 1..LISTENER_HANDSHAKE_LIMIT {
                    let (task, tcp, _) = stalled_handshake(&acceptor, &config).await;
                    stalled.push((task, tcp));
                }
                stalled
            })
            .await
            .expect("other handshakes did not fill the listener");

            let queued = async {
                tokio::try_join!(acceptor.accept_session(), tls_probe(&connector, address))
            };
            tokio::pin!(queued);
            assert!(
                timeout(Duration::from_millis(250), &mut queued)
                    .await
                    .is_err(),
                "healthy handshake must wait for a slot in the {exit:?} case"
            );
            assert!(!exiting.is_finished(), "{exit:?} accept finished too early");

            let release = async {
                match exit {
                    Success => finish_handshake(&mut peer, &mut tls).await,
                    Error => peer.shutdown().await.unwrap(),
                    Cancellation => exiting.abort(),
                    Timeout => {}
                }
                exiting.await
            };
            let exit_deadline = if matches!(exit, Timeout) {
                timeout_deadline
            } else {
                Instant::now() + PROMPT
            };
            let result = timeout_at(exit_deadline, release)
                .await
                .unwrap_or_else(|_| panic!("{exit:?} accept did not exit in time"));
            assert!(
                match (exit, &result) {
                    (Success, Ok(Ok(_)))
                    | (Error, Ok(Err(TransportError::Tls(_))))
                    | (Timeout, Ok(Err(TransportError::Timeout))) => true,
                    (Cancellation, Err(err)) => err.is_cancelled(),
                    _ => false,
                },
                "accept did not exit as expected for {exit:?}"
            );

            timeout(PROMPT, queued)
                .await
                .unwrap_or_else(|_| panic!("{exit:?} did not promptly release a slot"))
                .unwrap();
            assert!(
                stalled.iter().all(|(task, _)| !task.is_finished()),
                "another stalled accept exited in the {exit:?} case"
            );
            // Keep the successful session and its peer alive through the queued handshake.
            drop((result, peer));
            for (task, _) in stalled {
                task.abort();
            }
        }
    }

    #[tokio::test]
    async fn listener_sni_rejects_full_and_resumed_dials_before_client_handshake_finishes() {
        let fixture = Certificates::new();
        let server = fixture.private(&fixture.server);
        let strict = server.listen(&secure_listener("tls")).await.unwrap();
        let permissive = server.listen(&listener("tls")).await.unwrap();
        let mut config = fixture
            .policy
            .client_config(&fixture.root.certificate_pem(), &fixture.client)
            .unwrap();
        config.resumption = rustls::client::Resumption::in_memory_sessions(4);
        let connector = TlsConnector::from(Arc::new(config));

        let strict_address = strict.local_addr().unwrap();
        for expected in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
            let address = permissive.local_addr().unwrap();
            let (mut peer, accepted) = tokio::try_join!(
                tls_probe_for(&connector, address, OTHER_DNS),
                permissive.accept_session(),
            )
            .unwrap();
            assert_eq!(peer.get_ref().1.handshake_kind(), Some(expected));
            let mut stream = accepted.open_stream().await.unwrap();
            stream.write_all(b"x").await.unwrap();
            stream.flush().await.unwrap();
            peer.read_exact(&mut [0]).await.unwrap();
        }

        // The unrestricted listener above uses the same TLS config and ticket
        // store. Only the listener SNI policy can reject this resumed dial.
        let fresh = TlsConnector::from(Arc::new(
            fixture
                .policy
                .client_config(&fixture.root.certificate_pem(), &fixture.client)
                .unwrap(),
        ));
        for client in [&connector, &fresh] {
            let (dialed, accepted) = tokio::join!(
                tls_probe_for(client, strict_address, OTHER_DNS),
                strict.accept_session(),
            );
            assert!(matches!(
                accepted.unwrap().open_stream().await,
                Err(TransportError::Tls(err)) if err == "unexpected TLS server name"
            ));
            assert!(
                dialed.is_err(),
                "SNI must be rejected before completing TLS"
            );
        }

        tokio::try_join!(
            tls_probe(&connector, strict_address),
            strict.accept_session()
        )
        .unwrap();
    }

    async fn tls_probe_for(
        connector: &TlsConnector,
        address: std::net::SocketAddr,
        dns: &'static str,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TransportError> {
        let tcp = TcpStream::connect(address).await?;
        Ok(connector
            .connect(ServerName::try_from(dns).unwrap(), tcp)
            .await?)
    }
}
