use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use relvo_crypto::ca::{MtlsPeerPolicy, NodeCertificate, verify_control_node};
use relvo_crypto::ed25519::VerifyingKey;
use rustls::{
    ClientConfig, HandshakeKind, ServerConfig,
    client::{Resumption, danger::ServerCertVerifier},
    server::{ServerSessionMemoryCache, danger::ClientCertVerifier},
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client, server};
use uuid::Uuid;

use crate::raw::{
    self, AcceptedTransport, LogicalEndpoint, SessionStream, check_scheme, deadline, invalid,
    session,
};
use crate::{
    BoxedSessionAcceptor, ListenerConfig, TransportError, TransportFactory, TunnelEndpoint,
    TunnelSession,
};

mod carrier;
mod cdn;
use carrier::Carrier;
pub use carrier::{OuterClient, OuterServer, TlsLayer};
mod live;
mod peer;
mod stream;
pub(crate) use stream::PrivateStream;
#[cfg(target_os = "linux")]
mod queue;
pub use peer::AssignedPeer;
pub(crate) use peer::peer_node_id_from_chain;
use peer::{PeerChecks, PeerVerifier};

const SESSION_CACHE_SIZE: usize = 256;
const MAX_PEER_CONFIGS: usize = 64;

type Pin = [u8; 32];

/// One private CA/identity boundary. Clone this factory to share it with WSS.
#[derive(Clone)]
pub struct TlsTransportModule(Arc<live::Source>, bool, Option<Arc<dyn TlsLayer>>);

struct PrivateTls {
    client: PrivateClient,
    bound: Option<Enrollment>,
    // Least recently used first. Each entry owns its verifier and ticket store.
    peer_clients: Mutex<VecDeque<(PeerChecks, PrivateClient)>>,
    server: Arc<ServerConfig>,
    client_verifier: Arc<dyn ClientCertVerifier>,
}

#[derive(Clone)]
struct PrivateClient {
    config: Arc<ClientConfig>,
    server_verifier: Arc<dyn ServerCertVerifier>,
}

/// The live chain still passes through the normal private CA and CRL checks.
/// A link-specific factory additionally requires the exact enrolled key and
/// assigned identity before either side exposes a stream, including on resume.
#[derive(Clone, Copy)]
struct Enrollment {
    node: Uuid,
    key: VerifyingKey,
}

impl Enrollment {
    fn verify(self, chain: Option<&[CertificateDer<'_>]>) -> Result<(), TransportError> {
        let leaf = chain
            .and_then(|chain| chain.first())
            .ok_or_else(|| invalid("missing peer certificate"))?;
        verify_control_node(leaf.as_ref(), *self.node.as_bytes(), &self.key)
            .map_err(|_| TransportError::Auth("peer enrollment mismatch".into()))?;
        if peer_node_id_from_chain(chain) != Some(self.node) {
            return Err(TransportError::Auth(
                "peer certificate identity mismatch".into(),
            ));
        }
        Ok(())
    }
}

impl TlsTransportModule {
    /// Reject an authenticated connection unless its leaf has a unique
    /// matching node subject and DNS assignment. Both directions verify
    /// this after the handshake, including on resumed connections.
    #[must_use]
    pub fn require_assigned_peers(mut self) -> Self {
        self.1 = true;
        self
    }

    /// Create a dedicated mTLS transport restricted to a single enrollment.
    /// The restriction is local to this instance, never to the shared CA.
    pub fn new_bound(
        policy: &MtlsPeerPolicy,
        private_ca_pem: &str,
        identity: &NodeCertificate,
        node: Uuid,
        key: VerifyingKey,
    ) -> Result<Self, TransportError> {
        if node.is_nil() || key.is_weak() {
            return Err(invalid("invalid peer enrollment"));
        }
        Self::build(
            policy,
            private_ca_pem,
            identity,
            Some(Enrollment { node, key }),
        )
        .map(|c| Self(Arc::new(live::Source::Fixed(c)), false, None))
    }

    pub fn new(
        policy: &MtlsPeerPolicy,
        private_ca_pem: &str,
        identity: &NodeCertificate,
    ) -> Result<Self, TransportError> {
        Self::build(policy, private_ca_pem, identity, None)
            .map(|c| Self(Arc::new(live::Source::Fixed(c)), false, None))
    }

    fn build(
        policy: &MtlsPeerPolicy,
        private_ca_pem: &str,
        identity: &NodeCertificate,
        bound: Option<Enrollment>,
    ) -> Result<Arc<PrivateTls>, TransportError> {
        let (mut client, server_verifier) = policy
            .client_config_with_verifier(private_ca_pem, identity)
            .map_err(tls_error)?;
        client.resumption = Resumption::in_memory_sessions(SESSION_CACHE_SIZE);
        client.enable_early_data = false;

        let (mut server, client_verifier) = policy
            .server_config_with_verifier(private_ca_pem, identity)
            .map_err(tls_error)?;
        server.session_storage = ServerSessionMemoryCache::new(SESSION_CACHE_SIZE);
        server.send_tls13_tickets = 2;
        server.max_early_data_size = 0;

        Ok(Arc::new(PrivateTls {
            bound,
            client: PrivateClient {
                config: Arc::new(client),
                server_verifier,
            },
            peer_clients: Mutex::new(VecDeque::new()),
            server: Arc::new(server),
            client_verifier,
        }))
    }
}

impl PrivateTls {
    fn client(&self, checks: PeerChecks) -> PrivateClient {
        let base = &self.client;
        if checks == PeerChecks::default() {
            return base.clone();
        }
        let mut cache = self
            .peer_clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(index) = cache.iter().position(|(key, _)| *key == checks)
            && let Some((_, client)) = cache.remove(index)
        {
            cache.push_back((checks, client.clone()));
            return client;
        }

        let server_verifier: Arc<dyn ServerCertVerifier> = Arc::new(PeerVerifier {
            base: Arc::clone(&base.server_verifier),
            checks,
        });
        let mut config = (*base.config).clone();
        config.resumption = Resumption::in_memory_sessions(SESSION_CACHE_SIZE);
        config
            .dangerous()
            .set_certificate_verifier(Arc::clone(&server_verifier));
        let client = PrivateClient {
            config: Arc::new(config),
            server_verifier,
        };
        if cache.len() == MAX_PEER_CONFIGS {
            cache.pop_front();
        }
        cache.push_back((checks, client.clone()));
        client
    }
}

impl TlsTransportModule {
    pub(crate) async fn dial(
        &self,
        target: &TunnelEndpoint,
        endpoint: &LogicalEndpoint,
        expected_node: Option<Uuid>,
    ) -> Result<client::TlsStream<Carrier>, TransportError> {
        if target.auth_credential.is_some() {
            return Err(invalid("private TLS accepts certificate credentials only"));
        }
        let assignment = self
            .1
            .then(|| AssignedPeer::for_endpoint(target))
            .transpose()?;
        let name = server_name(target, endpoint)?;
        let config = self.current()?;
        let client = config.client(PeerChecks {
            expected_node,
            pin: parse_pin(target)?,
        });
        let stream = TlsConnector::from(client.config)
            .connect(
                name.clone(),
                self.outgoing(endpoint.dial(target).await?, target).await?,
            )
            .await
            .map_err(tls_error)?;
        let conn = stream.get_ref().1;
        // The original handshake authenticated key possession. On resumption,
        // reapply this connection's full verification policy to the restored chain.
        if conn.handshake_kind() == Some(HandshakeKind::Resumed) {
            reverify_server(
                client.server_verifier.as_ref(),
                conn.peer_certificates(),
                &name,
            )?;
        }
        if let Some(assignment) = assignment {
            assignment.verify(conn.peer_certificates())?;
        }
        if let Some(bound) = config.bound {
            bound.verify(conn.peer_certificates())?;
        }
        Ok(stream)
    }

    pub(crate) async fn connect_peer(
        &self,
        target: &TunnelEndpoint,
        expected_node: Option<Uuid>,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        check_scheme(self.scheme(), &target.scheme)?;
        let endpoint = LogicalEndpoint::parse(target, self.scheme())?;
        let tls = deadline(self.dial(target, &endpoint, expected_node)).await?;
        let peer = tls.get_ref().0.peer_addr()?;
        #[cfg(target_os = "linux")]
        queue::configure(tls.get_ref().0.socket(), peer.ip());
        let peer_node_id = peer_node_id_from_chain(tls.get_ref().1.peer_certificates());
        Ok(session(
            peer,
            SessionStream::Private(
                Box::new(PrivateStream {
                    io: tls.into(),
                    module: self.clone(),
                    server_name: Some(server_name(target, &endpoint)?),
                }),
                peer_node_id,
            ),
        ))
    }

    pub(crate) fn acceptor(
        &self,
        cfg: &ListenerConfig,
    ) -> Result<PrivateTlsAcceptor, TransportError> {
        Ok(PrivateTlsAcceptor {
            module: self.clone(),
            bind: cfg.listen_addr,
            expected_sni: ServerTls::expected_sni(cfg)?,
        })
    }
}

#[async_trait]
impl TransportFactory for TlsTransportModule {
    fn scheme(&self) -> &'static str {
        "tls"
    }

    async fn connect(
        &self,
        target: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        self.connect_peer(target, None).await
    }

    async fn listen(&self, cfg: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        check_scheme(self.scheme(), &cfg.scheme)?;
        raw::listen(cfg.listen_addr, self.acceptor(cfg)?).await
    }
}

pub(crate) struct PrivateTlsAcceptor {
    module: TlsTransportModule,
    bind: std::net::SocketAddr,
    expected_sni: Option<String>,
}

impl PrivateTlsAcceptor {
    pub(crate) async fn handshake(
        &self,
        tcp: TcpStream,
    ) -> Result<server::TlsStream<Carrier>, TransportError> {
        let config = self.module.current()?;
        let server = ServerTls {
            config: Arc::clone(&config.server),
            expected_sni: self.expected_sni.clone(),
        };
        let carrier = self.module.incoming(tcp, self.bind).await?;
        let stream = server.handshake(carrier).await?;
        let conn = stream.get_ref().1;
        if conn.handshake_kind() == Some(HandshakeKind::Resumed) {
            let (leaf, intermediates) = peer_chain(conn.peer_certificates())?;
            config
                .client_verifier
                .verify_client_cert(leaf, intermediates, UnixTime::now())
                .map_err(tls_error)?;
        }
        if self.module.1 {
            AssignedPeer::default().verify(conn.peer_certificates())?;
        }
        if let Some(bound) = config.bound {
            bound.verify(conn.peer_certificates())?;
        }
        Ok(stream)
    }
}

#[async_trait]
impl AcceptedTransport for PrivateTlsAcceptor {
    async fn establish(&self, tcp: TcpStream) -> Result<SessionStream, TransportError> {
        let stream = self.handshake(tcp).await?;
        #[cfg(target_os = "linux")]
        if let Ok(peer) = stream.get_ref().0.peer_addr() {
            queue::configure(stream.get_ref().0.socket(), peer.ip());
        }
        let peer_node_id = peer_node_id_from_chain(stream.get_ref().1.peer_certificates());
        Ok(SessionStream::Private(
            Box::new(PrivateStream {
                io: stream.into(),
                module: self.module.clone(),
                server_name: None,
            }),
            peer_node_id,
        ))
    }
}

pub(crate) struct ServerTls {
    config: Arc<ServerConfig>,
    expected_sni: Option<String>,
}

impl ServerTls {
    pub(crate) fn new(
        config: Arc<ServerConfig>,
        cfg: &ListenerConfig,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            config,
            expected_sni: Self::expected_sni(cfg)?,
        })
    }

    fn expected_sni(cfg: &ListenerConfig) -> Result<Option<String>, TransportError> {
        // RFC 6066 SNI carries no trailing dot: strip it from the configured
        // name so a dotted FQDN still matches a compliant ClientHello.
        cfg.tls_server_name
            .as_ref()
            .map(|name| {
                let name = name.trim_end_matches('.');
                match ServerName::try_from(name) {
                    Ok(ServerName::DnsName(_)) => Ok(name.to_owned()),
                    _ => Err(invalid("listener SNI must be a DNS name")),
                }
            })
            .transpose()
    }

    pub(crate) async fn handshake<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        tcp: T,
    ) -> Result<server::TlsStream<T>, TransportError> {
        let start = server::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
            .await
            .map_err(tls_error)?;
        if let Some(expected) = &self.expected_sni
            && !start
                .client_hello()
                .server_name()
                .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
        {
            return Err(tls_error("unexpected TLS server name"));
        }
        start
            .into_stream(Arc::clone(&self.config))
            .await
            .map_err(tls_error)
    }
}

pub(crate) fn server_name(
    target: &TunnelEndpoint,
    endpoint: &LogicalEndpoint,
) -> Result<ServerName<'static>, TransportError> {
    let name = target
        .server_name
        .as_deref()
        .unwrap_or_else(|| endpoint.host());
    ServerName::try_from(name.to_owned()).map_err(|_| invalid("invalid TLS server name"))
}

pub(crate) fn parse_pin(target: &TunnelEndpoint) -> Result<Option<Pin>, TransportError> {
    target
        .pinned_spki_sha256
        .as_deref()
        .map(|hex| {
            let mut pin = [0; 32];
            if hex.len() != 2 * pin.len() || !hex.as_bytes().iter().all(u8::is_ascii_hexdigit) {
                return Err(invalid("SPKI pin must be 64 hexadecimal digits"));
            }
            for (index, byte) in pin.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                    .map_err(|_| invalid("SPKI pin must be 64 hexadecimal digits"))?;
            }
            Ok(pin)
        })
        .transpose()
}

pub(crate) fn peer_chain<'a>(
    chain: Option<&'a [CertificateDer<'static>]>,
) -> Result<(&'a CertificateDer<'static>, &'a [CertificateDer<'static>]), TransportError> {
    chain
        .and_then(<[_]>::split_first)
        .ok_or_else(|| tls_error("missing authenticated peer certificate"))
}

pub(crate) fn reverify_server(
    verifier: &dyn ServerCertVerifier,
    chain: Option<&[CertificateDer<'static>]>,
    name: &ServerName<'_>,
) -> Result<(), TransportError> {
    let (leaf, intermediates) = peer_chain(chain)?;
    verifier
        .verify_server_cert(leaf, intermediates, name, &[], UnixTime::now())
        .map_err(tls_error)?;
    Ok(())
}

pub(crate) fn tls_error(error: impl std::fmt::Display) -> TransportError {
    TransportError::Tls(error.to_string())
}
