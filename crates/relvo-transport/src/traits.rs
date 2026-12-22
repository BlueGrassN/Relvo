use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Sync + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

#[derive(Clone)]
pub struct TunnelEndpoint {
    pub scheme: String,
    pub endpoint: String,
    pub via_endpoint: Option<String>,
    pub server_name: Option<String>,
    pub pinned_spki_sha256: Option<String>,
    pub auth_credential: Option<Bytes>,
    pub pro_extensions: HashMap<String, Bytes>,
}

impl std::fmt::Debug for TunnelEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("TunnelEndpoint");
        debug
            .field("scheme", &self.scheme)
            .field("endpoint", &self.endpoint)
            .field("via_endpoint", &self.via_endpoint)
            .field("server_name", &self.server_name)
            .field("pinned_spki_sha256", &self.pinned_spki_sha256);
        if self.auth_credential.is_some() {
            debug.field("auth_credential", &"[REDACTED]");
        } else {
            debug.field("auth_credential", &"None");
        }
        debug.field("pro_extensions", &self.pro_extensions).finish()
    }
}

#[derive(Debug, Clone)]
pub struct ListenerConfig {
    pub scheme: String,
    pub listen_addr: SocketAddr,
    pub tls_server_name: Option<String>,
    pub pro_extensions: HashMap<String, Bytes>,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("operation timed out")]
    Timeout,
    #[error("unsupported transport scheme: {0}")]
    UnsupportedScheme(String),
    #[error("transport session closed")]
    Closed,
    #[error("native datagrams are unsupported")]
    Unsupported,
}

#[async_trait]
pub trait TunnelSession: Send + Sync {
    async fn open_stream(&self) -> Result<BoxedStream, TransportError>;
    fn remote_addr(&self) -> Option<SocketAddr>;

    /// Authenticated peer node identity, when this transport verified one
    /// (for example from the peer certificate or a signed node token).
    /// Transports that cannot authenticate a node identity return `None`.
    fn peer_node_id(&self) -> Option<Uuid> {
        None
    }

    fn is_multiplexed(&self) -> bool;
    async fn close(&self) -> Result<(), TransportError>;

    /// Recheck an idle authenticated session before a return handoff.
    /// An extension must opt in on both the factory and the session.
    async fn return_valid(&self) -> bool {
        false
    }

    /// Adapt one authenticated `UdpMux` leg after the RV header. The
    /// initiating side has already received the stream-ready response.
    /// On the receiving side the engine writes it after authorization.
    fn udp_mux(
        self: Arc<Self>,
        _control: BoxedStream,
        _initiator: bool,
    ) -> Result<BoxedStream, TransportError> {
        Err(TransportError::Unsupported)
    }

    /// Whether this session supports native datagrams.
    fn supports_native_datagram(&self) -> bool {
        false
    }

    /// The current maximum native datagram payload size in bytes, if available.
    fn max_datagram_size(&self) -> Option<usize> {
        None
    }

    /// Sends one native datagram. The default returns [`TransportError::Unsupported`].
    async fn send_datagram(&self, _payload: Bytes) -> Result<(), TransportError> {
        Err(TransportError::Unsupported)
    }

    /// Receives one native datagram. The default returns [`TransportError::Unsupported`].
    async fn recv_datagram(&self) -> Result<Bytes, TransportError> {
        Err(TransportError::Unsupported)
    }
}

#[async_trait]
pub trait SessionAcceptor: Send + Sync {
    async fn accept_session(&self) -> Result<Arc<dyn TunnelSession>, TransportError>;
    fn local_addr(&self) -> Result<SocketAddr, TransportError>;
}

pub type BoxedSessionAcceptor = Box<dyn SessionAcceptor>;

/// A transport may prepare a verified, published peer while the route
/// is active. Dropping the future releases its interest in that peer.
pub type PeerPreparation = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

#[async_trait]
pub trait TransportFactory: Send + Sync {
    fn scheme(&self) -> &str;
    /// Number of parked return streams to maintain per authenticated
    /// peer. Zero prevents both registration and use.
    fn return_capacity(&self) -> usize {
        0
    }

    /// Whether assigned sessions explicitly support UDP associations.
    fn supports_udp_mux(&self) -> bool {
        false
    }

    /// No traffic is sent unless the implementation explicitly opts in.
    /// Preparing a peer must not open a business stream or grant access.
    fn prepare_peer(&self, _target: TunnelEndpoint, _node: Uuid) -> Option<PeerPreparation> {
        None
    }

    /// A listener may depend on control-plane state that arrives after boot.
    /// This hint only defers binding. The factory still checks every listen.
    async fn listener_pending(&self) -> bool {
        false
    }
    async fn connect(
        &self,
        target: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError>;
    async fn listen(&self, cfg: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError>;
}
