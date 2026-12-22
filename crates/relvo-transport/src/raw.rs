use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use socket2::SockRef;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::{
    AsyncStream, BoxedSessionAcceptor, BoxedStream, ListenerConfig, SessionAcceptor,
    TransportError, TransportFactory, TunnelEndpoint, TunnelSession, wss::WebSocketBytes,
};

mod address;
mod shared;
pub(crate) use address::{LogicalEndpoint, parse_via};

type StreamIo = dyn AsyncStream;
pub(crate) enum SessionStream {
    Plain(BoxedStream, Option<Uuid>),
    Private(Box<crate::tls::PrivateStream>, Option<Uuid>),
    WebSocket(WebSocketBytes, Option<Uuid>),
}

impl SessionStream {
    fn io(&mut self) -> &mut StreamIo {
        match self {
            Self::Plain(stream, _) => stream.as_mut(),
            Self::Private(stream, _) => &mut stream.io,
            Self::WebSocket(stream, _) => stream,
        }
    }

    fn peer_node_id(&self) -> Option<Uuid> {
        match self {
            Self::Plain(_, node) | Self::Private(_, node) | Self::WebSocket(_, node) => *node,
        }
    }
}

/// Maximum number of TCP connections concurrently admitted per tunnel listener.
pub const LISTENER_HANDSHAKE_LIMIT: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Match the backlog used by `relvo-core`'s socket2 listener.
const LISTEN_BACKLOG: u32 = 1024;

/// Plain TCP. Each connection carries one byte stream.
#[derive(Debug, Default, Clone)]
pub struct RawTransportModule;

#[async_trait]
impl TransportFactory for RawTransportModule {
    fn scheme(&self) -> &'static str {
        "raw"
    }

    async fn connect(
        &self,
        target: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        check_scheme(self.scheme(), &target.scheme)?;
        if target.server_name.is_some()
            || target.pinned_spki_sha256.is_some()
            || target.auth_credential.is_some()
        {
            return Err(invalid("raw transport cannot authenticate a peer"));
        }
        let endpoint = LogicalEndpoint::parse(target, self.scheme())?;
        let tcp = deadline(endpoint.dial(target)).await?;
        let peer = tcp.peer_addr()?;
        Ok(session(peer, SessionStream::Plain(Box::new(tcp), None)))
    }

    async fn listen(&self, cfg: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        check_scheme(self.scheme(), &cfg.scheme)?;
        if cfg.tls_server_name.is_some() {
            return Err(invalid("raw transport cannot validate a TLS server name"));
        }
        listen(cfg.listen_addr, Self).await
    }
}

#[async_trait]
impl AcceptedTransport for RawTransportModule {
    async fn establish(&self, tcp: TcpStream) -> Result<SessionStream, TransportError> {
        Ok(SessionStream::Plain(Box::new(tcp), None))
    }
}

pub(crate) fn invalid(reason: &str) -> TransportError {
    TransportError::InvalidEndpoint(reason.into())
}

pub(crate) fn check_scheme(expected: &str, actual: &str) -> Result<(), TransportError> {
    if expected != actual {
        return Err(TransportError::UnsupportedScheme(actual.into()));
    }
    Ok(())
}

pub(crate) async fn deadline<T>(
    future: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, future)
        .await
        .map_err(|_| TransportError::Timeout)?
}

#[async_trait]
pub(crate) trait AcceptedTransport: Send + Sync {
    async fn establish(&self, tcp: TcpStream) -> Result<SessionStream, TransportError>;
}

pub(crate) async fn listen(
    addr: SocketAddr,
    transport: impl AcceptedTransport + 'static,
) -> Result<BoxedSessionAcceptor, TransportError> {
    Ok(Box::new(TcpAcceptor {
        listener: match addr {
            SocketAddr::V4(_) => {
                let listener = TcpListener::bind(addr).await?;
                SockRef::from(&listener).set_keepalive(true)?;
                listener
            }
            SocketAddr::V6(_) => listen_v6(addr)?,
        },
        transport: Arc::new(transport),
        handshakes: Arc::new(Semaphore::new(LISTENER_HANDSHAKE_LIMIT)),
    }))
}

fn listen_v6(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v6()?;
    configure_v6_socket(&socket)?;
    socket.bind(addr)?;
    socket.listen(LISTEN_BACKLOG)
}

fn configure_v6_socket(socket: &TcpSocket) -> io::Result<()> {
    socket.set_reuseaddr(true)?;
    SockRef::from(socket).set_only_v6(true)?;
    SockRef::from(socket).set_keepalive(true)
}

struct TcpAcceptor<T> {
    listener: TcpListener,
    transport: Arc<T>,
    handshakes: Arc<Semaphore>,
}

#[async_trait]
impl<T: AcceptedTransport + 'static> SessionAcceptor for TcpAcceptor<T> {
    async fn accept_session(&self) -> Result<Arc<dyn TunnelSession>, TransportError> {
        // The permit bounds spawned handshake tasks, not caller polling: a
        // stalled handshake keeps its slot until it completes, fails, times
        // out, or the owning session is dropped, without blocking accept.
        let permit = self
            .handshakes
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| TransportError::Closed)?;
        let (tcp, peer) = self.listener.accept().await?;
        tcp.set_nodelay(true)?;
        SockRef::from(&tcp).set_keepalive(true)?;
        Ok(shared::accepted_session(
            peer,
            Arc::clone(&self.transport),
            tcp,
            permit,
        ))
    }

    fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }
}

pub(crate) fn session(peer: SocketAddr, stream: SessionStream) -> Arc<dyn TunnelSession> {
    shared::ready_session(peer, stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipv6_listener_disables_ipv4_mapping_before_bind() {
        let unbound = TcpSocket::new_v6().unwrap();
        SockRef::from(&unbound).set_only_v6(false).unwrap();
        configure_v6_socket(&unbound).unwrap();
        assert!(SockRef::from(&unbound).only_v6().unwrap());
        assert!(SockRef::from(&unbound).keepalive().unwrap());

        let listener = listen_v6("[::1]:0".parse().unwrap()).unwrap();
        assert!(SockRef::from(&listener).only_v6().unwrap());
        assert!(SockRef::from(&listener).keepalive().unwrap());
    }
}
