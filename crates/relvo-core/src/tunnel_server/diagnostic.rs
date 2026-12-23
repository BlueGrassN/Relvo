//! Transport provenance for diagnostics. Neither a logical endpoint nor a socket
//! address is an authenticated node identity; the application must verify the peer.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use relvo_transport::AsyncStream;
use relvo_transport::frame::RvFrameHeader;
use relvo_transport::registry::TransportRegistry;
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use uuid::Uuid;

use super::{TunnelListener, TunnelServerModule, TunnelStream, denied, open_stream};
use crate::sockopt::{SocketOptions, accept_tcp};
use crate::{
    BoxedSessionAcceptor, CoreError, ListenerConfig, SessionAcceptor, TransportError,
    TunnelEndpoint, TunnelSession,
};

/// Outbound session and the logical destination used to establish it. With a via
/// address (e.g. a CDN), the session's physical peer can differ from `endpoint()`.
pub struct ConnectedLeg {
    endpoint: String,
    scheme: String,
    session: Arc<dyn TunnelSession>,
}

impl ConnectedLeg {
    /// Dial a target from trusted local routing configuration. Retain only the
    /// logical endpoint and scheme, not the target's authentication credential.
    ///
    /// When `expected_node` is `Some`, the dial goes through
    /// `TransportRegistry::connect_hop` and node-binding failures (including
    /// transports without a private registration) are returned to the caller
    /// instead of silently downgrading. `None` dials the plain factory
    /// connect for transports that cannot authenticate a server node (raw,
    /// CDN, custom schemes); callers using `None` must authenticate the peer
    /// through their own enrollment/scope checks.
    pub async fn connect(
        registry: &TransportRegistry,
        target: &TunnelEndpoint,
        expected_node: Option<Uuid>,
    ) -> Result<Self, TransportError> {
        let session = match expected_node {
            Some(expected_node) => registry.connect_hop(target, expected_node).await?,
            None => registry.connect(target).await?,
        };
        Ok(Self {
            endpoint: target.endpoint.clone(),
            scheme: target.scheme.clone(),
            session,
        })
    }

    /// Strict variant of [`ConnectedLeg::connect`] that always requires
    /// `connect_hop` node authentication for `expected_node`.
    pub async fn connect_hop(
        registry: &TransportRegistry,
        target: &TunnelEndpoint,
        expected_node: Uuid,
    ) -> Result<Self, TransportError> {
        Self::connect(registry, target, Some(expected_node)).await
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The very session returned by the transport, for identity checks and I/O.
    #[must_use]
    pub fn session(&self) -> &dyn TunnelSession {
        self.session.as_ref()
    }
}

/// A single locally registered listener, inseparable from its acceptor and dispatcher.
pub struct RegisteredListener<'a> {
    server: std::borrow::Cow<'a, TunnelServerModule>,
    acceptor: BoxedSessionAcceptor,
    endpoint: String,
    scheme: String,
}

impl TunnelServerModule {
    /// Bind a new listener for exactly one logical endpoint from trusted local
    /// configuration. The caller must ensure the mapping is unique: if a shared
    /// listener serves multiple logical endpoints, leave it unregistered. Never
    /// take this value from a request, frame target, or observed physical address.
    pub async fn listen_registered(
        &self,
        cfg: &ListenerConfig,
        logical_endpoint: &str,
    ) -> Result<RegisteredListener<'_>, CoreError> {
        if logical_endpoint.trim().is_empty() {
            return Err(denied("missing logical endpoint for diagnostic scope"));
        }
        Ok(RegisteredListener {
            acceptor: self.inner.transports.listen(cfg).await?,
            server: std::borrow::Cow::Borrowed(self),
            endpoint: logical_endpoint.to_owned(),
            scheme: cfg.scheme.clone(),
        })
    }

    /// Accepts one connection and spawns its full handling (`handle`
    /// lifecycle) as a detached task owned by the returned `JoinHandle`.
    /// Accepting therefore never waits for a slow or long-lived connection:
    /// a serial accept loop can immediately accept the next connection while
    /// earlier handles run concurrently. Errors from accepting the session
    /// are returned directly; errors from handling surface through the
    /// `JoinHandle`'s result.
    pub async fn accept(
        &self,
        listener: &TunnelListener,
    ) -> Result<JoinHandle<Result<(), CoreError>>, CoreError> {
        match listener {
            TunnelListener::Raw(listener) => {
                let permit = self.acquire_permit().await?;
                let (tcp, peer) = accept_tcp(listener, &SocketOptions::default()).await?;
                Ok(self.spawn_handle(
                    TunnelStream::Raw(tcp),
                    peer,
                    None,
                    AcceptedSource {
                        endpoint: None,
                        scheme: "raw".to_owned(),
                    },
                    permit,
                ))
            }
            TunnelListener::Transport(listener) => {
                // The scheme alone cannot promote another server's untrusted
                // listener to a certificate-authenticated extension.
                let registered = self.binds_listener(&listener.scheme);
                if registered != listener.assigned_to.is_some()
                    || listener
                        .assigned_to
                        .as_ref()
                        .is_some_and(|owner| !owner.ptr_eq(&Arc::downgrade(&self.inner)))
                {
                    return Err(denied("assigned listener belongs to another server"));
                }
                self.accept_transport(
                    listener.acceptor.as_ref(),
                    AcceptedSource {
                        endpoint: None,
                        scheme: listener.scheme.clone(),
                    },
                )
                .await
            }
        }
    }

    /// Alias for [`TunnelServerModule::accept`]: accept one connection and
    /// spawn its handling, returning the task handle immediately.
    pub async fn accept_and_spawn(
        &self,
        listener: &TunnelListener,
    ) -> Result<JoinHandle<Result<(), CoreError>>, CoreError> {
        self.accept(listener).await
    }

    async fn accept_transport(
        &self,
        acceptor: &dyn SessionAcceptor,
        source: AcceptedSource,
    ) -> Result<JoinHandle<Result<(), CoreError>>, CoreError> {
        let permit = self.acquire_permit().await?;
        let session = acceptor.accept_session().await?;
        let peer = session
            .remote_addr()
            .ok_or_else(|| denied("missing peer"))?;
        Ok(self.spawn_transport_handle(session, peer, source, permit))
    }

    async fn acquire_permit(&self) -> Result<Option<OwnedSemaphorePermit>, CoreError> {
        match self.semaphore() {
            Some(semaphore) => {
                if semaphore.available_permits() == 0 {
                    tracing::debug!("tunnel admission waiting for a concurrency slot");
                }
                Ok(Some(
                    semaphore
                        .acquire_owned()
                        .await
                        .map_err(|_| TransportError::Closed)?,
                ))
            }
            None => Ok(None),
        }
    }

    async fn open_inbound(
        &self,
        session: &dyn TunnelSession,
        scheme: &str,
    ) -> Result<(crate::BoxedStream, Option<Uuid>), CoreError> {
        if !self.inner.transports.is_assigned_stream(scheme) {
            // Native lazy handshakes publish their identity during open.
            // Unregistered multiplexed sessions still fail closed.
            let io = open_stream(session).await?;
            return Ok((io, session.peer_node_id()));
        }
        // The extension has already authenticated the complete session.
        // Open exactly one RV byte stream, even on a multiplexed carrier.
        let peer = session
            .peer_node_id()
            .filter(|id| !id.is_nil())
            .ok_or_else(|| denied("unverified extension session"))?;
        let io = super::handshake(session.open_stream()).await??;
        if session.peer_node_id() != Some(peer) {
            return Err(denied("extension session changed peer"));
        }
        Ok((io, Some(peer)))
    }

    fn spawn_handle(
        &self,
        stream: TunnelStream,
        peer: SocketAddr,
        peer_node_id: Option<Uuid>,
        source: AcceptedSource,
        permit: Option<OwnedSemaphorePermit>,
    ) -> JoinHandle<Result<(), CoreError>> {
        let server = self.clone();
        tokio::spawn(async move {
            server
                .handle(stream, peer, peer_node_id, source, None, permit)
                .await
        })
    }

    /// Spawns the transport handle including stream establishment: opening
    /// the lazy-handshake session (which waits for the background handshake
    /// to install the verified peer identity) and sampling `peer_node_id`
    /// happen inside the spawned task, so a slow handshake never blocks
    /// `accept_transport` from returning its `JoinHandle`.
    fn spawn_transport_handle(
        &self,
        session: Arc<dyn TunnelSession>,
        peer: SocketAddr,
        source: AcceptedSource,
        permit: Option<OwnedSemaphorePermit>,
    ) -> JoinHandle<Result<(), CoreError>> {
        let server = self.clone();
        tokio::spawn(async move {
            let (io, peer_node_id) = server
                .admission
                .while_current(server.open_inbound(session.as_ref(), &source.scheme))
                .await?;
            server
                .handle(
                    TunnelStream::Boxed(io),
                    peer,
                    peer_node_id,
                    source,
                    Some(session),
                    permit,
                )
                .await
        })
    }
}

impl RegisteredListener<'_> {
    /// Transfer this exact listener and its dispatcher to an accept task.
    /// No endpoint or server can be substituted during the transfer.
    #[must_use]
    pub fn into_owned(self) -> RegisteredListener<'static> {
        RegisteredListener {
            server: std::borrow::Cow::Owned(self.server.into_owned()),
            acceptor: self.acceptor,
            endpoint: self.endpoint,
            scheme: self.scheme,
        }
    }

    /// The physical bind address, not the registered logical endpoint.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.acceptor.local_addr()
    }

    /// Accept one tunnel using this listener's immutable registration and
    /// spawn its handling, returning the task handle immediately (see
    /// `TunnelServerModule::accept`).
    pub async fn accept_registered(&self) -> Result<JoinHandle<Result<(), CoreError>>, CoreError> {
        self.server
            .accept_transport(self.acceptor.as_ref(), self.scope())
            .await
    }

    /// Alias for [`RegisteredListener::accept_registered`].
    pub async fn accept_registered_and_spawn(
        &self,
    ) -> Result<JoinHandle<Result<(), CoreError>>, CoreError> {
        self.accept_registered().await
    }

    fn scope(&self) -> AcceptedSource {
        AcceptedSource {
            endpoint: Some(self.endpoint.clone()),
            scheme: self.scheme.clone(),
        }
    }
}

/// Owned registration scope handed to a spawned handle task, so dispatch no
/// longer borrows the listener after accept returns.
pub(crate) struct AcceptedSource {
    pub(crate) endpoint: Option<String>,
    pub(crate) scheme: String,
}

/// One accepted diagnostic request (Echo or throughput). Only the dispatcher
/// can pair a listener's registration with the accepted peer, parsed header
/// and exclusive stream. On an unregistered listener `endpoint`/`scheme` are
/// empty; authorization then rests on `peer_node_id` and the header alone.
pub struct AcceptedDiag<'a> {
    endpoint: &'a str,
    scheme: &'a str,
    peer: SocketAddr,
    peer_node_id: Option<Uuid>,
    header: &'a RvFrameHeader,
    stream: &'a mut dyn AsyncStream,
}

impl<'a> AcceptedDiag<'a> {
    pub(super) fn new(
        endpoint: &'a str,
        scheme: &'a str,
        peer: SocketAddr,
        peer_node_id: Option<Uuid>,
        header: &'a RvFrameHeader,
        stream: &'a mut dyn AsyncStream,
    ) -> Self {
        Self {
            endpoint,
            scheme,
            peer,
            peer_node_id,
            header,
            stream,
        }
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        self.endpoint
    }

    #[must_use]
    pub fn scheme(&self) -> &str {
        self.scheme
    }

    /// Physical peer of the accepted session, not a claimed node identity.
    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Authenticated node identity verified by the transport for this
    /// session, when one was verified. `None` for transports that cannot
    /// authenticate a node; never a frame-claimed identity.
    #[must_use]
    pub fn peer_node_id(&self) -> Option<Uuid> {
        self.peer_node_id
    }

    /// The received header after consuming TTL. Its scope still needs authorization.
    #[must_use]
    pub fn header(&self) -> &RvFrameHeader {
        self.header
    }

    pub fn stream(&mut self) -> &mut dyn AsyncStream {
        self.stream
    }
}

pub(super) async fn bounded(
    run: impl Future<Output = Result<(), CoreError>>,
) -> Result<(), CoreError> {
    // The 15-second sender window stops new payload. Leave bounded time for
    // the in-flight block, TLS terminator and authenticated delivery receipt.
    timeout(Duration::from_millis(15_500), run)
        .await
        .map_err(|_| TransportError::Timeout)?
}
