use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit};
use uuid::Uuid;

use super::{AcceptedTransport, SessionStream, deadline};
use crate::{AsyncStream, BoxedStream, TransportError, TunnelSession};

type StreamIo = dyn AsyncStream;

/// Builds a session whose `establish` handshake runs in a background task
/// holding `permit` until it completes. The first `open_stream` awaits the
/// shared handshake result installed by that task.
pub(crate) fn accepted_session<T: AcceptedTransport + 'static>(
    peer: SocketAddr,
    transport: Arc<T>,
    tcp: TcpStream,
    permit: OwnedSemaphorePermit,
) -> Arc<dyn TunnelSession> {
    let shared = Arc::new(SharedStream::pending());
    let weak = Arc::downgrade(&shared);
    let guard = HandshakeGuard(weak.clone());
    let task = tokio::spawn(async move {
        let result = deadline(transport.establish(tcp)).await;
        if let Some(shared) = weak.upgrade() {
            shared.install(result);
        }
        drop(permit);
        drop(guard);
    });
    *shared
        .handshake_task
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
    Arc::new(OneStreamSession { peer, shared })
}

pub(crate) fn ready_session(peer: SocketAddr, stream: SessionStream) -> Arc<dyn TunnelSession> {
    Arc::new(OneStreamSession {
        peer,
        shared: Arc::new(SharedStream::ready(stream)),
    })
}

fn clone_transport_error(error: &TransportError) -> TransportError {
    match error {
        TransportError::Io(inner) => {
            TransportError::Io(io::Error::new(inner.kind(), inner.to_string()))
        }
        TransportError::Tls(m) => TransportError::Tls(m.clone()),
        TransportError::Auth(m) => TransportError::Auth(m.clone()),
        TransportError::Protocol(m) => TransportError::Protocol(m.clone()),
        TransportError::InvalidEndpoint(m) => TransportError::InvalidEndpoint(m.clone()),
        TransportError::Timeout => TransportError::Timeout,
        TransportError::UnsupportedScheme(m) => TransportError::UnsupportedScheme(m.clone()),
        TransportError::Closed => TransportError::Closed,
        TransportError::Unsupported => TransportError::Unsupported,
    }
}

fn clone_close_result(result: &Result<(), Arc<TransportError>>) -> Result<(), TransportError> {
    match result {
        Ok(()) => Ok(()),
        Err(error) => Err(clone_transport_error(error)),
    }
}

struct OneStreamSession {
    peer: SocketAddr,
    shared: Arc<SharedStream>,
}

struct SharedStream {
    state: Mutex<StreamState>,
    reader: AtomicWaker,
    writer: AtomicWaker,
    handshake_done: Notify,
    close_done: Notify,
    handshake_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

struct StreamState {
    claimed: bool,
    stream: Option<SessionStream>,
    handshake: HandshakeState,
    close: CloseState,
    peer_node_id: Option<Uuid>,
}

enum HandshakeState {
    Pending,
    Done,
    Failed(Arc<TransportError>),
}

enum CloseState {
    Open,
    Closing,
    Closed(Result<(), Arc<TransportError>>),
}

impl Drop for SharedStream {
    fn drop(&mut self) {
        // Last owner gone: cancel any in-flight handshake so its semaphore
        // permit is released instead of running to the deadline detached.
        let slot = self
            .handshake_task
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(task) = slot.take() {
            task.abort();
        }
    }
}

/// If the handshake task is aborted (or panics) before installing a result,
/// publish the terminal `Closed` state so `open_stream`/`close` waiters wake.
struct HandshakeGuard(Weak<SharedStream>);

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        let Some(shared) = self.0.upgrade() else {
            return;
        };
        {
            let mut state = shared.lock();
            if matches!(state.handshake, HandshakeState::Pending) {
                state.handshake = HandshakeState::Failed(Arc::new(TransportError::Closed));
            }
        }
        shared.handshake_done.notify_waiters();
    }
}

/// If the designated closer future is dropped mid-close, publish a terminal
/// state instead of leaving concurrent closers and claimed I/O waiting.
struct CloseGuard(Weak<SharedStream>);

impl Drop for CloseGuard {
    fn drop(&mut self) {
        let Some(shared) = self.0.upgrade() else {
            return;
        };
        let changed = {
            let mut state = shared.lock();
            if matches!(state.close, CloseState::Closing) {
                state.close = CloseState::Closed(Err(Arc::new(TransportError::Closed)));
                true
            } else {
                false
            }
        };
        if changed {
            shared.close_done.notify_waiters();
            shared.wake_io();
        }
    }
}

impl SharedStream {
    fn new(
        stream: Option<SessionStream>,
        handshake: HandshakeState,
        peer_node_id: Option<Uuid>,
    ) -> Self {
        Self {
            state: Mutex::new(StreamState {
                claimed: false,
                stream,
                handshake,
                close: CloseState::Open,
                peer_node_id,
            }),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
            handshake_done: Notify::new(),
            close_done: Notify::new(),
            handshake_task: Mutex::new(None),
        }
    }

    fn ready(stream: SessionStream) -> Self {
        let peer_node_id = stream.peer_node_id();
        Self::new(Some(stream), HandshakeState::Done, peer_node_id)
    }

    fn pending() -> Self {
        Self::new(None, HandshakeState::Pending, None)
    }

    fn lock(&self) -> MutexGuard<'_, StreamState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn install(&self, result: Result<SessionStream, TransportError>) {
        {
            let mut state = self.lock();
            if !matches!(state.handshake, HandshakeState::Pending) {
                return;
            }
            match result {
                Ok(stream) => {
                    state.peer_node_id = stream.peer_node_id();
                    state.stream = Some(stream);
                    state.handshake = HandshakeState::Done;
                }
                Err(error) => {
                    state.handshake = HandshakeState::Failed(Arc::new(error));
                }
            }
        }
        self.handshake_done.notify_waiters();
        self.wake_io();
    }

    fn wake_io(&self) {
        self.reader.wake();
        self.writer.wake();
    }

    async fn wait_terminal(&self, notify: &Notify, ready: impl Fn(&StreamState) -> bool) {
        loop {
            if ready(&self.lock()) {
                return;
            }
            let notified = notify.notified();
            tokio::pin!(notified);
            let _enabled = notified.as_mut().enable();
            if ready(&self.lock()) {
                return;
            }
            notified.await;
        }
    }
}

async fn shutdown_stream(stream: Option<SessionStream>) -> Result<(), TransportError> {
    match stream {
        None => Ok(()),
        Some(mut stream @ (SessionStream::Plain(..) | SessionStream::Private(..))) => {
            tokio::time::timeout(Duration::from_secs(1), stream.io().shutdown())
                .await
                .map_err(|_| TransportError::Timeout)??;
            Ok(())
        }
        Some(SessionStream::WebSocket(mut stream, _)) => {
            stream.close().await.map_err(TransportError::Io)
        }
    }
}

impl OneStreamSession {
    async fn finish_close(
        &self,
        stream: Option<SessionStream>,
        _guard: CloseGuard,
    ) -> Result<(), TransportError> {
        let result = shutdown_stream(stream).await;
        let stored = match &result {
            Ok(()) => Ok(()),
            Err(error) => Err(Arc::new(clone_transport_error(error))),
        };
        self.shared.lock().close = CloseState::Closed(stored);
        self.shared.close_done.notify_waiters();
        self.shared.wake_io();
        result
    }
}

#[async_trait]
impl TunnelSession for OneStreamSession {
    async fn open_stream(&self) -> Result<BoxedStream, TransportError> {
        loop {
            {
                let mut state = self.shared.lock();
                if !matches!(state.close, CloseState::Open) || state.claimed {
                    return Err(TransportError::Closed);
                }
                match &state.handshake {
                    HandshakeState::Failed(error) => {
                        return Err(clone_transport_error(error));
                    }
                    HandshakeState::Done => match state.stream.as_ref() {
                        Some(_) => {
                            state.claimed = true;
                            return Ok(Box::new(ClaimedStream(Arc::clone(&self.shared))));
                        }
                        None => return Err(TransportError::Closed),
                    },
                    HandshakeState::Pending => {}
                }
            }
            self.shared
                .wait_terminal(&self.shared.handshake_done, |state| {
                    !matches!(state.handshake, HandshakeState::Pending)
                })
                .await;
        }
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }

    fn peer_node_id(&self) -> Option<Uuid> {
        self.shared.lock().peer_node_id
    }

    async fn return_valid(&self) -> bool {
        let state = self.shared.lock();
        matches!(state.close, CloseState::Open)
            && matches!(state.stream.as_ref(), Some(SessionStream::Private(stream, Some(_))) if stream.return_valid())
    }

    fn is_multiplexed(&self) -> bool {
        false
    }

    async fn close(&self) -> Result<(), TransportError> {
        enum Role {
            Stored(Result<(), Arc<TransportError>>),
            Waiter,
            CloserPending,
            CloserReady(Option<SessionStream>),
        }
        let role = {
            let mut state = self.shared.lock();
            match &state.close {
                CloseState::Closed(result) => Role::Stored(result.clone()),
                CloseState::Closing => Role::Waiter,
                CloseState::Open => {
                    state.close = CloseState::Closing;
                    if matches!(state.handshake, HandshakeState::Pending) {
                        Role::CloserPending
                    } else {
                        Role::CloserReady(state.stream.take())
                    }
                }
            }
        };
        match role {
            Role::Stored(result) => clone_close_result(&result),
            Role::Waiter => {
                self.shared
                    .wait_terminal(&self.shared.close_done, |state| {
                        matches!(state.close, CloseState::Closed(_))
                    })
                    .await;
                match &self.shared.lock().close {
                    CloseState::Closed(result) => clone_close_result(result),
                    _ => Err(TransportError::Closed),
                }
            }
            Role::CloserPending => {
                let guard = CloseGuard(Arc::downgrade(&self.shared));
                let task = self
                    .shared
                    .handshake_task
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(task) = task {
                    task.abort();
                }
                self.shared
                    .wait_terminal(&self.shared.handshake_done, |state| {
                        !matches!(state.handshake, HandshakeState::Pending)
                    })
                    .await;
                let stream = self.shared.lock().stream.take();
                self.finish_close(stream, guard).await
            }
            Role::CloserReady(stream) => {
                let guard = CloseGuard(Arc::downgrade(&self.shared));
                self.finish_close(stream, guard).await
            }
        }
    }
}

/// Keeps the connection alive independently of the session handle. An explicit
/// session close can still take the connection and wake any pending I/O once
/// the underlying shutdown has completed.
struct ClaimedStream(Arc<SharedStream>);

impl Drop for ClaimedStream {
    fn drop(&mut self) {
        let stream = {
            let mut state = self.0.lock();
            if !matches!(state.close, CloseState::Open) {
                return;
            }
            state.close = CloseState::Closing;
            state.stream.take()
        };
        drop(stream);
        {
            let mut state = self.0.lock();
            if matches!(state.close, CloseState::Closing) {
                state.close = CloseState::Closed(Ok(()));
            }
        }
        self.0.close_done.notify_waiters();
        self.0.wake_io();
    }
}

impl AsyncRead for ClaimedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock();
        if let Some(stream) = state.stream.as_mut() {
            let result = Pin::new(stream.io()).poll_read(cx, buf);
            if result.is_pending() {
                self.0.reader.register(cx.waker());
            }
            return result;
        }
        // The stream is owned by an in-flight close (or not yet established):
        // report Pending, not EOF, until the close publishes its result.
        if matches!(state.handshake, HandshakeState::Pending)
            || matches!(state.close, CloseState::Closing)
        {
            self.0.reader.register(cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

impl ClaimedStream {
    fn poll_write_side<T>(
        &self,
        cx: &mut Context<'_>,
        on_closed: io::Result<T>,
        poll: impl FnOnce(Pin<&mut StreamIo>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut state = self.0.lock();
        if let Some(stream) = state.stream.as_mut() {
            let result = poll(Pin::new(stream.io()), cx);
            if result.is_pending() {
                self.0.writer.register(cx.waker());
            }
            return result;
        }
        // See `poll_read`: never answer Ok from flush/shutdown while a close
        // is still draining the underlying stream.
        if matches!(state.handshake, HandshakeState::Pending)
            || matches!(state.close, CloseState::Closing)
        {
            self.0.writer.register(cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(on_closed)
    }
}

impl AsyncWrite for ClaimedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_side(cx, Err(io::ErrorKind::BrokenPipe.into()), |stream, cx| {
            stream.poll_write(cx, buf)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_side(cx, Ok(()), AsyncWrite::poll_flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_side(cx, Ok(()), AsyncWrite::poll_shutdown)
    }
}
