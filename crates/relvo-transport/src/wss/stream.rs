use std::future::{Future, poll_fn};
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::{Sleep, sleep};
use tokio_tungstenite::{WebSocketStream, tungstenite};
use tungstenite::error::ProtocolError::ResetWithoutClosingHandshake;
use tungstenite::protocol::Message;

use super::OutputIo;
use crate::BoxedStream;

type IoPoll<T = ()> = Poll<io::Result<T>>;
type Socket = WebSocketStream<OutputIo<BoxedStream>>;
pub(super) const WRITE_CHUNK: usize = 16 * 1024;
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

fn ws_io(error: tungstenite::Error) -> io::Error {
    use tungstenite::Error::{Io, Protocol};
    match error {
        Io(error) => error,
        Protocol(ResetWithoutClosingHandshake) => io::Error::new(ErrorKind::UnexpectedEof, error),
        _ => io::Error::new(ErrorKind::InvalidData, error),
    }
}

#[derive(Default)]
pub(super) enum Output {
    #[default]
    Idle,
    Queued(Bytes),
    Flushing {
        fin: bool,
    },
    FinFlushed,
}

#[derive(Default, PartialEq, Eq)]
pub(super) enum Termination {
    #[default]
    Open,
    Requested,
    Closing,
}

// The driver owns the carrier. One message per direction bounds the handoff and
// preserves backpressure. The mutex is held only for a single synchronous poll.
#[derive(Default)]
pub(super) struct State {
    pub(super) input: Bytes,
    pub(super) output: Output,
    pub(super) peer_fin: bool,
    pub(super) fin_requested: bool,
    pub(super) termination: Termination,
    pub(super) finished: Option<Result<(), ErrorKind>>,
    pub(super) driver: AtomicWaker,
    pub(super) reader: AtomicWaker,
    pub(super) writer: AtomicWaker,
}

impl State {
    fn check_error(&self) -> io::Result<()> {
        self.finished.unwrap_or(Ok(())).map_err(io::Error::from)
    }

    fn output_pending(&self) -> bool {
        matches!(self.output, Output::Queued(_) | Output::Flushing { .. })
            || (self.fin_requested && !matches!(self.output, Output::FinFlushed))
    }
}

pub(super) fn lock(shared: &Mutex<State>) -> MutexGuard<'_, State> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) struct DriverGuard {
    pub(super) shared: Arc<Mutex<State>>,
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        let mut state = lock(&self.shared);
        if state.finished.is_none() {
            state.finished = Some(Err(ErrorKind::BrokenPipe));
            state.reader.wake();
            state.writer.wake();
            state.driver.wake();
        }
    }
}

pub(crate) struct WebSocketBytes {
    shared: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

impl WebSocketBytes {
    pub(super) fn new(socket: Socket) -> Self {
        let shared = Arc::new(Mutex::new(State::default()));
        let state = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            let _guard = DriverGuard {
                shared: Arc::clone(&state),
            };
            let mut driver = Driver {
                socket,
                close: Close::Open,
                peer_close: None,
                timer: None,
            };
            poll_fn(|cx| {
                let mut state = lock(&state);
                state.driver.register(cx.waker());
                let result = driver.poll(cx, &mut state);
                let Poll::Ready(result) = result else {
                    return Poll::Pending;
                };
                state.finished = Some(result.map_err(|error| error.kind()));
                state.reader.wake();
                state.writer.wake();
                Poll::Ready(())
            })
            .await;
        });
        Self { shared, task }
    }

    pub(crate) async fn close(&mut self) -> io::Result<()> {
        poll_fn(|cx| {
            let mut state = lock(&self.shared);
            if let Some(result) = state.finished {
                return Poll::Ready(result.map_err(io::Error::from));
            }
            if state.termination == Termination::Open {
                state.termination = Termination::Requested;
                state.fin_requested = true;
            }
            state.writer.register(cx.waker());
            state.driver.wake();
            Poll::Pending
        })
        .await
    }
}

impl Drop for WebSocketBytes {
    fn drop(&mut self) {
        let state = lock(&self.shared);
        // Once close has a deadline, let the driver finish even if the app is done.
        if state.termination == Termination::Open {
            self.task.abort();
        }
    }
}

#[derive(PartialEq, Eq)]
enum Close {
    Open,
    Sending,
    Sent,
}

struct Driver {
    socket: Socket,
    close: Close,
    peer_close: Option<Result<(), ErrorKind>>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl Driver {
    fn poll(&mut self, cx: &mut Context<'_>, state: &mut State) -> IoPoll {
        let result = self.drive(cx, state);
        if let Some(kind) = self.socket.get_ref().output_error {
            return Poll::Ready(Err(kind.into()));
        }
        if result.is_pending()
            && let Some(timer) = &mut self.timer
            && timer.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(ErrorKind::TimedOut.into()));
        }
        result
    }

    fn drive(&mut self, cx: &mut Context<'_>, state: &mut State) -> IoPoll {
        let explicit = state.termination == Termination::Requested;
        if explicit {
            self.start_timer();
            state.input.clear();
        }
        if self.peer_close.is_none() && self.close == Close::Open {
            let _ = self.poll_send(cx, state)?;
        }
        if self.peer_close.is_none() && state.input.is_empty() {
            let _ = self.poll_receive(cx, state)?;
        }
        let sent_fin = matches!(state.output, Output::FinFlushed);
        let should_close = self.peer_close.is_some() || sent_fin && (state.peer_fin || explicit);
        if self.close == Close::Open && !should_close {
            return Poll::Pending;
        }
        state.termination = Termination::Closing;
        self.start_timer();
        if self.peer_close.is_some() && state.output_pending() {
            // Best effort: undelivered output is recorded as BrokenPipe above.
            let _ = self.poll_send(cx, state);
        }
        if self.close != Close::Sent {
            self.close = Close::Sending;
            ready!(Pin::new(&mut self.socket).poll_close(cx)).map_err(ws_io)?;
            self.close = Close::Sent;
        }
        // Tungstenite can finish server-side close before flushing the carrier.
        ready!(Pin::new(self.socket.get_mut()).poll_flush(cx))?;
        let Some(result) = self.peer_close else {
            return Poll::Pending;
        };
        ready!(Pin::new(self.socket.get_mut()).poll_shutdown(cx))?;
        let result = if result.is_ok() && state.output_pending() {
            Err(ErrorKind::BrokenPipe)
        } else {
            result
        };
        Poll::Ready(result.map_err(io::Error::from))
    }

    fn start_timer(&mut self) {
        self.timer
            .get_or_insert_with(|| Box::pin(sleep(CLOSE_TIMEOUT)));
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, state: &mut State) -> IoPoll {
        if let Output::Queued(data) = &mut state.output {
            let mut socket = Pin::new(&mut self.socket);
            ready!(socket.as_mut().poll_ready(cx)).map_err(ws_io)?;
            let fin = data.is_empty();
            socket
                .start_send(Message::Binary(std::mem::take(data)))
                .map_err(ws_io)?;
            state.output = Output::Flushing { fin };
        }
        if let Output::Flushing { fin } = state.output {
            ready!(Pin::new(&mut self.socket).poll_flush(cx)).map_err(ws_io)?;
            state.output = if fin {
                Output::FinFlushed
            } else {
                Output::Idle
            };
            state.writer.wake();
        }
        if state.fin_requested && matches!(state.output, Output::Idle) {
            state.output = Output::Queued(Bytes::new());
            cx.waker().wake_by_ref();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>, state: &mut State) -> IoPoll {
        for _ in 0..16 {
            match ready!(Pin::new(&mut self.socket).poll_next(cx))
                .transpose()
                .map_err(ws_io)?
            {
                Some(Message::Text(_)) => {
                    return Poll::Ready(Err(ErrorKind::InvalidData.into()));
                }
                Some(Message::Binary(_)) if state.peer_fin => {
                    return Poll::Ready(Err(ErrorKind::InvalidData.into()));
                }
                Some(Message::Binary(data)) if data.is_empty() => {
                    state.peer_fin = true;
                    state.reader.wake();
                }
                Some(Message::Binary(data)) if state.termination == Termination::Open => {
                    state.input = data;
                    state.reader.wake();
                    return Poll::Ready(Ok(()));
                }
                Some(Message::Close(_)) => {
                    self.peer_close = Some(if !state.peer_fin && self.close == Close::Open {
                        Err(ErrorKind::UnexpectedEof)
                    } else if state.output_pending() {
                        Err(ErrorKind::BrokenPipe)
                    } else {
                        Ok(())
                    });
                    return Poll::Ready(Ok(()));
                }
                Some(_) => {}
                None => return Poll::Ready(Err(ErrorKind::UnexpectedEof.into())),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncRead for WebSocketBytes {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> IoPoll {
        let mut state = lock(&self.shared);
        state.check_error()?;
        if !state.input.is_empty() && buf.remaining() > 0 {
            let count = state.input.len().min(buf.remaining());
            buf.put_slice(&state.input.split_to(count));
            if state.input.is_empty() {
                state.driver.wake();
            }
            return Poll::Ready(Ok(()));
        }
        if state.peer_fin || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        state.reader.register(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for WebSocketBytes {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> IoPoll<usize> {
        let mut state = lock(&self.shared);
        state.check_error()?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if state.fin_requested || state.termination != Termination::Open {
            return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
        }
        if matches!(state.output, Output::Idle) {
            let count = buf.len().min(WRITE_CHUNK);
            state.output = Output::Queued(Bytes::copy_from_slice(&buf[..count]));
            state.driver.wake();
            return Poll::Ready(Ok(count));
        }
        state.writer.register(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll {
        let state = lock(&self.shared);
        state.check_error()?;
        if matches!(state.output, Output::Idle | Output::FinFlushed) {
            return Poll::Ready(Ok(()));
        }
        if state.finished.is_some() {
            return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
        }
        state.writer.register(cx.waker());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll {
        let mut state = lock(&self.shared);
        state.check_error()?;
        if matches!(state.output, Output::FinFlushed) {
            return Poll::Ready(Ok(()));
        }
        if state.finished.is_some() {
            return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
        }
        state.fin_requested = true;
        state.writer.register(cx.waker());
        state.driver.wake();
        Poll::Pending
    }
}
