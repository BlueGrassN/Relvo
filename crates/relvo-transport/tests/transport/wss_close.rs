use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt, poll};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex, split,
};
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;

use super::{
    AsyncStream, HeaderValue, IntoClientRequest, OutputIo, SEC_WEBSOCKET_PROTOCOL, STREAM_PROTOCOL,
    SessionStream, WebSocketBytes, WebSocketStream, upgrade_server,
};

async fn pair(
    local: impl AsyncStream + 'static,
    peer: DuplexStream,
) -> (WebSocketBytes, WebSocketStream<DuplexStream>) {
    let mut request = "ws://127.0.0.1/fin".into_client_request().unwrap();
    request.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(STREAM_PROTOCOL),
    );
    let path = "/fin".parse().unwrap();
    let (local, peer) = tokio::join!(
        upgrade_server(local, &path, |_| true),
        client_async(request, peer)
    );
    let SessionStream::WebSocket(local, _) = local.unwrap() else {
        panic!("expected WebSocket stream");
    };
    let (peer, response) = peer.unwrap();
    assert_eq!(response.headers()[SEC_WEBSOCKET_PROTOCOL], STREAM_PROTOCOL);
    (local, peer)
}

#[tokio::test]
async fn cancelled_shutdown_flushes_one_fin_and_keeps_reading() {
    let (local, peer) = duplex(32);
    let (local, mut peer) = pair(local, peer).await;
    let (mut reader, mut writer) = split(local);
    let payload = [42; 64];
    assert_eq!(writer.write(&[]).await.unwrap(), 0);
    writer.write_all(&payload).await.unwrap();
    {
        let shutdown = writer.shutdown();
        tokio::pin!(shutdown);
        assert!(poll!(&mut shutdown).is_pending());
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        assert!(matches!(
            peer.next().await,
            Some(Ok(Message::Binary(bytes))) if bytes.as_ref() == payload
        ));
        assert_eq!(
            peer.next().await.unwrap().unwrap(),
            Message::Binary(Vec::new().into())
        );
        writer.shutdown().await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(
            writer.write(b"late").await.unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        peer.send(Message::Binary(b"reverse".to_vec().into()))
            .await
            .unwrap();
        peer.send(Message::Binary(Vec::new().into())).await.unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"reverse");
        drop((reader, writer));
        assert!(matches!(peer.next().await, Some(Ok(Message::Close(None)))));
        peer.flush().await.unwrap();
        assert_eq!(peer.into_inner().read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn peer_fin_keeps_reverse_writes_and_control_frames_live() {
    for late in [Vec::new(), vec![1]] {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (local, peer) = duplex(32);
            let (mut local, mut peer) = pair(local, peer).await;
            peer.send(Message::Binary(Vec::new().into())).await.unwrap();
            assert_eq!(local.read(&mut [0]).await.unwrap(), 0);
            tokio::time::sleep(Duration::from_millis(1100)).await;
            assert_eq!(local.read(&mut [0]).await.unwrap(), 0);

            peer.send(Message::Ping(vec![7].into())).await.unwrap();
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::Pong(vec![7].into())
            );
            local.write_all(b"reverse").await.unwrap();
            assert!(matches!(
                peer.next().await,
                Some(Ok(Message::Binary(bytes))) if bytes.as_ref() == b"reverse"
            ));
            peer.send(Message::Binary(late.into())).await.unwrap();
            assert_eq!(peer.into_inner().read(&mut [0]).await.unwrap(), 0);
            assert_eq!(
                local.write(b"blocked").await.unwrap_err().kind(),
                ErrorKind::InvalidData
            );
            assert_eq!(
                local.read(&mut [0]).await.unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn explicit_session_close_sends_fin_before_close_and_wakes_reader() {
    let (local, peer) = duplex(32);
    let (local, mut peer) = pair(local, peer).await;
    let peer_addr = "127.0.0.1:0".parse().unwrap();
    let session = super::session(peer_addr, SessionStream::WebSocket(local, None));
    let mut stream = session.open_stream().await.unwrap();
    let payload = [42; 64];
    stream.write_all(&payload).await.unwrap();
    let mut byte = [0];
    let read = stream.read(&mut byte);
    tokio::pin!(read);
    assert!(poll!(&mut read).is_pending());

    tokio::time::timeout(Duration::from_secs(3), async {
        let remote = async {
            assert!(matches!(peer.next().await, Some(Ok(Message::Binary(b))) if b[..] == payload));
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::Binary(Vec::new().into())
            );
            assert!(matches!(peer.next().await, Some(Ok(Message::Close(None)))));
            peer.flush().await.unwrap();
            assert_eq!(peer.into_inner().read(&mut [0]).await.unwrap(), 0);
        };
        let (closed, read, ()) = tokio::join!(session.close(), read, remote);
        closed.unwrap();
        assert_eq!(read.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn explicit_close_fails_when_peer_close_preempts_local_fin() {
    let (local, peer) = duplex(32);
    let (mut local, mut peer) = pair(local, peer).await;
    let payload = [42; 64];
    local.write_all(&payload).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        // Reading the marker lets the driver run with its outgoing frame blocked.
        peer.send(Message::Binary(b"x".as_slice().into()))
            .await
            .unwrap();
        local.read_exact(&mut [0]).await.unwrap();
        let close = local.close();
        tokio::pin!(close);
        assert!(poll!(&mut close).is_pending());
        // Keep the output pipe full until both peer frames are queued.
        peer.send(Message::Binary(Vec::new().into())).await.unwrap();
        peer.send(Message::Close(None)).await.unwrap();
        assert!(matches!(peer.next().await, Some(Ok(Message::Binary(b))) if b[..] == payload));
        assert_eq!(peer.next().await.unwrap().unwrap(), Message::Close(None));
        assert_eq!(peer.into_inner().read(&mut [0]).await.unwrap(), 0);
        assert_eq!(close.await.unwrap_err().kind(), ErrorKind::BrokenPipe);
    })
    .await
    .unwrap();
    assert_eq!(
        local.close().await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn remote_close_replies_and_requires_peer_fin() {
    for peer_fin in [false, true] {
        let (local, peer) = duplex(32);
        let (mut local, mut peer) = pair(local, peer).await;
        if peer_fin {
            peer.send(Message::Binary(Vec::new().into())).await.unwrap();
        }
        peer.send(Message::Close(None)).await.unwrap();
        assert_eq!(peer.next().await.unwrap().unwrap(), Message::Close(None));
        assert_eq!(peer.into_inner().read(&mut [0]).await.unwrap(), 0);
        if peer_fin {
            assert_eq!(local.read(&mut [0]).await.unwrap(), 0);
            local.close().await.unwrap();
        } else {
            let read = local.read(&mut [0]).await.unwrap_err();
            assert_eq!(read.kind(), ErrorKind::UnexpectedEof);
            assert_eq!(local.flush().await.unwrap_err().kind(), read.kind());
        }
    }
}

#[tokio::test]
async fn blocked_close_times_out_for_both_halves() {
    let (local, peer) = duplex(32);
    let (local, mut peer) = pair(local, peer).await;
    let (mut reader, mut writer) = split(local);

    writer.write_all(&[42; 64]).await.unwrap();
    peer.send(Message::Close(None)).await.unwrap();
    let mut byte = [0];
    let (read, flushed) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(reader.read(&mut byte), writer.flush())
    })
    .await
    .expect("close deadline must wake both halves");
    assert_eq!(read.unwrap_err().kind(), ErrorKind::TimedOut);
    assert_eq!(flushed.unwrap_err().kind(), ErrorKind::TimedOut);
    assert_eq!(
        writer.shutdown().await.unwrap_err().kind(),
        ErrorKind::TimedOut
    );

    let mut remaining = Vec::new();
    peer.into_inner().read_to_end(&mut remaining).await.unwrap();
    assert_eq!(remaining.len(), 32);
}

struct FailNextWrite {
    io: DuplexStream,
    fail: Arc<AtomicBool>,
    failed_write: Result<usize, ErrorKind>,
}

impl AsyncRead for FailNextWrite {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for FailNextWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fail.swap(false, Ordering::Relaxed) {
            assert_eq!(buf, [0x88, 0], "expected an unmasked empty Close frame");
            return Poll::Ready(self.failed_write.map_err(io::Error::from));
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn reset_while_flushing_queued_close_output_fails_both_halves() {
    assert_close_write_reports_reset(Err(ErrorKind::ConnectionReset)).await;
}

#[tokio::test]
async fn zero_write_while_flushing_queued_close_output_fails_both_halves() {
    assert_close_write_reports_reset(Ok(0)).await;
}

async fn assert_close_write_reports_reset(failed_write: Result<usize, ErrorKind>) {
    let (local, peer) = duplex(32);
    let fail = Arc::new(AtomicBool::new(false));
    let local = FailNextWrite {
        io: local,
        fail: Arc::clone(&fail),
        failed_write,
    };
    let (local, mut peer) = pair(local, peer).await;
    let (mut reader, mut writer) = split(local);

    writer.write_all(&[42; 30]).await.unwrap(); // The frame fills the 32-byte pipe.
    writer.flush().await.unwrap();
    fail.store(true, Ordering::Relaxed);
    peer.send(Message::Close(None)).await.unwrap();
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_secs(3), reader.read(&mut byte))
        .await
        .expect("the Close output failure must wake the reader");
    assert_eq!(
        writer.flush().await.unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    assert_eq!(read.unwrap_err().kind(), ErrorKind::ConnectionReset);
    assert_eq!(
        writer.shutdown().await.unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    assert_eq!(
        writer.write(&byte).await.unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    assert_eq!(
        reader.read(&mut byte).await.unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );

    let mut remaining = Vec::new();
    peer.into_inner().read_to_end(&mut remaining).await.unwrap();
    assert_eq!(remaining.len(), 32);
}

#[tokio::test]
async fn peer_close_after_fin_reports_undelivered_fin_as_broken_pipe() {
    let (local, peer) = duplex(32);
    let (mut local, mut peer) = pair(local, peer).await;
    let payload = [42; 64];
    local.write_all(&payload).await.unwrap();
    {
        let shutdown = local.shutdown();
        tokio::pin!(shutdown);
        assert!(poll!(&mut shutdown).is_pending());
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        peer.send(Message::Binary(Vec::new().into())).await.unwrap();
        peer.send(Message::Close(None)).await.unwrap();
        assert!(matches!(
            peer.next().await,
            Some(Ok(Message::Binary(bytes))) if bytes.as_ref() == payload
        ));
        assert_eq!(peer.next().await.unwrap().unwrap(), Message::Close(None));
        peer.flush().await.unwrap();
        assert_eq!(peer.into_inner().read(&mut [0]).await.unwrap(), 0);
        assert_eq!(
            local.close().await.unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    })
    .await
    .unwrap();
    assert_eq!(
        local.shutdown().await.unwrap_err().kind(),
        ErrorKind::BrokenPipe
    );
}

struct CountingWaker(Arc<AtomicUsize>);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn driver_guard_marks_broken_pipe_and_wakes_waiters_on_drop() {
    let shared = Arc::new(Mutex::new(super::stream::State::default()));
    let wake_counter = Arc::new(AtomicUsize::new(0));
    let counting_waker = Waker::from(Arc::new(CountingWaker(Arc::clone(&wake_counter))));
    super::stream::lock(&shared)
        .reader
        .register(&counting_waker);

    drop(super::stream::DriverGuard {
        shared: Arc::clone(&shared),
    });
    assert_eq!(
        super::stream::lock(&shared).finished,
        Some(Err(ErrorKind::BrokenPipe))
    );
    assert!(wake_counter.load(Ordering::SeqCst) > 0);

    {
        let mut state = super::stream::lock(&shared);
        state.finished = Some(Ok(()));
    }
    drop(super::stream::DriverGuard {
        shared: Arc::clone(&shared),
    });
    assert_eq!(super::stream::lock(&shared).finished, Some(Ok(())));
}

struct InterruptedOnceWrite {
    io: DuplexStream,
    fail: Arc<AtomicBool>,
}

impl AsyncRead for InterruptedOnceWrite {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for InterruptedOnceWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fail.swap(false, Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::from(ErrorKind::Interrupted)));
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[test]
fn output_io_interrupted_write_is_pending_not_fatal() {
    let (io, _peer) = duplex(64);
    let mut output = OutputIo::new(InterruptedOnceWrite {
        io,
        fail: Arc::new(AtomicBool::new(true)),
    });
    let waker = Waker::from(Arc::new(CountingWaker(Arc::new(AtomicUsize::new(0)))));
    let mut cx = Context::from_waker(&waker);
    assert!(matches!(
        Pin::new(&mut output).poll_write(&mut cx, b"data"),
        Poll::Pending
    ));
    assert!(matches!(
        Pin::new(&mut output).poll_write(&mut cx, b"data"),
        Poll::Ready(Ok(4))
    ));
}
