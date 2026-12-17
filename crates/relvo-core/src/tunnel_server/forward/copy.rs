//! Activity-aware forwarding for TCP and framed UDP streams.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf, copy_bidirectional_with_sizes};
use tokio::time::Instant;

use super::meter::Meter;
use crate::CoreError;
use crate::tcp::pacing::{Activity, RELAY_BUFFER_BYTES, RateBuckets, copy_with_payload, with_idle};

struct Counted<'a, S> {
    inner: S,
    clock: Option<&'a Activity>,
    meter: Meter<'a>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(())))
            && buf.filled().len() > before
            && let Some(clock) = self.clock
        {
            clock.record();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(count)) = &result
            && *count > 0
        {
            self.meter.accepted(&buf[..*count]);
            if let Some(clock) = self.clock {
                clock.record();
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Keep the unsplit copy path and its read/write idle clock. Meter each
/// accepted write immediately, even if the other leg fails or is cancelled.
pub(in crate::tunnel_server) async fn copy_bidirectional_counted<A, B>(
    a: &mut A,
    b: &mut B,
    idle: Option<Duration>,
    meter: Meter<'_>,
) -> Result<(), CoreError>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let clock = idle.map(|_| Activity::new(Instant::now()));
    let mut a = Counted {
        inner: a,
        clock: clock.as_ref(),
        meter,
    };
    let mut b = Counted {
        inner: b,
        clock: clock.as_ref(),
        meter,
    };
    let copy = async {
        copy_bidirectional_with_sizes(&mut a, &mut b, RELAY_BUFFER_BYTES, RELAY_BUFFER_BYTES)
            .await?;
        Ok(())
    };
    match idle.zip(clock.as_ref()) {
        Some((idle, clock)) => with_idle(copy, idle, clock).await,
        None => copy.await,
    }
}

/// Paced bidirectional copy between `a` and `b`, debiting `buckets.upload`
/// for `a` -> `b` and `buckets.download` for `b` -> `a`, mirroring
/// `tcp.rs` `relay_buffered`: each side is split into read/write halves,
/// reads go through a [`RELAY_BUFFER_BYTES`] `BufReader`, and the joined
/// copy runs under `with_idle` when an idle timeout is armed (shared
/// [`Activity`]). The split is taken on `&mut *a` / `&mut *b` because
/// callers hold `&mut dyn AsyncStream` / boxed streams rather than the
/// already-split halves `relay_buffered` receives.
pub(in crate::tunnel_server) async fn copy_bidirectional_paced<A, B>(
    a: &mut A,
    b: &mut B,
    buckets: Option<&RateBuckets>,
    idle: Option<Duration>,
    meter: Meter<'_>,
) -> Result<(), CoreError>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let (a_read, mut a_write) = tokio::io::split(&mut *a);
    let (b_read, mut b_write) = tokio::io::split(&mut *b);
    let mut a_buf = BufReader::with_capacity(RELAY_BUFFER_BYTES, a_read);
    let mut b_buf = BufReader::with_capacity(RELAY_BUFFER_BYTES, b_read);
    let activity = idle.map(|_| Activity::new(Instant::now()));
    let mut a_to_b = meter;
    let mut b_to_a = meter;
    let upload = copy_with_payload(
        &mut a_buf,
        &mut b_write,
        activity.as_ref(),
        |bytes| a_to_b.accepted(bytes),
        buckets.map(|b| b.upload.clone()),
    );
    let download = copy_with_payload(
        &mut b_buf,
        &mut a_write,
        activity.as_ref(),
        |bytes| b_to_a.accepted(bytes),
        buckets.map(|b| b.download.clone()),
    );
    let relay = async { tokio::try_join!(upload, download) };
    let result = match idle.zip(activity.as_ref()) {
        Some((idle, activity)) => with_idle(relay, idle, activity).await,
        None => relay.await,
    };
    result.map(|_| ())
}
