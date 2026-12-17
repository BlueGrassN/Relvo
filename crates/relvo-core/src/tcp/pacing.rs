//! Per-direction rate buckets for direct TCP relay plus the buffered-copy
//! and idle-alarm helpers shared by `TcpModule` relay paths.
//!
//! The shared buckets live here rather than in `engine` so a `TcpModule` can
//! be driven directly without a `RuleManager`: supply `TcpConfig::rate_buckets`
//! (built by `engine::rates` from the rule's bps fields) or let the module
//! fall back to a per-connection bucket pair built from the raw bps fields.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use relvo_sys_io::{
    IdleWindow, PipePool, RelayDirection, RelayGrant, SpliceStats,
    splice::{RelayOptions, splice_bidirectional_tcp_paced_with_options},
};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep};

use crate::CoreError;
use crate::ratelimit::AtomicTokenBucket;

/// Capacity of the buffered relay's read buffers (32 KiB, per the audit's
/// 32-64 KiB guidance bounded by the low-memory profile).
pub(crate) const RELAY_BUFFER_BYTES: usize = 32 * 1024;

/// One shared bucket per direction: `upload` is client -> target (`AtoB`),
/// `download` is target -> client (`BtoA`). A bps of zero means unlimited.
#[derive(Debug)]
pub struct RateBuckets {
    pub upload: Arc<AtomicTokenBucket>,
    pub download: Arc<AtomicTokenBucket>,
}

impl RateBuckets {
    #[must_use]
    pub fn new(upload_bps: u64, download_bps: u64, burst_bytes: usize) -> Self {
        Self {
            upload: Arc::new(AtomicTokenBucket::new(upload_bps, burst_bytes)),
            download: Arc::new(AtomicTokenBucket::new(download_bps, burst_bytes)),
        }
    }

    /// Relays both directions through `splice_bidirectional_tcp_paced`,
    /// debiting each direction's bucket. Unused reservation is refunded to
    /// the bucket when the grant is dropped (short splice reads, fallback).
    pub async fn relay(
        &self,
        a: TcpStream,
        b: TcpStream,
        prefix_a_to_b: &[u8],
        prefix_b_to_a: &[u8],
        pool: &PipePool,
        idle_window: Option<IdleWindow>,
    ) -> io::Result<SpliceStats> {
        self.relay_with_options(
            a,
            b,
            prefix_a_to_b,
            prefix_b_to_a,
            pool,
            RelayOptions {
                idle_timeout: idle_window,
                on_write: None,
            },
        )
        .await
    }

    pub(crate) async fn relay_with_options(
        &self,
        a: TcpStream,
        b: TcpStream,
        prefix_a_to_b: &[u8],
        prefix_b_to_a: &[u8],
        pool: &PipePool,
        options: RelayOptions<'_>,
    ) -> io::Result<SpliceStats> {
        let upload = self.upload.clone();
        let download = self.download.clone();
        splice_bidirectional_tcp_paced_with_options(
            a,
            b,
            prefix_a_to_b,
            prefix_b_to_a,
            pool,
            options,
            move |direction, max| {
                let bucket = match direction {
                    RelayDirection::AtoB => upload.clone(),
                    RelayDirection::BtoA => download.clone(),
                };
                async move {
                    if bucket.is_unlimited() {
                        return Ok(RelayGrant::new(max, None));
                    }
                    let granted = bucket.acquire_up_to(max).await;
                    Ok(RelayGrant::new(
                        granted,
                        Some(move |unused| bucket.refund(unused)),
                    ))
                }
            },
        )
        .await
    }
}

/// Shared activity clock for the buffered relay paths, mirroring the
/// `relvo-sys-io` splice `Activity`: an `AtomicU64` of elapsed milliseconds
/// since a shared origin instant. Writers `fetch_max` on each successful
/// write; readers `load` and compare lock-free.
pub(crate) struct Activity {
    origin: Instant,
    last_write_ms: AtomicU64,
}

impl Activity {
    pub(crate) fn new(origin: Instant) -> Self {
        Self {
            origin,
            last_write_ms: AtomicU64::new(0),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn record(&self) {
        // fetch_max keeps the coarse clock monotonic even when two
        // directions race to stamp their latest write.
        self.last_write_ms
            .fetch_max(self.now_ms(), Ordering::Relaxed);
    }

    pub(crate) fn elapsed_since_write(&self) -> Duration {
        Duration::from_millis(
            self.now_ms()
                .saturating_sub(self.last_write_ms.load(Ordering::Relaxed)),
        )
    }
}

/// Runs `fut` under an idle alarm shared through `activity`: succeeds only
/// if the deadline `idle` after the last recorded write has not passed, and
/// re-arms whenever a write moved the deadline while the alarm slept.
pub(crate) async fn with_idle<F, T>(
    fut: F,
    idle: Duration,
    activity: &Activity,
) -> Result<T, CoreError>
where
    F: Future<Output = Result<T, CoreError>>,
{
    let alarm = sleep(idle);
    tokio::pin!(alarm, fut);
    std::future::poll_fn(|cx| {
        loop {
            let remaining = idle.saturating_sub(activity.elapsed_since_write());
            if remaining.is_zero() {
                return Poll::Ready(Err(CoreError::Io(io::ErrorKind::TimedOut.into())));
            }
            if alarm.as_mut().poll(cx).is_pending() {
                return fut.as_mut().poll(cx);
            }
            // A successful write moved the deadline while this alarm was asleep.
            alarm.set(sleep(remaining));
        }
    })
    .await
}

/// Outstanding rate-bucket reservation for one buffered direction. The
/// unused remainder is refunded on drop (EOF, error, or cancellation of the
/// copying future), mirroring the splice pacer's `RelayGrant` refund.
struct Grant {
    bucket: Option<Arc<AtomicTokenBucket>>,
    remaining: usize,
}

impl Drop for Grant {
    fn drop(&mut self) {
        if self.remaining > 0 {
            if let Some(bucket) = &self.bucket {
                bucket.refund(self.remaining);
            }
            self.remaining = 0;
        }
    }
}

/// Copies `reader` into `writer` through the reader's buffer, flushing only
/// when the reader reports `Pending` (or at EOF) instead of after every
/// `write()`. `activity` (when armed) is stamped on each successful write so
/// an idle alarm can share the activity clock. When `bucket` is present each
/// write is first debited through `acquire_up_to` (unused grant refunded on
/// exit); with no bucket the copy is unmetered and zero-cost.
#[cfg(test)]
pub(crate) async fn copy_direction(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    activity: Option<&Activity>,
    total: &mut u64,
    bucket: Option<Arc<AtomicTokenBucket>>,
) -> Result<(), CoreError> {
    copy_with_progress(reader, writer, activity, |n| *total += n as u64, bucket).await
}

/// The callback runs in the same poll as each accepted write, before any
/// cancellation point. A read, a quota grant and a flush are not writes.
pub(super) async fn copy_with_progress(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    activity: Option<&Activity>,
    mut record: impl FnMut(usize),
    bucket: Option<Arc<AtomicTokenBucket>>,
) -> Result<(), CoreError> {
    copy_with_payload(
        reader,
        writer,
        activity,
        |bytes| record(bytes.len()),
        bucket,
    )
    .await
}

/// Receivers may also need to exclude RV datagram framing. The slice
/// contains only the bytes accepted by the writer in this poll.
pub(crate) async fn copy_with_payload(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    activity: Option<&Activity>,
    mut record: impl FnMut(&[u8]),
    bucket: Option<Arc<AtomicTokenBucket>>,
) -> Result<(), CoreError> {
    enum Step {
        Acquire(usize),
        Wrote,
        Eof,
    }
    let mut grant = Grant {
        bucket,
        remaining: 0,
    };
    let mut dirty = false;
    let mut chunk_count = 0usize;
    loop {
        let step = std::future::poll_fn(|cx| match Pin::new(&mut *reader).poll_fill_buf(cx) {
            Poll::Pending => {
                if !dirty {
                    return Poll::Pending;
                }
                match Pin::new(&mut *writer).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        dirty = false;
                        Poll::Pending
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Pending => Poll::Pending,
                }
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok([])) => Poll::Ready(Ok(Step::Eof)),
            Poll::Ready(Ok(bytes)) => {
                // Never carry unlimited credit across a pending read or write.
                // A limit may have been enabled while this connection was idle.
                let limit = if grant.remaining != 0 {
                    grant.remaining
                } else if grant.bucket.as_ref().is_some_and(|b| !b.is_unlimited()) {
                    return Poll::Ready(Ok(Step::Acquire(bytes.len().min(RELAY_BUFFER_BYTES))));
                } else {
                    bytes.len()
                };
                let slice = &bytes[..bytes.len().min(limit)];
                match Pin::new(&mut *writer).poll_write(cx, slice) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) => {
                        Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)))
                    }
                    Poll::Ready(Ok(sent)) => {
                        record(&slice[..sent]);
                        Pin::new(&mut *reader).consume(sent);
                        grant.remaining = grant.remaining.saturating_sub(sent);
                        if let Some(activity) = activity {
                            activity.record();
                        }
                        dirty = true;
                        Poll::Ready(Ok(Step::Wrote))
                    }
                }
            }
        })
        .await?;
        match step {
            Step::Eof => break,
            Step::Acquire(bytes) => {
                if let Some(bucket) = &grant.bucket {
                    grant.remaining = bucket.acquire_up_to(bytes).await;
                }
                continue;
            }
            Step::Wrote => {}
        }
        chunk_count += 1;
        if chunk_count >= 64 {
            // Bound work per turn so a ready reader/writer pair cannot
            // starve the executor; yield and resume writing.
            chunk_count = 0;
            tokio::task::yield_now().await;
        }
    }
    writer.flush().await?;
    writer.shutdown().await.map_err(CoreError::from)
}

#[cfg(test)]
mod tests;
