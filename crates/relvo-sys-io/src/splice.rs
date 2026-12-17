use std::{
    future::Future,
    io,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::AsyncWrite,
    net::TcpStream,
    time::{Instant, sleep},
};

use crate::pipe_pool::PipePool;

#[cfg(target_os = "linux")]
mod linux;
mod pacing;
pub use pacing::{
    RelayDirection, RelayGrant, splice_bidirectional_tcp_paced,
    splice_bidirectional_tcp_paced_with_options,
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SpliceStats {
    pub a_to_b: u64,
    pub b_to_a: u64,
    pub fallback_used: bool,
}

/// Idle window for a splice relay: the relay fails with `TimedOut` when no
/// bytes have been forwarded in either direction for `timeout`.
/// `already_elapsed` seeds the age of the current window when a prior
/// relay stage (e.g. late peek) already consumed part of it; every
/// successful write restarts the full `timeout`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleWindow {
    timeout: Duration,
    already_elapsed: Duration,
}

impl IdleWindow {
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            already_elapsed: Duration::ZERO,
        }
    }

    #[must_use]
    pub fn with_already_elapsed(timeout: Duration, already_elapsed: Duration) -> Self {
        Self {
            timeout,
            already_elapsed,
        }
    }
}

/// Per-relay hooks. The optional observer is called synchronously after each
/// successful destination write (including prefixes and pipe drains). No byte
/// is published for a read, a reservation or an undrained pipe. The observer
/// must not block. On success the returned totals already include these bytes.
#[derive(Clone, Copy, Default)]
pub struct RelayOptions<'a> {
    pub idle_timeout: Option<IdleWindow>,
    pub on_write: Option<&'a (dyn Fn(RelayDirection, usize) + Sync)>,
}

#[derive(Clone, Copy)]
struct WriteProgress<'a> {
    activity: Option<&'a Activity>,
    direction: RelayDirection,
    on_write: Option<&'a (dyn Fn(RelayDirection, usize) + Sync)>,
}

impl RelayOptions<'_> {
    fn directions<'a>(&'a self, activity: Option<&'a Activity>) -> [WriteProgress<'a>; 2] {
        [RelayDirection::AtoB, RelayDirection::BtoA].map(|direction| WriteProgress {
            activity,
            direction,
            on_write: self.on_write,
        })
    }
}

impl WriteProgress<'_> {
    fn record(self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if let Some(activity) = self.activity {
            activity.record();
        }
        if let Some(on_write) = self.on_write {
            on_write(self.direction, bytes);
        }
    }
}

/// Relays both TCP directions independently until their write halves close.
/// The byte totals include the supplied prefixes. A configured idle timeout
/// measures time since the last bytes forwarded in either direction.
pub async fn splice_bidirectional_tcp(
    a: TcpStream,
    b: TcpStream,
    prefix_a_to_b: &[u8],
    prefix_b_to_a: &[u8],
    pool: &PipePool,
    idle_timeout: Option<IdleWindow>,
) -> io::Result<SpliceStats> {
    splice_bidirectional_tcp_with_options(
        a,
        b,
        prefix_a_to_b,
        prefix_b_to_a,
        pool,
        RelayOptions {
            idle_timeout,
            on_write: None,
        },
    )
    .await
}

/// Like [`splice_bidirectional_tcp`] with live, cancellation-safe write progress.
pub async fn splice_bidirectional_tcp_with_options(
    a: TcpStream,
    b: TcpStream,
    prefix_a_to_b: &[u8],
    prefix_b_to_a: &[u8],
    pool: &PipePool,
    options: RelayOptions<'_>,
) -> io::Result<SpliceStats> {
    a.set_nodelay(true)?;
    b.set_nodelay(true)?;
    let activity = options.idle_timeout.map(Activity::new);
    let progress = options.directions(activity.as_ref());
    let relay = async {
        #[cfg(target_os = "linux")]
        if pool.max_cached() != 0 {
            return linux::relay(a, b, prefix_a_to_b, prefix_b_to_a, pool, progress).await;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pool;
        buffered_relay(a, b, prefix_a_to_b, prefix_b_to_a, progress).await
    };
    run_relay(relay, activity.as_ref()).await
}

async fn run_relay(
    relay: impl Future<Output = io::Result<SpliceStats>>,
    activity: Option<&Activity>,
) -> io::Result<SpliceStats> {
    if let Some(activity) = activity {
        // Idle expiry wins over simultaneously-ready relay data: a poll
        // that arrives after the deadline must not resurrect the relay
        // by forwarding buffered bytes and restarting the window.
        tokio::select! {
            biased;
            error = activity.wait_for_idle() => Err(error),
            result = relay => result,
        }
    } else {
        relay.await
    }
}

struct Activity {
    origin: Instant,
    last_write_ms: AtomicU64,
    timeout: Duration,
    age_offset_ms: u64,
}

impl Activity {
    fn new(window: IdleWindow) -> Self {
        Self {
            origin: Instant::now(),
            last_write_ms: AtomicU64::new(0),
            timeout: window.timeout,
            age_offset_ms: u64::try_from(window.already_elapsed.as_millis()).unwrap_or(u64::MAX),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(self.age_offset_ms)
    }

    fn record(&self) {
        // fetch_max keeps the coarse clock monotonic even when two
        // directions race to stamp their latest write.
        self.last_write_ms
            .fetch_max(self.now_ms(), Ordering::Relaxed);
    }

    fn elapsed_since_write(&self) -> Duration {
        Duration::from_millis(
            self.now_ms()
                .saturating_sub(self.last_write_ms.load(Ordering::Relaxed)),
        )
    }

    async fn wait_for_idle(&self) -> io::Error {
        loop {
            let elapsed = self.elapsed_since_write();
            let Some(remaining) = self.timeout.checked_sub(elapsed).filter(|d| !d.is_zero()) else {
                return io::Error::new(io::ErrorKind::TimedOut, "TCP relay idle timeout");
            };
            sleep(remaining).await;
        }
    }
}

struct RelayIo<'a, T> {
    inner: T,
    progress: WriteProgress<'a>,
    prefix: &'a [u8],
}

impl<T: AsyncWrite + Unpin> AsyncWrite for RelayIo<'_, T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(bytes)) = result {
            this.progress.record(bytes);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl tokio::io::AsyncRead for RelayIo<'_, TcpStream> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.prefix.is_empty() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let (prefix, remaining) = this.prefix.split_at(this.prefix.len().min(buf.remaining()));
        buf.put_slice(prefix);
        this.prefix = remaining;
        Poll::Ready(Ok(()))
    }
}

async fn buffered_relay(
    a: TcpStream,
    b: TcpStream,
    prefix_ab: &[u8],
    prefix_ba: &[u8],
    [upload, download]: [WriteProgress<'_>; 2],
) -> io::Result<SpliceStats> {
    // Each wrapper observes writes to its socket, opposite its read prefix.
    let mut a = RelayIo {
        inner: a,
        progress: download,
        prefix: prefix_ab,
    };
    let mut b = RelayIo {
        inner: b,
        progress: upload,
        prefix: prefix_ba,
    };
    let (a_to_b, b_to_a) = tokio::io::copy_bidirectional(&mut a, &mut b).await?;
    Ok(SpliceStats {
        a_to_b,
        b_to_a,
        fallback_used: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_clock_is_monotonic_millis() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let activity = Activity::new(IdleWindow::new(Duration::from_secs(5)));
                assert_eq!(activity.last_write_ms.load(Ordering::Relaxed), 0);
                activity.record();
                let first = activity.last_write_ms.load(Ordering::Relaxed);
                assert!(first < 5_000);
                tokio::time::sleep(Duration::from_millis(2)).await;
                activity.record();
                let second = activity.last_write_ms.load(Ordering::Relaxed);
                assert!(second >= first);
                assert!(activity.elapsed_since_write() < Duration::from_secs(1));
                // A window aged by a prior relay stage starts mid-window,
                // and a fresh write restarts the full window.
                let aged = Activity::new(IdleWindow::with_already_elapsed(
                    Duration::from_secs(5),
                    Duration::from_millis(1200),
                ));
                assert!(aged.elapsed_since_write() >= Duration::from_millis(1200));
                aged.record();
                assert!(aged.elapsed_since_write() < Duration::from_millis(10));
                // A racing stamp must never move the coarse clock backwards.
                activity.last_write_ms.store(u64::MAX, Ordering::Relaxed);
                activity.record();
                assert_eq!(activity.last_write_ms.load(Ordering::Relaxed), u64::MAX);
            });
    }
}
