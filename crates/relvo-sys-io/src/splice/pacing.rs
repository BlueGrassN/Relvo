use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::tcp::{ReadHalf, WriteHalf},
    task::consume_budget,
};

use super::{
    Activity, Future, IdleWindow, PipePool, RelayIo, RelayOptions, SpliceStats, TcpStream,
    WriteProgress, io, run_relay,
};

/// Bounded buffered-copy chunk. A pipe lease is retried between chunks, so
/// a busy (or zero) pool downgrades only the chunks moved under contention.
const COPY_CHUNK: usize = 32 * 1024;

/// Direction of a byte reservation, relative to the relay's socket arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayDirection {
    AtoB,
    BtoA,
}

/// A bounded reservation. Supply `None` for unlimited quota. For a debit,
/// capture its bucket and configuration generation in the refund callback.
/// Under the bucket lock, refund only the matching generation, up to capacity.
/// The issuer owns any debit until its acquire future hands over this grant.
#[must_use]
pub struct RelayGrant<R: FnOnce(usize)> {
    remaining: usize,
    refund: Option<R>,
}

impl<R: FnOnce(usize)> RelayGrant<R> {
    pub fn new(bytes: usize, refund: Option<R>) -> Self {
        Self {
            remaining: bytes,
            refund,
        }
    }

    /// Counts `used` bytes against this grant and immediately refunds any
    /// unused remainder through the refund callback (exactly once).
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn settle_used(&mut self, used: usize) {
        self.remaining = self.remaining.saturating_sub(used);
        let empty = Self {
            remaining: 0,
            refund: None,
        };
        let old = std::mem::replace(self, empty);
        drop(old);
    }
}

impl<R: FnOnce(usize)> Drop for RelayGrant<R> {
    fn drop(&mut self) {
        if self.remaining > 0
            && let Some(refund) = self.refund.take()
        {
            refund(self.remaining);
        }
    }
}

/// Relays TCP with independent grants in `1..=max_bytes` for each direction.
/// Invalid sizes fail with `InvalidData`. The idle timeout includes quota waits.
pub async fn splice_bidirectional_tcp_paced<F, Fut, R>(
    a: TcpStream,
    b: TcpStream,
    prefix_a_to_b: &[u8],
    prefix_b_to_a: &[u8],
    pool: &PipePool,
    idle_timeout: Option<IdleWindow>,
    acquire: F,
) -> io::Result<SpliceStats>
where
    F: Fn(RelayDirection, usize) -> Fut,
    Fut: Future<Output = io::Result<RelayGrant<R>>>,
    R: FnOnce(usize),
{
    splice_bidirectional_tcp_paced_with_options(
        a,
        b,
        prefix_a_to_b,
        prefix_b_to_a,
        pool,
        RelayOptions {
            idle_timeout,
            on_write: None,
        },
        acquire,
    )
    .await
}

/// Like [`splice_bidirectional_tcp_paced`] with progress for destination
/// writes. Grant sizes may exceed actual writes and never drive the observer.
pub async fn splice_bidirectional_tcp_paced_with_options<F, Fut, R>(
    mut a: TcpStream,
    mut b: TcpStream,
    prefix_a_to_b: &[u8],
    prefix_b_to_a: &[u8],
    pool: &PipePool,
    options: RelayOptions<'_>,
    acquire: F,
) -> io::Result<SpliceStats>
where
    F: Fn(RelayDirection, usize) -> Fut,
    Fut: Future<Output = io::Result<RelayGrant<R>>>,
    R: FnOnce(usize),
{
    a.set_nodelay(true)?;
    b.set_nodelay(true)?;
    let activity = options.idle_timeout.map(Activity::new);
    let [upload, download] = options.directions(activity.as_ref());
    let (a_read, a_write) = a.split();
    let (b_read, b_write) = b.split();
    let grant = |direction| Grant {
        direction,
        reservation: RelayGrant::new(0, None),
        acquire: &acquire,
    };
    let relay = async {
        let ((a_to_b, ab_copy), (b_to_a, ba_copy)) = tokio::try_join!(
            direction(
                a_read,
                b_write,
                prefix_a_to_b,
                pool,
                upload,
                grant(upload.direction),
            ),
            direction(
                b_read,
                a_write,
                prefix_b_to_a,
                pool,
                download,
                grant(download.direction),
            ),
        )?;
        Ok(SpliceStats {
            a_to_b,
            b_to_a,
            fallback_used: ab_copy || ba_copy,
        })
    };
    run_relay(relay, activity.as_ref()).await
}

struct Grant<'a, F, R: FnOnce(usize)> {
    direction: RelayDirection,
    reservation: RelayGrant<R>,
    acquire: &'a F,
}

impl<F, Fut, R> Grant<'_, F, R>
where
    F: Fn(RelayDirection, usize) -> Fut,
    Fut: Future<Output = io::Result<RelayGrant<R>>>,
    R: FnOnce(usize),
{
    fn release_reservation(&mut self) {
        self.reservation = RelayGrant::new(0, None);
    }

    async fn available(&mut self, max_bytes: usize) -> io::Result<usize> {
        if self.reservation.remaining == 0 {
            let grant = (self.acquire)(self.direction, max_bytes).await?;
            if !(1..=max_bytes).contains(&grant.remaining) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "relay byte grant outside requested range",
                ));
            }
            self.reservation = grant;
        }
        Ok(self.reservation.remaining.min(max_bytes))
    }

    async fn write(
        &mut self,
        writer: &mut RelayIo<'_, WriteHalf<'_>>,
        mut bytes: &[u8],
    ) -> io::Result<()> {
        while !bytes.is_empty() {
            let limit = self.available(bytes.len().min(COPY_CHUNK)).await?;
            let written = writer.write(&bytes[..limit]).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.reservation.remaining -= written;
            bytes = &bytes[written..];
        }
        self.reservation = RelayGrant::new(0, None);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl<F, Fut, R> super::linux::SpliceBudget for Grant<'_, F, R>
where
    F: Fn(RelayDirection, usize) -> Fut,
    Fut: Future<Output = io::Result<RelayGrant<R>>>,
    R: FnOnce(usize),
{
    async fn limit(&mut self, source: &TcpStream, chunk: usize) -> io::Result<usize> {
        // Tokio readiness can indicate EOF, or be stale. A non-consuming peek
        // confirms ordinary data before waiting on the next reservation.
        if source.peek(&mut [0]).await? == 0 {
            return Ok(0);
        }
        self.available(chunk).await
    }

    fn consume(&mut self, bytes: usize) {
        // After settle() the drain-side consume() calls are accounting
        // no-ops; saturating keeps them safe instead of underflowing.
        self.reservation.remaining = self.reservation.remaining.saturating_sub(bytes);
    }

    fn settle(&mut self, used: usize) {
        self.reservation.settle_used(used);
    }

    fn release(&mut self) {
        self.release_reservation();
    }
}

async fn direction<F, Fut, R>(
    mut source: ReadHalf<'_>,
    destination: WriteHalf<'_>,
    prefix: &[u8],
    pool: &PipePool,
    progress: WriteProgress<'_>,
    mut grant: Grant<'_, F, R>,
) -> io::Result<(u64, bool)>
where
    F: Fn(RelayDirection, usize) -> Fut,
    Fut: Future<Output = io::Result<RelayGrant<R>>>,
    R: FnOnce(usize),
{
    let mut writer = RelayIo {
        inner: destination,
        progress,
        prefix: &[],
    };
    grant.write(&mut writer, prefix).await?;
    // A zero pipe budget (or a non-Linux target) never splices; otherwise
    // splice is re-attempted between buffered chunks. Pacing accounting is
    // unchanged: `splice_ready` settles its reservation per splice chunk,
    // and a splice-to-copy transition keeps the live reservation for the
    // copy writes that follow it.
    let splice_enabled = cfg!(target_os = "linux") && pool.max_cached() != 0;
    let mut sent = prefix.len() as u64;
    #[cfg(target_os = "linux")]
    let mut fallback_used = !splice_enabled;
    #[cfg(not(target_os = "linux"))]
    let fallback_used = !splice_enabled;
    // Allocated lazily on the first fallback chunk so the pure-splice path
    // pays no copy buffer.
    let mut fallback_buffer: Vec<u8> = Vec::new();
    loop {
        #[cfg(target_os = "linux")]
        if splice_enabled {
            let (spliced, needs_copy) = super::linux::splice_ready(
                source.as_ref(),
                writer.inner.as_ref(),
                pool,
                progress,
                &mut grant,
            )
            .await?;
            sent += spliced;
            if !needs_copy {
                break;
            }
            fallback_used = true;
        }
        if fallback_buffer.is_empty() {
            fallback_buffer = vec![0; COPY_CHUNK];
        }
        let read = source.read(&mut fallback_buffer).await?;
        if read == 0 {
            break;
        }
        grant.write(&mut writer, &fallback_buffer[..read]).await?;
        sent += read as u64;
        consume_budget().await;
    }
    // Refund any reservation preserved across a splice-to-copy transition
    // before the potentially slow shutdown, so sibling connections are not
    // starved by an already-finished direction.
    grant.release_reservation();
    writer.shutdown().await?;
    Ok((sent, fallback_used))
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        future::{Future, ready},
        io,
        sync::Arc,
        time::Duration,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    use super::{PipePool, RelayGrant, SpliceStats, splice_bidirectional_tcp_paced};

    type PlainGrant = RelayGrant<fn(usize)>;

    #[test]
    fn settle_used_refunds_excess_immediately_once() {
        let refunded = Cell::new(0_usize);
        let mut grant = RelayGrant::new(100, Some(|unused| refunded.set(unused)));
        grant.settle_used(30);
        assert_eq!(refunded.get(), 70);
        assert_eq!(grant.remaining, 0);
        drop(grant);
        assert_eq!(refunded.get(), 70, "excess must not be refunded twice");
    }

    #[test]
    fn settle_used_refunds_nothing_when_fully_consumed() {
        let refunded = Cell::new(0_usize);
        let mut grant = RelayGrant::new(4, Some(|unused| refunded.set(unused)));
        grant.settle_used(4);
        assert_eq!(refunded.get(), 0);
        grant.settle_used(4);
        assert_eq!(refunded.get(), 0);
        assert_eq!(grant.remaining, 0);
    }

    #[test]
    fn settle_used_saturates_when_used_exceeds_remaining() {
        let refunded = Cell::new(0_usize);
        let mut grant = RelayGrant::new(2, Some(|unused| refunded.set(unused)));
        grant.settle_used(9);
        assert_eq!(refunded.get(), 0);
        assert_eq!(grant.remaining, 0);
    }

    fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { timeout(Duration::from_secs(20), test).await.unwrap() });
    }

    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, (relay_end, _)) = tokio::try_join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        )
        .unwrap();
        (peer, relay_end)
    }

    fn pattern(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| seed.wrapping_add(u8::try_from(index % 251).unwrap()))
            .collect()
    }

    async fn exchange(sender: &mut TcpStream, receiver: &mut TcpStream, payload: &[u8]) {
        let mut collected = vec![0; payload.len()];
        let (sent, read) = tokio::join!(
            sender.write_all(payload),
            receiver.read_exact(&mut collected),
        );
        sent.unwrap();
        read.unwrap();
        assert!(collected == payload, "paced relay changed bytes");
    }

    #[test]
    fn busy_pool_paced_fallback_relays_and_retries_splice_between_chunks() {
        run(async {
            let pool = Arc::new(PipePool::new(1, 4096));
            // Hold the only pipe: the first transfer must fall back to
            // buffered chunks (reusing the live pacing reservation), and
            // the lease must be retried at later chunk boundaries.
            #[cfg(target_os = "linux")]
            let held = pool.try_lease().unwrap().unwrap();
            let (mut client, a) = socket_pair().await;
            let (mut target, b) = socket_pair().await;
            let pool_for_relay = pool.clone();
            let relay_task = tokio::spawn(async move {
                splice_bidirectional_tcp_paced(a, b, b"", b"", &pool_for_relay, None, |_, max| {
                    ready(Ok::<PlainGrant, io::Error>(PlainGrant::new(max, None)))
                })
                .await
            });
            let first = pattern(0x11, 70_000);
            exchange(&mut client, &mut target, &first).await;
            #[cfg(target_os = "linux")]
            drop(held);
            let second = pattern(0x77, 70_000);
            exchange(&mut client, &mut target, &second).await;
            let reply = pattern(0x33, 40_000);
            exchange(&mut target, &mut client, &reply).await;
            client.shutdown().await.unwrap();
            assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
            target.shutdown().await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            let stats: SpliceStats = relay_task.await.unwrap().unwrap();
            assert_eq!(stats.a_to_b, (first.len() + second.len()) as u64);
            assert_eq!(stats.b_to_a, reply.len() as u64);
            assert!(stats.fallback_used, "held lease must force fallback");
            assert_eq!(pool.in_use(), 0, "finished relay retained a pipe");
        });
    }
}
