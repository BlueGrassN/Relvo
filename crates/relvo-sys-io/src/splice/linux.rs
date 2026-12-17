use std::os::fd::{AsRawFd, RawFd};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::tcp::{ReadHalf, WriteHalf},
    task::consume_budget,
};

use super::{PipePool, RelayIo, SpliceStats, TcpStream, WriteProgress, io};
use crate::pipe_pool::DEFAULT_PIPE_BYTES;

/// Bounded buffered-copy chunk used while no pipe lease is available.
/// The lease is retried between chunks, so a busy pool downgrades only the
/// chunks moved during contention instead of the rest of the connection.
const FALLBACK_CHUNK: usize = 32 * 1024;

pub(super) async fn relay(
    mut a: TcpStream,
    mut b: TcpStream,
    prefix_ab: &[u8],
    prefix_ba: &[u8],
    pool: &PipePool,
    [upload, download]: [WriteProgress<'_>; 2],
) -> io::Result<SpliceStats> {
    let (a_read, a_write) = a.split();
    let (b_read, b_write) = b.split();
    let ((a_to_b, ab_fallback), (b_to_a, ba_fallback)) = tokio::try_join!(
        direction(a_read, b_write, prefix_ab, pool, upload),
        direction(b_read, a_write, prefix_ba, pool, download),
    )?;
    Ok(SpliceStats {
        a_to_b,
        b_to_a,
        fallback_used: ab_fallback || ba_fallback,
    })
}

async fn direction(
    mut source: ReadHalf<'_>,
    destination: WriteHalf<'_>,
    prefix: &[u8],
    pool: &PipePool,
    progress: WriteProgress<'_>,
) -> io::Result<(u64, bool)> {
    let mut writer = RelayIo {
        inner: destination,
        progress,
        prefix: &[],
    };
    writer.write_all(prefix).await?;
    let mut sent = prefix.len() as u64;
    let mut fallback_used = false;
    // Allocated lazily on the first fallback chunk so the pure-splice path
    // pays no copy buffer.
    let mut fallback_buffer: Vec<u8> = Vec::new();
    loop {
        let (spliced, needs_copy) = splice_ready(
            source.as_ref(),
            writer.inner.as_ref(),
            pool,
            progress,
            &mut Unlimited,
        )
        .await?;
        sent += spliced;
        if !needs_copy {
            break;
        }
        fallback_used = true;
        // Move one bounded chunk through buffered copy (honouring the same
        // EOF/half-close contract as `splice_ready`: a zero read is EOF),
        // then retry the pipe lease at the next chunk boundary. Each
        // iteration either breaks or makes progress, so this cannot spin.
        if fallback_buffer.is_empty() {
            fallback_buffer = vec![0; FALLBACK_CHUNK];
        }
        let read = source.read(&mut fallback_buffer).await?;
        if read == 0 {
            break;
        }
        writer.write_all(&fallback_buffer[..read]).await?;
        sent += read as u64;
        consume_budget().await;
    }
    writer.shutdown().await?;
    Ok((sent, fallback_used))
}

pub(super) trait SpliceBudget {
    /// Called after readability, before leasing a pipe. Zero signals verified EOF.
    async fn limit(&mut self, source: &TcpStream, chunk: usize) -> io::Result<usize>;
    fn consume(&mut self, bytes: usize);
    /// Called once a source-to-pipe transfer completes, before the pipe is
    /// drained to the destination. Budgets with a reservation refund any
    /// unused quota matching the shortfall here, instead of holding it
    /// across the potentially slow drain. Default is a no-op.
    fn settle(&mut self, _used: usize) {}
    fn release(&mut self) {}
}

struct Unlimited;

impl SpliceBudget for Unlimited {
    fn limit(&mut self, _: &TcpStream, chunk: usize) -> impl Future<Output = io::Result<usize>> {
        std::future::ready(Ok(chunk))
    }

    fn consume(&mut self, _: usize) {}
}

/// Returns the bytes sent and whether to resume at the current stream
/// offset using buffered copy. Switching is safe only at an empty pipe.
pub(super) async fn splice_ready(
    source: &TcpStream,
    destination: &TcpStream,
    pool: &PipePool,
    progress: WriteProgress<'_>,
    budget: &mut impl SpliceBudget,
) -> io::Result<(u64, bool)> {
    let chunk = match pool.pipe_bytes() {
        0 => DEFAULT_PIPE_BYTES,
        requested => requested.min(DEFAULT_PIPE_BYTES),
    };
    let mut sent = 0;
    loop {
        budget.release();
        source.readable().await?;
        let limit = budget.limit(source, chunk).await?;
        if limit == 0 {
            budget.release();
            return Ok((sent, false));
        }
        let mut lease = match pool.try_lease() {
            Ok(Some(lease)) => lease,
            // On a buffered fallback the paced caller reuses the live
            // reservation for its copy writes and refunds any leftover
            // itself, so it must not be released here.
            Ok(None) => return Ok((sent, true)),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOSYS)
                ) =>
            {
                return Ok((sent, true));
            }
            Err(error) => return Err(error),
        };
        let (read_fd, write_fd) = lease.fds()?;
        let mut pending = match source.try_io(Interest::READABLE, || {
            resolve_source_read(
                move_bytes(source.as_raw_fd(), write_fd, limit),
                || peek_tcp(source),
                || move_bytes(source.as_raw_fd(), write_fd, limit),
            )
        }) {
            Ok(SourceRead::Eof) => {
                budget.release();
                return Ok((sent, false));
            }
            // Buffered fallbacks (urgent-data stall or unsupported splice
            // with an empty pipe) keep the paced reservation for the
            // caller's copy writes; see the busy-pool arm above.
            Ok(SourceRead::Buffered) => return Ok((sent, true)),
            Ok(SourceRead::Spliced(bytes)) => bytes,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => {
                lease.mark_poisoned();
                budget.release();
                return Err(error);
            }
        };
        lease.set_pending(pending);
        // The transferred bytes are already counted against the grant.
        // Refund any short-read excess now, before the slow pipe drain,
        // instead of holding it across writes and consume_budget().
        budget.settle(pending);
        while pending > 0 {
            // Keep pending bytes private until drained or cancelled. The entire
            // pipe payload already fits the current grant. Errors here keep
            // the original path: the lease drops its undrained pipe instead
            // of falling back, because buffered copy cannot replay bytes
            // already moved out of the source socket.
            let written = destination
                .async_io(Interest::WRITABLE, || {
                    move_bytes(read_fd, destination.as_raw_fd(), pending)
                })
                .await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            pending -= written;
            lease.set_pending(pending);
            budget.consume(written);
            sent += written as u64;
            progress.record(written);
        }
        drop(lease);
        consume_budget().await;
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SourceRead {
    Eof,
    Buffered,
    Spliced(usize),
}

fn is_unsupported_splice_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOSYS | libc::EPERM | libc::EINVAL | libc::EOPNOTSUPP)
    )
}

fn resolve_source_read(
    result: io::Result<usize>,
    probe: impl FnOnce() -> io::Result<usize>,
    retry: impl FnOnce() -> io::Result<usize>,
) -> io::Result<SourceRead> {
    match result {
        Ok(bytes) if bytes > 0 => return Ok(SourceRead::Spliced(bytes)),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
        // The pipe is still empty here (pending == 0), so an unsupported or
        // policy-blocked splice loses nothing by falling back to buffered
        // copy. Bytes already in the pipe take the error path instead.
        Err(error) if is_unsupported_splice_error(&error) => {
            return Ok(SourceRead::Buffered);
        }
        Err(error) => return Err(error),
    }

    // At a TCP urgent-data boundary, splice can stall with ordinary bytes
    // queued. Only the ordinary receive result may signal EOF or cause
    // try_io to clear read readiness. Peek leaves bytes for buffered copy.
    if probe()? == 0 {
        return Ok(SourceRead::Eof);
    }

    // A peekable byte does not prove an urgent-data stall: an ordinary
    // segment may have arrived between the EAGAIN/zero splice and the peek.
    // Retry splice once; only a still-empty result confirms the stall and
    // justifies falling back to buffered copy for this chunk. The caller
    // retries splice at the next chunk boundary.
    match retry() {
        Ok(bytes) if bytes > 0 => Ok(SourceRead::Spliced(bytes)),
        Ok(_) => Ok(SourceRead::Buffered),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(SourceRead::Buffered),
        Err(error) if is_unsupported_splice_error(&error) => Ok(SourceRead::Buffered),
        Err(error) => Err(error),
    }
}

#[allow(unsafe_code)]
fn peek_tcp(socket: &TcpStream) -> io::Result<usize> {
    let fd = socket.as_raw_fd();
    let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
    let mut byte = 0_u8;
    loop {
        // SAFETY: socket keeps fd open and recv can write one byte to byte.
        let result = unsafe { libc::recv(fd, (&raw mut byte).cast(), 1, flags) };
        if let Ok(bytes) = usize::try_from(result) {
            return Ok(bytes);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[allow(unsafe_code)]
fn move_bytes(from: RawFd, to: RawFd, bytes: usize) -> io::Result<usize> {
    loop {
        // SAFETY: callers keep the pipe lease and Tokio sockets alive, use
        // a pipe as one endpoint, and leave both offsets unspecified.
        let transferred = unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                bytes,
                libc::SPLICE_F_NONBLOCK,
            )
        };
        if let Ok(transferred) = usize::try_from(transferred) {
            return Ok(transferred);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{future::Future, sync::Arc, time::Duration};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        task::JoinHandle,
        time::timeout,
    };

    use super::{PipePool, SourceRead, SpliceStats, io, relay, resolve_source_read};
    use crate::splice::RelayOptions;

    fn would_block() -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }

    fn raw(errno: libc::c_int) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(errno))
    }

    #[test]
    fn zero_requires_ordinary_tcp_confirmation() {
        assert_eq!(
            resolve_source_read(Ok(0), || Ok(1), would_block).unwrap(),
            SourceRead::Buffered
        );
        assert_eq!(
            resolve_source_read(Ok(0), || Ok(0), || unreachable!()).unwrap(),
            SourceRead::Eof
        );
        let error = resolve_source_read(Ok(0), would_block, || unreachable!()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn would_block_is_resolved_by_ordinary_tcp_state() {
        // Bytes arriving between the EAGAIN and the peek are spliced by the
        // retry instead of causing a permanent buffered downgrade.
        assert_eq!(
            resolve_source_read(would_block(), || Ok(1), || Ok(3)).unwrap(),
            SourceRead::Spliced(3)
        );
        // Only a still-empty retry confirms the urgent-data stall.
        assert_eq!(
            resolve_source_read(would_block(), || Ok(1), || Ok(0)).unwrap(),
            SourceRead::Buffered
        );
        assert_eq!(
            resolve_source_read(would_block(), || Ok(1), would_block).unwrap(),
            SourceRead::Buffered
        );
        assert_eq!(
            resolve_source_read(would_block(), || Ok(0), || unreachable!()).unwrap(),
            SourceRead::Eof
        );
        let error = resolve_source_read(would_block(), would_block, || unreachable!()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(
            resolve_source_read(Ok(2), || unreachable!(), || unreachable!()).unwrap(),
            SourceRead::Spliced(2)
        );
    }

    #[test]
    fn unsupported_splice_errors_fall_back_at_empty_pipe() {
        for errno in [libc::ENOSYS, libc::EPERM, libc::EINVAL, libc::EOPNOTSUPP] {
            assert_eq!(
                resolve_source_read(raw(errno), || unreachable!(), || unreachable!()).unwrap(),
                SourceRead::Buffered,
                "errno {errno} must fall back losslessly while pending == 0"
            );
        }
        // The retry after a peeked byte falls back the same way.
        assert_eq!(
            resolve_source_read(would_block(), || Ok(1), || raw(libc::EOPNOTSUPP)).unwrap(),
            SourceRead::Buffered
        );
    }

    #[test]
    fn other_splice_errors_still_propagate() {
        let error =
            resolve_source_read(raw(libc::EIO), || unreachable!(), || unreachable!()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        let error = resolve_source_read(would_block(), || Ok(1), || raw(libc::EIO)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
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
        assert!(collected == payload, "relayed bytes differ");
    }

    async fn finish(
        mut client: TcpStream,
        mut target: TcpStream,
        relay_task: JoinHandle<io::Result<SpliceStats>>,
    ) -> SpliceStats {
        client.shutdown().await.unwrap();
        assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
        target.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        relay_task.await.unwrap().unwrap()
    }

    #[test]
    fn busy_pool_fallback_relays_and_retries_splice_between_chunks() {
        run(async {
            let pool = Arc::new(PipePool::new(1, 4096));
            // Hold the pool's only pipe so the first transfer cannot splice:
            // it must move through bounded fallback chunks instead.
            let held = pool.try_lease().unwrap().unwrap();
            let (mut client, a) = socket_pair().await;
            let (mut target, b) = socket_pair().await;
            let pool_for_relay = pool.clone();
            let relay_task = tokio::spawn(async move {
                relay(
                    a,
                    b,
                    b"",
                    b"",
                    &pool_for_relay,
                    RelayOptions::default().directions(None),
                )
                .await
            });
            let first = pattern(0x11, 70_000);
            exchange(&mut client, &mut target, &first).await;
            drop(held);
            // The lease is retried at chunk boundaries, so the next
            // transfer can splice again now that the pool is free.
            let second = pattern(0x77, 70_000);
            exchange(&mut client, &mut target, &second).await;
            let reply = pattern(0x33, 40_000);
            exchange(&mut target, &mut client, &reply).await;
            let stats = finish(client, target, relay_task).await;
            assert_eq!(stats.a_to_b, (first.len() + second.len()) as u64);
            assert_eq!(stats.b_to_a, reply.len() as u64);
            assert!(stats.fallback_used, "held lease must force fallback");
            assert_eq!(pool.in_use(), 0, "finished relay retained a pipe");
        });
    }

    #[test]
    fn zero_pipe_budget_still_relays_every_byte() {
        run(async {
            let pool = Arc::new(PipePool::new(0, 4096));
            let (mut client, a) = socket_pair().await;
            let (mut target, b) = socket_pair().await;
            let pool_for_relay = pool.clone();
            let relay_task = tokio::spawn(async move {
                relay(
                    a,
                    b,
                    b"",
                    b"",
                    &pool_for_relay,
                    RelayOptions::default().directions(None),
                )
                .await
            });
            let forward = pattern(0x55, 70_000);
            exchange(&mut client, &mut target, &forward).await;
            let reply = pattern(0x2a, 33_000);
            exchange(&mut target, &mut client, &reply).await;
            let stats = finish(client, target, relay_task).await;
            assert_eq!(stats.a_to_b, forward.len() as u64);
            assert_eq!(stats.b_to_a, reply.len() as u64);
            assert!(stats.fallback_used);
            assert_eq!(pool.in_use(), 0);
            assert_eq!(pool.total_created(), 0);
        });
    }
}
