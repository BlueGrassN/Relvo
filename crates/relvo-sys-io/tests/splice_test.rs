use std::future::Future;
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use relvo_sys_io::{
    IdleWindow, PipePool, SpliceStats, ignore_sigpipe, raise_nofile_limit, splice_bidirectional_tcp,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

// All cases in this binary share one process FD table and signal disposition.
static TEST_LOCK: Mutex<()> = Mutex::new(());
const PIPE_BYTES: usize = 256 * 1024;
const TEST_TIMEOUT: Duration = Duration::from_secs(20);

fn run(test: impl Future<Output = ()>) {
    let _serial = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { timeout(TEST_TIMEOUT, test).await.unwrap() });
}

async fn socket_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (peer, (proxy, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept(),
    )
    .unwrap();
    (peer, proxy)
}

fn check_payload(received: &[u8], prefix: &[u8], payload: &[u8]) {
    assert_eq!(received.len(), prefix.len() + payload.len());
    assert_eq!(&received[..prefix.len()], prefix);
    assert!(
        &received[prefix.len()..] == payload,
        "transferred payload differs"
    );
}

async fn round_trip(
    pool: &PipePool,
    prefix_ab: &[u8],
    prefix_ba: &[u8],
    payload_ab: &[u8],
    payload_ba: &[u8],
) -> SpliceStats {
    let (mut peer_a, a) = socket_pair().await;
    let (mut peer_b, b) = socket_pair().await;
    let (mut a_read, mut a_write) = peer_a.split();
    let (mut b_read, mut b_write) = peer_b.split();
    let mut received_ab = Vec::new();
    let mut received_ba = Vec::new();
    let (stats, (), (), _, _) = tokio::try_join!(
        splice_bidirectional_tcp(a, b, prefix_ab, prefix_ba, pool, None),
        async {
            a_write.write_all(payload_ab).await?;
            a_write.shutdown().await
        },
        async {
            b_write.write_all(payload_ba).await?;
            b_write.shutdown().await
        },
        a_read.read_to_end(&mut received_ba),
        b_read.read_to_end(&mut received_ab),
    )
    .unwrap();
    check_payload(&received_ab, prefix_ab, payload_ab);
    check_payload(&received_ba, prefix_ba, payload_ba);
    assert_eq!(stats.a_to_b, (prefix_ab.len() + payload_ab.len()) as u64);
    assert_eq!(stats.b_to_a, (prefix_ba.len() + payload_ba.len()) as u64);
    stats
}

#[test]
fn test_ignore_sigpipe_and_rlimit() {
    run(async {
        ignore_sigpipe().unwrap();
        #[cfg(unix)]
        {
            let before = raise_nofile_limit(0).unwrap();
            let raised = raise_nofile_limit(65_536).unwrap();
            assert!(raised.soft > 0 && raised.hard >= raised.soft);
            assert_eq!(raised.hard, before.hard);
            let target = before.soft.max(65_536.min(before.hard));
            assert!(
                raised.soft == target || raised.soft == before.soft,
                "expected the capped limit or the unchanged limit after EPERM",
            );
            assert_eq!(raise_nofile_limit(0).unwrap(), raised);
            eprintln!(
                "RLIMIT_NOFILE soft {} -> {}, hard {}",
                before.soft, raised.soft, raised.hard
            );
        }
        #[cfg(not(unix))]
        assert!(raise_nofile_limit(65_536).is_ok());
    });
}

#[test]
fn test_pipe_bytes_clamped_to_splice_chunk_limit() {
    // splice never transfers more than PIPE_BYTES per chunk, so larger
    // requests are clamped instead of wasting kernel pipe quota.
    assert_eq!(PipePool::new(1, usize::MAX).pipe_bytes(), PIPE_BYTES);
    assert_eq!(PipePool::new(1, PIPE_BYTES + 1).pipe_bytes(), PIPE_BYTES);
    assert_eq!(PipePool::new(1, PIPE_BYTES).pipe_bytes(), PIPE_BYTES);
    assert_eq!(PipePool::new(1, 4096).pipe_bytes(), 4096);
    assert_eq!(PipePool::new(1, 0).pipe_bytes(), 0);
}

#[test]
fn test_splice_bidirectional_large_payload_and_prefix() {
    run(async {
        let payload_ab: Vec<_> = (0_u8..=250).cycle().take(10 * 1024 * 1024 + 31).collect();
        let payload_ba: Vec<_> = (1_u8..=233)
            .rev()
            .cycle()
            .take(10 * 1024 * 1024 + 17)
            .collect();
        let pool = PipePool::new(4, PIPE_BYTES);
        let stats = round_trip(
            &pool,
            b"ingress-prefix",
            b"upstream-prefix",
            &payload_ab,
            &payload_ba,
        )
        .await;
        assert_eq!(stats.fallback_used, !cfg!(target_os = "linux"));
    });
}

#[test]
fn test_splice_propagates_half_close_before_reverse_reply() {
    run(async {
        let pool = PipePool::new(2, PIPE_BYTES);
        let (mut peer_a, a) = socket_pair().await;
        let (mut peer_b, b) = socket_pair().await;
        let (stats, (), ()) = tokio::try_join!(
            splice_bidirectional_tcp(a, b, b"prefix ", b"", &pool, None),
            async {
                peer_a.write_all(b"request").await?;
                peer_a.shutdown().await?;
                let mut received = Vec::new();
                peer_a.read_to_end(&mut received).await?;
                assert_eq!(received, b"reply after EOF");
                Ok(())
            },
            async {
                let mut received = Vec::new();
                peer_b.read_to_end(&mut received).await?;
                assert_eq!(received, b"prefix request");
                peer_b.write_all(b"reply after EOF").await?;
                peer_b.shutdown().await
            },
        )
        .unwrap();
        assert_eq!((stats.a_to_b, stats.b_to_a), (14, 15));
    });
}

#[test]
fn test_splice_idle_timeout_and_disabled_budget_fallback() {
    run(async {
        let pool = PipePool::new(0, PIPE_BYTES);
        let stats = round_trip(&pool, b"a", b"b", b"abc", b"xyz").await;
        assert!(stats.fallback_used);

        for max_cached in [0, 2] {
            let pool = PipePool::new(max_cached, PIPE_BYTES);
            let (_peer_a, a) = socket_pair().await;
            let (_peer_b, b) = socket_pair().await;
            let result = timeout(
                Duration::from_secs(2),
                splice_bidirectional_tcp(
                    a,
                    b,
                    b"",
                    b"",
                    &pool,
                    Some(IdleWindow::new(Duration::from_millis(80))),
                ),
            )
            .await
            .expect("idle relay did not expire");
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
    });
}

#[cfg(target_os = "linux")]
fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

#[cfg(target_os = "linux")]
#[test]
fn test_splice_no_fd_leak_under_concurrency() {
    use tokio::task::JoinSet;

    run(async {
        let before = fd_count();
        let pool = std::sync::Arc::new(PipePool::new(4, PIPE_BYTES));
        let mut flows = JoinSet::new();
        for index in 0..64_u8 {
            let pool = pool.clone();
            flows.spawn(async move {
                round_trip(&pool, b"a:", b"b:", &[index; 8192], &[255 - index; 4096]).await;
            });
        }
        while let Some(result) = flows.join_next().await {
            result.unwrap();
        }
        drop(pool);
        let after = fd_count();
        eprintln!("64 loopback flows: FD baseline {before}, final {after}");
        assert!(after <= before + 2, "FD leak: {before} -> {after}");
    });
}

#[cfg(target_os = "linux")]
#[test]
fn test_pipe_pool_reuse_and_poison_drop() {
    run(async {
        let before = fd_count();
        let pool = PipePool::new(1, PIPE_BYTES);
        let lease = pool.try_lease().unwrap().unwrap();
        assert_eq!(pool.in_use(), 1);
        assert_eq!(fd_count(), before + 2);
        assert!(pool.try_lease().unwrap().is_none());
        drop(lease);
        assert_eq!(pool.in_use(), 0);
        let mut lease = pool.try_lease().unwrap().unwrap();
        assert_eq!(pool.total_created(), 1);
        lease.mark_poisoned();
        drop(lease);
        let after_poison = fd_count();
        eprintln!("poisoned pipe: FD baseline {before}, final {after_poison}");
        assert_eq!(after_poison, before);
        assert_eq!(pool.in_use(), 0);
        let lease = pool.try_lease().unwrap().unwrap();
        assert_eq!(pool.total_created(), 2);
        drop(lease);
        drop(pool);
        assert_eq!(fd_count(), before);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn test_splice_returns_idle_lease_and_falls_back_when_budget_is_busy() {
    run(async {
        let pool = PipePool::new(1, PIPE_BYTES);
        let (mut peer_a, a) = socket_pair().await;
        let (mut peer_b, b) = socket_pair().await;
        let (stats, ()) = tokio::try_join!(
            splice_bidirectional_tcp(a, b, b"prefix:", b"", &pool, None),
            async {
                let mut first = [0; 12];
                peer_a.write_all(b"first").await?;
                peer_b.read_exact(&mut first).await?;
                assert_eq!(&first, b"prefix:first");
                assert_eq!(pool.in_use(), 0, "idle connection retained a pipe");
                assert_eq!(pool.total_created(), 1);

                let _busy = pool.try_lease().unwrap().unwrap();
                peer_a.write_all(b"second").await?;
                peer_a.shutdown().await?;
                let mut rest = Vec::new();
                peer_b.read_to_end(&mut rest).await?;
                assert_eq!(rest, b"second");
                peer_b.shutdown().await
            },
        )
        .unwrap();
        assert!(stats.fallback_used);
        assert_eq!((stats.a_to_b, stats.b_to_a), (18, 0));
        assert_eq!(pool.total_created(), 1);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn test_splice_discards_pending_pipe_on_cancellation() {
    use relvo_sys_io::splice::{
        RelayDirection, RelayOptions, splice_bidirectional_tcp_with_options,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    run(async {
        let before = fd_count();
        let pool = std::sync::Arc::new(PipePool::new(1, PIPE_BYTES));
        let (mut peer_a, a) = socket_pair().await;
        let (mut peer_b, b) = socket_pair().await;
        let written = std::sync::Arc::new(AtomicUsize::default());
        let relay = tokio::spawn({
            let pool = pool.clone();
            let written = written.clone();
            async move {
                let observer = |direction, count| {
                    assert_eq!(direction, RelayDirection::AtoB);
                    written.fetch_add(count, Ordering::Relaxed);
                };
                let options = RelayOptions {
                    idle_timeout: None,
                    on_write: Some(&observer),
                };
                splice_bidirectional_tcp_with_options(a, b, b"", b"", &pool, options).await
            }
        });
        let writer = tokio::spawn(async move {
            let chunk = [0xA5; 8192];
            loop {
                if peer_a.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });
        timeout(Duration::from_secs(5), async {
            // The relay runs on this same thread. A lease observed here is held
            // across a yield while the destination peer is applying backpressure.
            while pool.in_use() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("failed to fill the destination socket send buffer");

        let old_total = pool.total_created();
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        writer.abort();
        let _ = writer.await;
        // The unread pipe must not inflate the count. Only the bytes
        // accepted by the destination socket can still reach this peer.
        let mut delivered = Vec::new();
        peer_b.read_to_end(&mut delivered).await.unwrap();
        assert_eq!(delivered.first(), Some(&0xA5));
        assert_eq!(written.load(Ordering::Relaxed), delivered.len());
        drop(peer_b);
        assert_eq!(pool.in_use(), 0);
        let after = fd_count();
        eprintln!("cancelled dirty pipe: FD baseline {before}, final {after}");
        assert_eq!(after, before, "cancelled dirty pipe was retained");
        let stats = round_trip(&pool, b"", b"", b"clean", b"").await;
        assert!(!stats.fallback_used);
        assert_eq!(pool.total_created(), old_total + 1);
    });
}
