use std::{cell::Cell, future::Future, io, sync::Arc, time::Duration};

use relvo_sys_io::{PipePool, RelayDirection, RelayGrant, splice_bidirectional_tcp_paced};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::timeout,
};

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { timeout(Duration::from_secs(20), test).await.unwrap() });
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (peer, (relay, _)) = tokio::try_join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept(),
    )
    .unwrap();
    (peer, relay)
}

type PlainGrant = RelayGrant<fn(usize)>;

#[derive(Default)]
struct Gate {
    requested: Notify,
    release: Notify,
}

impl Gate {
    async fn acquire(&self, bytes: usize, max: usize) -> io::Result<PlainGrant> {
        self.requested.notify_one();
        self.release.notified().await;
        Ok(RelayGrant::new(bytes.min(max), None))
    }
}

async fn exercise_directions(cached: usize) {
    let pool = PipePool::new(cached, 4096);
    let (mut peer_a, a) = pair().await;
    let (mut peer_b, b) = pair().await;
    let ab = Gate::default();
    let ba = Gate::default();
    let relay =
        splice_bidirectional_tcp_paced(a, b, b"AB", b"wxyz", &pool, None, |dir, max| match dir {
            RelayDirection::AtoB => ab.acquire(4, max),
            RelayDirection::BtoA => ba.acquire(4, max),
        });
    let (stats, ()) = tokio::try_join!(relay, async {
        tokio::join!(ab.requested.notified(), ba.requested.notified());
        assert_eq!(pool.in_use(), 0);
        ab.release.notify_one();
        peer_a.write_all(b"cdef").await?;
        peer_a.shutdown().await?;
        ab.requested.notified().await;
        assert_eq!(pool.in_use(), 0);
        ab.release.notify_one();
        let mut received = Vec::new();
        peer_b.read_to_end(&mut received).await?;
        assert_eq!(received, b"ABcdef");
        peer_b.write_all(b"1234").await?;
        peer_b.shutdown().await?;
        ba.release.notify_one();
        ba.requested.notified().await;
        ba.release.notify_one();
        received.clear();
        peer_a.read_to_end(&mut received).await?;
        assert_eq!(received, b"wxyz1234");
        Ok(())
    })
    .unwrap();
    assert_eq!((stats.a_to_b, stats.b_to_a), (6, 8));
    assert_eq!(
        stats.fallback_used,
        cached == 0 || !cfg!(target_os = "linux")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn splice_waits_for_independent_grants() {
    run(exercise_directions(2));
}

#[test]
fn disabled_pool_waits_for_independent_grants() {
    run(exercise_directions(0));
}

#[cfg(target_os = "linux")]
#[test]
fn busy_pool_preserves_grant_across_splice_to_copy() {
    run(async {
        let pool = PipePool::new(1, 4096);
        let (mut peer_a, a) = pair().await;
        let (mut peer_b, b) = pair().await;
        let gate = Gate::default();
        let relay = splice_bidirectional_tcp_paced(a, b, b"", b"", &pool, None, |dir, max| {
            assert_eq!(dir, RelayDirection::AtoB);
            gate.acquire(2, max)
        });
        let (stats, ()) = tokio::try_join!(relay, async {
            peer_a.write_all(b"ab").await?;
            gate.requested.notified().await;
            gate.release.notify_one();
            let mut two = [0; 2];
            peer_b.read_exact(&mut two).await?;
            assert_eq!(&two, b"ab");
            assert_eq!(pool.total_created(), 1);
            let busy = pool.try_lease()?.unwrap();
            peer_a.write_all(b"cdef").await?;
            peer_a.shutdown().await?;
            gate.requested.notified().await;
            gate.release.notify_one();
            peer_b.read_exact(&mut two).await?;
            assert_eq!(&two, b"cd");
            gate.requested.notified().await;
            drop(busy);
            gate.release.notify_one();
            let mut rest = Vec::new();
            peer_b.read_to_end(&mut rest).await?;
            assert_eq!(rest, b"ef");
            peer_b.shutdown().await
        })
        .unwrap();
        assert!(stats.fallback_used);
        assert_eq!((stats.a_to_b, stats.b_to_a), (6, 0));
    });
}

#[test]
fn empty_half_closes_need_no_grants() {
    run(async {
        for cached in [0, 2] {
            let pool = PipePool::new(cached, 4096);
            let (mut peer_a, a) = pair().await;
            let (mut peer_b, b) = pair().await;
            let relay = splice_bidirectional_tcp_paced(a, b, b"", b"", &pool, None, |_, _| {
                std::future::ready(Err::<PlainGrant, _>(io::Error::other("quota at EOF")))
            });
            let (stats, ()) = tokio::try_join!(relay, async {
                peer_a.shutdown().await?;
                assert_eq!(peer_b.read(&mut [0]).await?, 0);
                peer_b.shutdown().await?;
                assert_eq!(peer_a.read(&mut [0]).await?, 0);
                Ok(())
            })
            .unwrap();
            assert_eq!((stats.a_to_b, stats.b_to_a), (0, 0));
            assert_eq!(pool.total_created(), 0);
        }
    });
}

#[test]
fn closed_grant_delivers_only_authorized_bytes_through_eof() {
    use relvo_sys_io::splice::{RelayOptions, splice_bidirectional_tcp_paced_with_options};
    use std::sync::atomic::{AtomicUsize, Ordering};

    run(async {
        for (prefix, cached) in [(true, 2), (false, 0), (false, 2)] {
            let pool = Arc::new(PipePool::new(cached, 4096));
            let (mut peer_a, a) = pair().await;
            let (mut peer_b, b) = pair().await;
            if !prefix {
                peer_a.write_all(b"partial").await.unwrap();
            }
            let gate = Arc::new(Gate::default());
            let written = Arc::new(AtomicUsize::default());
            let relay = tokio::spawn({
                let gate = gate.clone();
                let pool = pool.clone();
                let written = written.clone();
                async move {
                    let bytes = if prefix { &b"partial"[..] } else { &[] };
                    let observer = |direction, count| {
                        assert_eq!(direction, RelayDirection::AtoB);
                        written.fetch_add(count, Ordering::Relaxed);
                    };
                    let options = RelayOptions {
                        idle_timeout: None,
                        on_write: Some(&observer),
                    };
                    splice_bidirectional_tcp_paced_with_options(
                        a,
                        b,
                        bytes,
                        b"",
                        &pool,
                        options,
                        |_, max| gate.acquire(3, max),
                    )
                    .await
                }
            });
            gate.requested.notified().await;
            assert_eq!(written.load(Ordering::Relaxed), 0);
            gate.release.notify_one();
            gate.requested.notified().await;
            assert_eq!(pool.in_use(), 0);
            assert_eq!(written.load(Ordering::Relaxed), 3);
            relay.abort();
            assert!(relay.await.unwrap_err().is_cancelled());
            let mut delivered = Vec::new();
            peer_b.read_to_end(&mut delivered).await.unwrap();
            assert_eq!(delivered, b"par");
            assert_eq!(written.load(Ordering::Relaxed), delivered.len());
        }
    });
}

#[test]
fn one_byte_fin_debits_one_byte() {
    run(async {
        for (prefix, cached) in [(true, 2), (false, 0), (false, 2)] {
            let pool = PipePool::new(cached, 4096);
            let (mut peer_a, mut a) = pair().await;
            let (mut peer_b, b) = pair().await;
            peer_a.write_all(b"x").await.unwrap();
            peer_a.shutdown().await.unwrap();
            peer_b.shutdown().await.unwrap();
            let mut first = [0; 1];
            let buffered = if prefix {
                a.read_exact(&mut first).await.unwrap();
                &first[..]
            } else {
                &[]
            };
            let debit = Cell::new(0);
            let splice = !prefix && cached > 0 && cfg!(target_os = "linux");
            let stats =
                splice_bidirectional_tcp_paced(a, b, buffered, b"", &pool, None, |dir, max| {
                    assert_eq!(dir, RelayDirection::AtoB);
                    assert_eq!(max, if splice { 4096 } else { 1 });
                    debit.set(debit.get() + max);
                    std::future::ready(Ok(RelayGrant::new(
                        max,
                        Some(|unused| debit.set(debit.get() - unused)),
                    )))
                })
                .await
                .unwrap();
            let mut delivered = Vec::new();
            peer_b.read_to_end(&mut delivered).await.unwrap();
            assert_eq!(delivered, b"x");
            assert_eq!(debit.get(), 1);
            assert_eq!(stats.a_to_b, 1);
            assert_eq!(pool.total_created(), usize::from(splice));
            assert_eq!(
                stats.fallback_used,
                cached == 0 || !cfg!(target_os = "linux")
            );
        }
    });
}

#[test]
fn short_splice_read_refunds_unused_grant() {
    run(async {
        for cached in [0, 2] {
            let pool = PipePool::new(cached, 4096);
            let (mut peer_a, a) = pair().await;
            let (mut peer_b, b) = pair().await;
            // Five bytes against a 4096-byte chunk is a short splice read;
            // the unused 4091 bytes must be refunded, leaving a net debit
            // of exactly the payload length.
            peer_a.write_all(b"abcde").await.unwrap();
            peer_a.shutdown().await.unwrap();
            peer_b.shutdown().await.unwrap();
            let debit = Cell::new(0_usize);
            let splice = cached > 0 && cfg!(target_os = "linux");
            let stats = splice_bidirectional_tcp_paced(a, b, b"", b"", &pool, None, |dir, max| {
                assert_eq!(dir, RelayDirection::AtoB);
                debit.set(debit.get() + max);
                std::future::ready(Ok(RelayGrant::new(
                    max,
                    Some(|unused| debit.set(debit.get() - unused)),
                )))
            })
            .await
            .unwrap();
            let mut delivered = Vec::new();
            peer_b.read_to_end(&mut delivered).await.unwrap();
            assert_eq!(delivered, b"abcde");
            assert_eq!(debit.get(), 5);
            assert_eq!(stats.a_to_b, 5);
            assert_eq!(pool.total_created(), usize::from(splice));
            assert_eq!(stats.fallback_used, !splice);
        }
    });
}

#[test]
fn invalid_grants_fail_before_forwarding() {
    run(async {
        for cached in [0, 2] {
            for oversized in [false, true] {
                let pool = PipePool::new(cached, 4096);
                let (mut peer_a, a) = pair().await;
                let (mut peer_b, b) = pair().await;
                peer_a.write_all(b"payload").await.unwrap();
                let debit = Cell::new(0);
                let err = splice_bidirectional_tcp_paced(a, b, b"", b"", &pool, None, |_, max| {
                    let bytes = if oversized { max + 1 } else { 0 };
                    debit.set(bytes);
                    std::future::ready(Ok(RelayGrant::new(
                        bytes,
                        Some(|unused| debit.set(debit.get() - unused)),
                    )))
                })
                .await
                .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                assert_eq!(debit.get(), 0);
                assert_eq!(peer_b.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(pool.total_created(), 0);
            }
        }
    });
}
