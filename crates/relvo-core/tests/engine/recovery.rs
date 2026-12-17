use std::net::{TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::sync::Weak;

use tokio::runtime::{Builder, Runtime as TokioRuntime};

use super::*;

pub(super) async fn wait_guard_release(guard: &Weak<GuardModule>) {
    timeout(WAIT, async {
        while guard.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("retired guard still held");
}

pub(super) async fn wait_rebind(addr: SocketAddr) -> UdpSocket {
    timeout(WAIT, async {
        loop {
            match UdpSocket::bind(addr).await {
                Ok(socket) => return socket,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => panic!("{addr}: {e}"),
            }
        }
    })
    .await
    .expect("UDP socket still held")
}

fn serving_runtime() -> TokioRuntime {
    Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

fn run_bounded<T>(stable: &TokioRuntime, future: impl Future<Output = T>) -> T {
    stable.block_on(async { timeout(WAIT, future).await.expect("TCP move timed out") })
}

fn direct_tcp(port: u16, version: u64, target: u16) -> Arc<Rule> {
    let mut r = rule(ID, port, Protocol::Tcp);
    r.version = version;
    r.target.port = target;
    r.tcp.direct_options.bind_ip = Some(local(0).ip());
    Arc::new(r)
}

async fn start_direct_tcp(target: u16) -> (RuleManager, u16) {
    let mut manager = RuleManager::new(runtime());
    let old = free().await;
    manager.apply(&[direct_tcp(old, 1, target)]).await.unwrap();
    (manager, old)
}

fn reject_tcp_move(
    stable: &TokioRuntime,
    partial: &TokioRuntime,
    manager: &mut RuleManager,
    old: u16,
    moved: &Arc<Rule>,
) -> StdTcpListener {
    // The stable worker drives the watchdog and can retire the old listener even on regression.
    let attempt = {
        let _entered = stable.enter();
        timeout(WAIT, manager.apply(std::slice::from_ref(moved)))
    };
    let error = partial
        .block_on(attempt)
        .expect("TCP staging timed out")
        .expect_err("TCP staging needs both I/O and time");
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(manager.version(ID), Some(1));
    assert!(manager.listeners().eq([&(local(old), Protocol::Tcp)]));
    StdTcpListener::bind(local(*moved.ports.start())).expect("candidate port still bound")
}

#[test]
fn direct_tcp_move_requires_both_runtime_drivers() {
    let stable = serving_runtime();
    let (mut manager, old) = run_bounded(&stable, start_direct_tcp(443));
    let new = run_bounded(&stable, free());
    let moved = direct_tcp(new, 2, 443);
    for partial in [
        Builder::new_current_thread().enable_io().build().unwrap(),
        Builder::new_current_thread().enable_time().build().unwrap(),
    ] {
        let _rebound = reject_tcp_move(&stable, &partial, &mut manager, old, &moved);
        assert_eq!(
            StdTcpListener::bind(local(old)).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }
    run_bounded(&stable, async {
        manager.apply(&[moved]).await.unwrap();
        assert_eq!(manager.version(ID), Some(2));
        assert!(manager.listeners().eq([&(local(new), Protocol::Tcp)]));
        let _released = StdTcpListener::bind(local(old)).unwrap();
        manager.shutdown().await;
    });
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a loopback-only netns with TCP DNAT from 198.18.0.1 to 127.0.0.1"]
fn direct_tcp_accepts_fresh_connections_after_rejected_move() {
    async fn direct_exchange(port: u16, target: &TcpListener, byte: u8) {
        let client = TcpStream::connect(local(port)).await.unwrap();
        let (peer, _) = target.accept().await.unwrap();
        exchange(&mut (client, peer), byte).await;
    }

    super::isolated::assert_namespace_fixture();
    let stable = serving_runtime();
    let original = run_bounded(&stable, listener());
    let replacement = run_bounded(&stable, listener());
    let original_port = original.local_addr().unwrap().port();
    let (mut manager, old) = run_bounded(&stable, start_direct_tcp(original_port));
    run_bounded(&stable, direct_exchange(old, &original, 1));

    let new = run_bounded(&stable, free());
    let moved = direct_tcp(new, 2, replacement.local_addr().unwrap().port());
    for partial in [
        Builder::new_current_thread().enable_io().build().unwrap(),
        Builder::new_current_thread().enable_time().build().unwrap(),
    ] {
        let _candidate = reject_tcp_move(&stable, &partial, &mut manager, old, &moved);
        run_bounded(&stable, direct_exchange(old, &original, 2));
    }
    run_bounded(&stable, async {
        manager.apply(&[moved]).await.unwrap();
        direct_exchange(new, &replacement, 3).await;
        manager.shutdown().await;
    });
}

async fn delete_while_listener_is_parked(manager: &mut RuleManager) {
    // The listener's runtime is parked. A deletion that waits for it cannot finish.
    tokio::select! {
        biased;
        result = manager.apply(&[]) => result.unwrap(),
        () = tokio::task::yield_now() => panic!("UDP deletion waited for the listener"),
    }
}

#[test]
fn deleting_udp_on_io_only_runtime_reserves_key_until_original_runtime_drains() {
    let full = Builder::new_current_thread().enable_all().build().unwrap();
    let addr = StdUdpSocket::bind(local(0)).unwrap().local_addr().unwrap();
    let (mut manager, guard) = full.block_on(async {
        let mut manager = RuleManager::new(runtime());
        let initial = Arc::new(rule(ID, addr.port(), Protocol::Udp));
        let guard = Arc::downgrade(&initial.guard);
        manager.apply(&[initial]).await.unwrap();
        (manager, guard)
    });
    let io_only = Builder::new_current_thread().enable_io().build().unwrap();
    let takeover = [Arc::new(rule(OTHER, addr.port(), Protocol::Udp))];
    io_only.block_on(async {
        delete_while_listener_is_parked(&mut manager).await;
        assert_eq!(manager.version(ID), None);
        assert_eq!(manager.listeners().count(), 0);
        let err = manager.apply(&takeover).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(StdUdpSocket::bind(addr).unwrap_err().kind(), err.kind());
    });
    full.block_on(async {
        wait_guard_release(&guard).await;
        timeout(WAIT, async {
            loop {
                match manager.apply(&takeover).await {
                    Ok(()) => break,
                    Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                        tokio::task::yield_now().await;
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(manager.version(OTHER), Some(1));
        manager.shutdown().await;
    });
}

#[test]
fn replay_and_new_version_rebuild_a_stopped_udp_listener_after_full_staging() {
    for newer in [false, true] {
        let stable = Builder::new_current_thread().enable_all().build().unwrap();
        let worker = Builder::new_current_thread().enable_all().build().unwrap();
        let (mut manager, server, witness, mixed) = stable.block_on(async {
            let server = listener().await;
            let mut rt = runtime();
            rt.routes
                .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
            let mut manager = RuleManager::new(rt);
            let witness = tunneled(free().await, 1);
            manager.apply(std::slice::from_ref(&witness)).await.unwrap();
            let port = free().await;
            let tcp = Arc::new(rule(OTHER, port, Protocol::Tcp));
            manager.apply(&[witness.clone(), tcp]).await.unwrap();
            let mut mixed = rule(OTHER, port, Protocol::TcpUdp);
            mixed.version = 2;
            (manager, server, witness, Arc::new(mixed))
        });
        worker
            .block_on(manager.apply(&[witness.clone(), mixed.clone()]))
            .unwrap();
        assert_eq!(manager.version(OTHER), Some(2));
        drop(worker);
        stable.block_on(async {
            timeout(WAIT, async {
                let addr = local(*mixed.ports.start());
                let witness_port = *witness.ports.start();
                assert_eq!(manager.version(OTHER), None);
                assert_eq!(manager.version(ID), Some(1));
                assert_eq!(manager.listeners().count(), 2);
                assert!(manager.listeners().any(|k| *k == (addr, Protocol::Tcp)));
                assert!(manager.listeners().all(|k| k.1 != Protocol::Udp));
                let stopped = Some(vec!["UDP listener stopped"]);
                assert_eq!(manager.errors(OTHER), stopped);
                let foreign = Arc::new(rule(LOCAL, addr.port(), Protocol::Udp));
                let error = manager
                    .apply(&[witness.clone(), foreign])
                    .await
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::AddrInUse);

                let mut replacement = rule(OTHER, addr.port(), Protocol::TcpUdp);
                replacement.version = 2;
                let error = manager
                    .apply(&[witness.clone(), Arc::new(replacement)])
                    .await
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                let desired = if newer {
                    let mut next = rule(OTHER, addr.port(), Protocol::TcpUdp);
                    next.version = 3;
                    Arc::new(next)
                } else {
                    mixed
                };
                let busy_udp = StdUdpSocket::bind(addr).unwrap();
                let error = manager
                    .apply(&[tunneled(witness_port, 2), desired.clone()])
                    .await
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
                assert_eq!(manager.version(OTHER), None);
                assert_eq!(manager.version(ID), Some(1));
                assert_eq!(manager.errors(OTHER), stopped);
                drop(busy_udp);

                let occupied = listener().await;
                let conflict = Arc::new(rule(
                    LOCAL,
                    occupied.local_addr().unwrap().port(),
                    Protocol::Tcp,
                ));
                let error = manager
                    .apply(&[tunneled(witness_port, 2), desired.clone(), conflict])
                    .await
                    .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
                assert_eq!(manager.version(OTHER), None);
                assert_eq!(manager.listeners().count(), 2);
                assert_eq!(manager.errors(OTHER), stopped);
                assert_eq!(manager.version(ID), Some(1));
                assert_eq!(manager.errors(ID), Some(vec![]));
                drop(StdUdpSocket::bind(addr).unwrap());
                let mut stream = connect(witness_port, &server, 1).await;
                exchange(&mut stream, 1).await;

                let version = desired.version;
                manager.apply(&[witness, desired]).await.unwrap();
                assert_eq!(manager.version(OTHER), Some(version));
                assert!(manager.listeners().any(|k| *k == (addr, Protocol::Udp)));
                assert_eq!(manager.errors(OTHER), stopped);
                assert_eq!(
                    StdUdpSocket::bind(addr).unwrap_err().kind(),
                    io::ErrorKind::AddrInUse
                );
                exchange(&mut stream, 2).await;
                manager.shutdown().await;
            })
            .await
            .unwrap();
        });
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
fn deleting_busy_udp_on_io_only_runtime_keeps_pinned_peer() {
    use super::isolated::{assert_namespace_fixture, receive, socket, udp_rule};

    assert_namespace_fixture();
    let worker = Builder::new_current_thread().enable_all().build().unwrap();
    let (mut manager, target, peer, addr, upstream) = worker.block_on(async {
        let (target, peer) = (socket().await, socket().await);
        let addr = socket().await.local_addr().unwrap();
        let mut manager = RuleManager::new(runtime());
        manager
            .apply(&[Arc::new(udp_rule(addr, 1, &target))])
            .await
            .unwrap();
        peer.send_to(b"open", addr).await.unwrap();
        let upstream = timeout(WAIT, receive(&target, b"open")).await.unwrap();
        (manager, target, peer, addr, upstream)
    });
    let io_only = Builder::new_current_thread().enable_io().build().unwrap();
    io_only.block_on(delete_while_listener_is_parked(&mut manager));
    assert_eq!(manager.version(ID), None);
    assert_eq!(manager.listeners().count(), 0);
    worker.block_on(async {
        timeout(WAIT, async {
            target.send_to(b"draining", upstream).await.unwrap();
            assert_eq!(receive(&peer, b"draining").await, addr);
            manager.shutdown().await;
            drop(StdUdpSocket::bind(addr).unwrap());
        })
        .await
        .unwrap();
    });
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an isolated loopback-only namespace with 198.18.0.1 DNAT to 127.0.0.1"]
fn udp_packets_resume_after_serving_runtime_exits() {
    use super::isolated::{assert_namespace_fixture, receive, socket, udp_rule};

    assert_namespace_fixture();
    let stable = Builder::new_current_thread().enable_all().build().unwrap();
    let (mut manager, first, second, peer, addr) = stable.block_on(async {
        (
            RuleManager::new(runtime()),
            socket().await,
            socket().await,
            socket().await,
            socket().await.local_addr().unwrap(),
        )
    });
    let original = Arc::new(udp_rule(addr, 1, &first));
    // Start once, then replay the same Arc on a fresh worker after the first exits.
    for exits in 1..=2 {
        let worker = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        worker
            .block_on(manager.apply(std::slice::from_ref(&original)))
            .unwrap();
        stable.block_on(async {
            timeout(WAIT, async {
                peer.send_to(b"before exit", addr).await.unwrap();
                receive(&first, b"before exit").await;
            })
            .await
            .unwrap();
        });
        drop(worker);
        assert_eq!(manager.version(ID), None);
        assert_eq!(
            manager.errors(ID),
            Some(vec!["UDP listener stopped"; exits])
        );
    }
    stable.block_on(async {
        let replacement = Arc::new(udp_rule(addr, 2, &second));
        manager.apply(&[replacement]).await.unwrap();
        timeout(WAIT, async {
            peer.send_to(b"new route", addr).await.unwrap();
            let upstream = receive(&second, b"new route").await;
            second.send_to(b"recovered", upstream).await.unwrap();
            assert_eq!(receive(&peer, b"recovered").await, addr);
        })
        .await
        .unwrap();
        assert_eq!(manager.version(ID), Some(2));
        assert_eq!(manager.errors(ID), Some(vec!["UDP listener stopped"; 2]));
        manager.shutdown().await;
    });
}
