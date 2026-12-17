use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::num::{NonZeroU64, NonZeroUsize};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use relvo_core::guard::GuardModule;
use relvo_core::sockopt::SocketOptions;
use relvo_core::udp::{UdpProxyConfig, UdpRelay, UdpRelayConfig};
use tokio::runtime::{Builder, Handle};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

fn bind_relay() -> (UdpRelay, SocketAddr) {
    let workers = NonZeroUsize::new(if cfg!(target_os = "linux") { 3 } else { 1 }).unwrap();
    let config = UdpRelayConfig {
        target: ([198, 18, 0, 1], 1234).into(),
        workers,
        capacity: workers,
        idle: NonZeroU64::MIN,
        guard: Arc::new(GuardModule::default()),
        proxy: UdpProxyConfig::default(),
        allow_private_lan: true,
        egress_bind_ip: None,
        listener_options: SocketOptions::default(),
    };
    UdpRelay::bind((Ipv4Addr::LOCALHOST, 0).into(), config).unwrap()
}

#[tokio::test]
async fn unpolled_preparation_starts_no_workers_and_drops_the_whole_group() {
    let (relay, addr) = bind_relay();
    let metrics = Handle::current().metrics();
    let before = metrics.num_alive_tasks();
    let serving = relay
        .prepare_with_drain(CancellationToken::new(), CancellationToken::new())
        .unwrap();
    assert_eq!(metrics.num_alive_tasks(), before);
    assert_eq!(
        UdpSocket::bind(addr).unwrap_err().kind(),
        io::ErrorKind::AddrInUse
    );
    drop(serving);
    let _rebound = UdpSocket::bind(addr).unwrap();
}

#[test]
fn missing_runtime_or_driver_fails_during_preparation_and_releases_the_group() {
    for runtime in [
        None,
        Some(Builder::new_current_thread().enable_io().build().unwrap()),
        Some(Builder::new_current_thread().enable_time().build().unwrap()),
    ] {
        let _entered = runtime.as_ref().map(tokio::runtime::Runtime::enter);
        let (relay, addr) = bind_relay();
        assert!(
            relay
                .prepare_with_drain(CancellationToken::new(), CancellationToken::new())
                .is_err()
        );
        let _rebound = UdpSocket::bind(addr).unwrap();
    }
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[tokio::test]
async fn cancellation_before_first_poll_starts_no_workers_and_releases_the_group() {
    for retiring in [false, true] {
        let (relay, addr) = bind_relay();
        let stop = CancellationToken::new();
        let retire = CancellationToken::new();
        let serving = relay
            .prepare_with_drain(stop.clone(), retire.clone())
            .unwrap();
        if retiring { retire } else { stop }.cancel();
        // One poll must finish: no workers may be spawned and then joined.
        assert!(matches!(
            poll_once(std::pin::pin!(serving)),
            Poll::Ready(Ok(()))
        ));
        let _rebound = UdpSocket::bind(addr).unwrap();
    }
}

#[tokio::test]
async fn dropping_a_started_future_leaves_no_detached_listener() {
    let (relay, addr) = bind_relay();
    let mut serving = Box::pin(
        relay
            .prepare_with_drain(CancellationToken::new(), CancellationToken::new())
            .unwrap(),
    );
    assert!(poll_once(serving.as_mut()).is_pending());
    drop(serving);
    // JoinSet abort is asynchronous; rebinding must succeed without token cancellation.
    timeout(Duration::from_secs(2), async {
        loop {
            match UdpSocket::bind(addr) {
                Ok(socket) => break socket,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    tokio::task::yield_now().await;
                }
                Err(error) => panic!("rebind: {error}"),
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn prepared_listener_joins_workers_on_stop_or_retire() {
    for retiring in [false, true] {
        let (relay, addr) = bind_relay();
        let stop = CancellationToken::new();
        let retire = CancellationToken::new();
        let serving = relay
            .prepare_with_drain(stop.clone(), retire.clone())
            .unwrap();
        tokio::pin!(serving);
        tokio::select! {
            biased;
            result = &mut serving => panic!("listener exited before cancellation: {result:?}"),
            () = tokio::task::yield_now() => {}
        }
        if retiring { retire } else { stop }.cancel();
        timeout(Duration::from_secs(2), serving)
            .await
            .unwrap()
            .unwrap();
        let _rebound = UdpSocket::bind(addr).unwrap();
    }
}
