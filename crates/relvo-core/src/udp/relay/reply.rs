//! Meter complete datagrams after a successful send, excluding proxy headers.

use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use arc_swap::ArcSwap;
use tokio::net::UdpSocket;

use super::UdpRouteConfig;
use crate::metrics::RuleMetrics;
use crate::udp::{is_transient_udp_error, note_transient_udp_error, same_socket_addr, touch};

thread_local! {
    static BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; usize::from(u16::MAX)]);
}

pub(in crate::udp) enum Mode {
    Direct {
        target: SocketAddr,
        policy: Arc<ArcSwap<UdpRouteConfig>>,
    },
    Tunnel(Option<Arc<RuleMetrics>>),
}

fn complete(sent: usize, expected: usize) -> io::Result<()> {
    if sent == expected {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send"))
    }
}

pub(super) fn record_upload(
    route: &UdpRouteConfig,
    sent: usize,
    expected: usize,
    payload: usize,
) -> io::Result<()> {
    complete(sent, expected)?;
    if let Some(metrics) = &route.metrics {
        let n = payload as u64;
        metrics.record_payload(n, 0, n);
    }
    Ok(())
}

impl Mode {
    fn accepts(&self, source: SocketAddr) -> bool {
        match self {
            Self::Direct { target, .. } => same_socket_addr(*target, source),
            Self::Tunnel(_) => true,
        }
    }

    async fn forward(
        &self,
        upstream: &UdpSocket,
        send: &impl Fn(&[u8]) -> io::Result<usize>,
    ) -> io::Result<bool> {
        // A direct association adopts a new publication when its next client
        // packet is admitted. Retiring associations retain their own policy.
        let route = match self {
            Self::Direct { policy, .. } => Some(policy.load_full()),
            Self::Tunnel(_) => None,
        };
        let receive = |buffer: &mut [u8]| {
            let (size, source) = match upstream.try_recv_from(buffer) {
                Ok(packet) => packet,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error),
            };
            Ok::<_, io::Error>(self.accepts(source).then_some(size))
        };
        let deliver = |packet: &[u8]| {
            complete(send(packet)?, packet.len())?;
            let n = packet.len() as u64;
            if let Some(route) = &route {
                if let Some(metrics) = &route.metrics {
                    metrics.record_payload(0, n, n);
                }
            } else if let Self::Tunnel(Some(metrics)) = self {
                metrics.record_payload(0, n, 0);
            }
            Ok(true)
        };
        if let Some(buckets) = route.as_ref().and_then(|r| r.rate_buckets.as_ref())
            && !buckets.download.is_unlimited()
        {
            // Never hold a thread-local borrow while waiting for tokens.
            let packet = BUFFER.with_borrow_mut(|buffer| {
                receive(buffer).map(|size| size.map(|len| buffer[..len].to_vec()))
            })?;
            let Some(packet) = packet else {
                return Ok(false);
            };
            buckets.download.acquire(packet.len()).await;
            deliver(&packet)
        } else {
            BUFFER.with_borrow_mut(|buffer| {
                let Some(size) = receive(buffer)? else {
                    return Ok(false);
                };
                deliver(&buffer[..size])
            })
        }
    }
}

pub(in crate::udp) async fn pump(
    upstream: &UdpSocket,
    activity: &AtomicU64,
    tick: impl Fn() -> u64,
    mode: Mode,
    send: impl Fn(&[u8]) -> io::Result<usize>,
    mut batch: impl FnMut(&Mode) -> io::Result<Option<(bool, usize)>>,
) -> io::Result<()> {
    let mut transient_errors = 0;
    let mut consumed = 0;
    loop {
        let result = match upstream.readable().await {
            Ok(()) => match batch(&mode) {
                Ok(None) => mode.forward(upstream, &send).await,
                Ok(Some((delivered, count))) => {
                    consumed += count;
                    Ok(delivered)
                }
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        match result {
            Ok(true) => touch(activity, tick()),
            Ok(false) => {}
            Err(error) if is_transient_udp_error(&error) => {
                note_transient_udp_error(&mut transient_errors, &error);
            }
            Err(error) => return Err(error),
        }
        // As on the listener, a hot socket must yield to the other
        // associations even when every readiness poll returns immediately.
        if consumed >= 32 {
            consumed = 0;
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
    use std::time::Duration;

    use super::*;
    use crate::guard::GuardModule;
    use crate::metrics::TrafficDeltaSnapshot;
    use crate::peek::PeekPolicy;
    use crate::udp::UdpProxyConfig;

    fn route(target: SocketAddr) -> UdpRouteConfig {
        UdpRouteConfig {
            target,
            guard: Arc::new(GuardModule::default()),
            proxy: UdpProxyConfig::default(),
            allow_private_lan: true,
            egress_bind_ip: None,
            peek: PeekPolicy::default(),
            rate_buckets: None,
            metrics: Some(Arc::new(RuleMetrics::default())),
            idle_override: None,
            version: 1,
        }
    }

    async fn reply(
        mode: &Mode,
        source: &UdpSocket,
        upstream: &UdpSocket,
        sent: usize,
    ) -> io::Result<()> {
        source.send_to(b"reply", upstream.local_addr()?).await?;
        loop {
            upstream.readable().await?;
            if mode
                .forward(upstream, &|data| {
                    assert_eq!(data, b"reply");
                    Ok(sent)
                })
                .await?
            {
                return Ok(());
            }
        }
    }

    async fn sockets() -> (UdpSocket, UdpSocket, Arc<UdpRouteConfig>, Mode) {
        let source = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let upstream = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let target = source.local_addr().unwrap();
        upstream.connect(target).await.unwrap();
        let route = Arc::new(route(target));
        let mode = Mode::Direct {
            target,
            policy: Arc::new(ArcSwap::from(route.clone())),
        };
        (source, upstream, route, mode)
    }

    #[tokio::test]
    async fn only_complete_direct_payloads_contribute_to_both_wire_legs() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (source, upstream, route, direct) = sockets().await;
            let metrics = route.metrics.as_ref().unwrap();
            assert!(record_upload(&route, 29, 30, 2).is_err());
            let error = reply(&direct, &source, &upstream, 4).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WriteZero);
            assert_eq!(metrics.drain_delta(), TrafficDeltaSnapshot::default());

            record_upload(&route, 30, 30, 2).unwrap();
            assert_eq!(metrics.wire_totals(), (2, 2));
            reply(&direct, &source, &upstream, 5).await.unwrap();
            assert_eq!(metrics.wire_totals(), (7, 7));
            // Direct bytes must not leak into counters for unpaired traffic,
            // even if no drain happened to interleave between two separate adds.
            assert_eq!((metrics.wire_rx.load(), metrics.wire_tx.load()), (0, 0));
            let delta = metrics.drain_delta();
            assert_eq!((delta.raw_in, delta.raw_out), (2, 5));
            assert_eq!((delta.wire_rx, delta.wire_tx), (7, 7));

            let tunnel = Mode::Tunnel(Some(metrics.clone()));
            reply(&tunnel, &source, &upstream, 5).await.unwrap();
            let delta = metrics.drain_delta();
            assert_eq!(delta.raw_out, 5);
            assert_eq!((delta.wire_rx, delta.wire_tx), (0, 0));
            assert_eq!(metrics.drain_delta(), TrafficDeltaSnapshot::default());
        })
        .await
        .unwrap();
    }

    fn sample(metrics: &RuleMetrics, checkpoints: &Receiver<()>) -> (u64, u64, u64) {
        let (mut up, mut down, mut by_max, mut samples) = (0, 0, 0, 0);
        loop {
            let event = checkpoints.recv_timeout(Duration::from_micros(50));
            let (rx, tx) = metrics.wire_totals();
            assert_eq!(rx, tx);
            let delta = metrics.drain_delta();
            assert_eq!(delta.wire_rx, delta.wire_tx);
            samples += usize::from(delta.wire_rx > 0);
            // Raw counters drain separately. Only compare their final sums.
            up += delta.raw_in;
            down += delta.raw_out;
            by_max += delta.wire_rx.max(delta.wire_tx);
            if event == Err(RecvTimeoutError::Disconnected) {
                break;
            }
        }
        assert!(samples > 1);
        (up, down, by_max)
    }

    #[tokio::test]
    async fn live_drains_keep_udp_max_direction_charges_exact() {
        const PACKETS: u64 = 1024;
        tokio::time::timeout(Duration::from_secs(10), async {
            let (source, upstream, route, direct) = sockets().await;
            let metrics = route.metrics.as_ref().unwrap().clone();
            // Bound writer lead so even a single CPU sees multiple live drains.
            let (checkpoint, checkpoints) = sync_channel(1);
            let sampler = std::thread::spawn(move || sample(&metrics, &checkpoints));
            for i in 1..=PACKETS {
                record_upload(&route, 2, 2, 2).unwrap();
                reply(&direct, &source, &upstream, 5).await.unwrap();
                if i % 32 == 0 {
                    checkpoint.send(()).unwrap();
                }
            }
            drop(checkpoint);
            assert_eq!(
                sampler.join().unwrap(),
                (2 * PACKETS, 5 * PACKETS, 7 * PACKETS)
            );
        })
        .await
        .unwrap();
    }
}
