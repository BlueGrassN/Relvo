//! `UdpMux` capability admission and transparent, payload-counted relaying.
mod egress;
mod ports;
pub(super) use egress::{Destination, egress};

use super::{TunnelPolicy, denied};
use crate::CoreError;
use crate::metrics::RuleMetrics;
use crate::tcp::pacing::RateBuckets;
use crate::udp::mux::{self, bounded};
use relvo_transport::AsyncStream;
use relvo_transport::frame::{
    RvFrameHeader,
    proxy::Origin,
    udp_mux::{self, Op},
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::{Instant, sleep_until};
use uuid::Uuid;

const DEFAULT_IDLE: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Usage {
    count: usize,
    by_node: HashMap<Uuid, usize>,
}

#[derive(Default)]
struct Budget(Mutex<Usage>);

static STREAMS: LazyLock<Budget> = LazyLock::new(Budget::default);
static SOCKETS: LazyLock<Budget> = LazyLock::new(Budget::default);

pub(super) struct Permit {
    budget: &'static Budget,
    node: Uuid,
}

impl Budget {
    // Only runs during admission and release, never while pumping frames.
    fn acquire(&'static self, node: Uuid, total: usize, share: usize) -> Result<Permit, CoreError> {
        let mut usage = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if usage.count >= total || usage.by_node.get(&node).copied().unwrap_or(0) >= share {
            return Err(denied("UdpMux concurrency limit reached"));
        }
        usage.count += 1;
        *usage.by_node.entry(node).or_default() += 1;
        Ok(Permit { budget: self, node })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut usage = self
            .budget
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = usage.by_node.get_mut(&self.node) {
            *count -= 1;
            if *count == 0 {
                usage.by_node.remove(&self.node);
            }
            usage.count -= 1;
        }
    }
}

pub(super) fn authorize(
    policy: &dyn TunnelPolicy,
    scheme: &str,
    peer: SocketAddr,
    node: Option<Uuid>,
    frame: &RvFrameHeader,
    registry: &relvo_transport::registry::TransportRegistry,
) -> Result<Permit, CoreError> {
    let node = node
        .filter(|n| !n.is_nil())
        .ok_or_else(|| denied("UdpMux requires verified identity"))?;
    let carrier = super::return_transport(scheme).unwrap_or(scheme);
    if !(registry.supports_native_route(carrier) || registry.is_assigned_udp(carrier))
        || frame.rule_id.is_nil()
        || frame.plan != policy.route_stage(frame.rule_id).map(|s| s.plan)
        || !policy.allow_udp_mux(scheme, peer, node, frame)
    {
        return Err(denied("UdpMux not authorized on this path"));
    }
    STREAMS.acquire(node, 256, 32)
}

struct Relay {
    proxy: bool,
    started: Instant,
    last_ms: AtomicU64,
    metrics: Option<Arc<RuleMetrics>>,
    buckets: Option<Arc<RateBuckets>>,
}

impl Relay {
    async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        input: R,
        mut output: W,
        up: bool,
    ) -> Result<(), CoreError> {
        // Keep a valid BufReader for paced routes. With one byte of
        // capacity even the header read goes straight to the stream.
        let capacity = if self.buckets.is_none() { 12 * 1024 } else { 1 };
        let mut input = BufReader::with_capacity(capacity, input);
        while let Some(mut packet) = udp_mux::read(&mut input).await? {
            let mut burst = mux::Burst::default();
            loop {
                match (up, packet.op) {
                    (_, Op::Close) | (true, Op::Open | Op::Data) | (false, Op::Reply) => {}
                    _ => return Err(denied("UdpMux frame has wrong direction")),
                }
                let open = self.proxy && packet.op == Op::Open;
                let len = if open {
                    Origin::split_open(&packet.payload)?.1.len()
                } else {
                    packet.payload.len()
                };
                if let Some(buckets) = &self.buckets {
                    if up {
                        buckets.upload.acquire(len).await;
                    } else {
                        buckets.download.acquire(len).await;
                    }
                }
                if open {
                    burst.push_open(packet.id, &packet.payload, len)?;
                } else {
                    burst.push(packet.op, packet.id, &packet.payload)?;
                }
                // Never wait for a partial successor or coalesce paced
                // traffic. Every complete frame is checked again by read.
                if self.buckets.is_some()
                    || !burst.room()
                    || !udp_mux::has_buffered_frame(input.buffer())
                {
                    break;
                }
                packet = udp_mux::read(&mut input)
                    .await?
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
            }
            burst
                .send(&mut output, |bytes| {
                    if let Some(metrics) = &self.metrics {
                        metrics.add_forwarded(bytes);
                    }
                })
                .await?;
            self.last_ms.store(
                u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
        bounded(output.shutdown()).await?;
        Ok(())
    }

    async fn idle(&self, duration: Duration) {
        loop {
            let last = self.last_ms.load(Ordering::Relaxed);
            sleep_until(self.started + Duration::from_millis(last) + duration).await;
            if self.last_ms.load(Ordering::Relaxed) == last {
                return;
            }
        }
    }
}

pub(super) async fn relay(
    src: &mut dyn AsyncStream,
    dst: &mut dyn AsyncStream,
    idle: Option<Duration>,
    buckets: Option<Arc<RateBuckets>>,
    metrics: Option<Arc<RuleMetrics>>,
    proxy: bool,
) -> Result<(), CoreError> {
    bounded(udp_mux::ready(src)).await?;
    let (from_src, to_src) = tokio::io::split(src);
    let (from_dst, to_dst) = tokio::io::split(dst);
    let relay = Relay {
        proxy,
        started: Instant::now(),
        last_ms: AtomicU64::new(0),
        metrics,
        buckets,
    };
    // The reverse direction must finish its own FIN. Dropping it on the
    // first EOF would truncate a WSS or TLS hop behind a healthy relay.
    let upload = relay.pump(from_src, to_dst, true);
    let download = relay.pump(from_dst, to_src, false);
    tokio::pin!(upload, download);
    let drain = Duration::from_secs(2);
    tokio::select! {
        result = &mut upload => {
            result?;
            tokio::time::timeout(drain,download).await.map_err(|_|crate::TransportError::Timeout)?
        }
        result = &mut download => {
            result?;
            tokio::time::timeout(drain,upload).await.map_err(|_|crate::TransportError::Timeout)?
        }
        () = relay.idle(idle.unwrap_or(DEFAULT_IDLE)) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Budget, TunnelPolicy, authorize};
    use relvo_transport::frame::{FrameCmd, RvFrameHeader};
    use std::net::SocketAddr;
    use std::sync::LazyLock;
    use uuid::Uuid;

    struct NoPolicy;
    impl TunnelPolicy for NoPolicy {}

    struct Explicit;
    impl TunnelPolicy for Explicit {
        fn allow_udp_mux(
            &self,
            _: &str,
            _: SocketAddr,
            node: Uuid,
            header: &RvFrameHeader,
        ) -> bool {
            node == Uuid::from_u128(3) && header.rule_id == Uuid::from_u128(8)
        }
    }

    #[tokio::test]
    async fn paced_and_unpaced_relays_do_not_wait_for_the_next_partial_frame() {
        use super::{RateBuckets, Relay};
        use relvo_transport::frame::udp_mux::{self, Op};
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncWriteExt, duplex};
        use tokio::time::{Instant, timeout};

        for buckets in [
            None,
            Some(Arc::new(RateBuckets::new(1_000_000, 1_000_000, 64))),
        ] {
            let relay = Relay {
                proxy: false,
                started: Instant::now(),
                last_ms: 0.into(),
                metrics: None,
                buckets,
            };
            let (mut sender, input) = duplex(256);
            let (output, mut receiver) = duplex(256);
            let exercise = async {
                let mut wire = Vec::new();
                udp_mux::append(&mut wire, Op::Data, 3, b"one").unwrap();
                udp_mux::append(&mut wire, Op::Data, 4, b"two").unwrap();
                let offset = wire.len() + 5;
                udp_mux::append(&mut wire, Op::Data, 3, b"three").unwrap();
                sender.write_all(&wire[..offset]).await.unwrap();
                for (id, data) in [(3, b"one"), (4, b"two")] {
                    let packet = udp_mux::read(&mut receiver).await.unwrap().unwrap();
                    assert_eq!(packet.id, id);
                    assert_eq!(packet.payload, data);
                }
                sender.write_all(&wire[offset..]).await.unwrap();
                sender.shutdown().await.unwrap();
                let packet = udp_mux::read(&mut receiver).await.unwrap().unwrap();
                assert_eq!(packet.id, 3);
                assert_eq!(packet.payload, b"three");
                assert!(udp_mux::read(&mut receiver).await.unwrap().is_none());
            };
            let (result, ()) = timeout(Duration::from_secs(3), async {
                tokio::join!(relay.pump(input, output, true), exercise)
            })
            .await
            .unwrap();
            result.unwrap();
        }
    }

    #[test]
    fn verified_identity_and_explicit_policy_are_both_required() {
        let registry = relvo_transport::registry::TransportRegistry::new();
        let mut frame = RvFrameHeader {
            flags: 0,
            hop_ttl: 7,
            rule_id: Uuid::from_u128(8),
            cmd: FrameCmd::UdpMux,
            plan: None,
            target: "example.test:53".into(),
            grant: None,
        };
        let addr = "127.0.0.1:0".parse().unwrap();
        let identity = Some(Uuid::from_u128(3));
        assert!(authorize(&NoPolicy, "tls", addr, identity, &frame, &registry).is_err());
        for node in [None, Some(Uuid::nil()), Some(Uuid::from_u128(4))] {
            assert!(authorize(&Explicit, "tls", addr, node, &frame, &registry).is_err());
        }
        for scheme in ["raw", "cdn_wss", "fixture_stream"] {
            assert!(authorize(&Explicit, scheme, addr, identity, &frame, &registry).is_err());
        }
        drop(authorize(&Explicit, "wss", addr, identity, &frame, &registry).unwrap());
        frame.plan = Some([8; 16]);
        assert!(authorize(&Explicit, "tls", addr, identity, &frame, &registry).is_err());
    }

    #[test]
    fn stream_and_socket_budgets_limit_global_and_per_predecessor_and_release() {
        static TEST: LazyLock<Budget> = LazyLock::new(Budget::default);
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        let c = Uuid::from_u128(3);
        let first = TEST.acquire(a, 2, 1).unwrap();
        assert!(TEST.acquire(a, 2, 1).is_err());
        let second = TEST.acquire(b, 2, 1).unwrap();
        assert!(TEST.acquire(c, 2, 1).is_err());
        drop(first);
        let third = TEST.acquire(c, 2, 1).unwrap();
        drop((second, third));
        let usage = TEST.0.lock().unwrap();
        assert_eq!(usage.count, 0);
        assert_eq!(usage.by_node.len(), 0);
    }
}
