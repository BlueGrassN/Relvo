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
    udp_mux::{self, Op},
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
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
) -> Result<Permit, CoreError> {
    let node = node
        .filter(|n| !n.is_nil())
        .ok_or_else(|| denied("UdpMux requires verified identity"))?;
    if !matches!(scheme, "tls" | "wss" | super::RETURN_TLS)
        || frame.rule_id.is_nil()
        || frame.remaining_hops.len() > 2
        || frame
            .remaining_hops
            .iter()
            .any(|hop| !matches!(hop.scheme_code, 2 | 3) || hop.next_node_id.is_nil())
        || !policy.allow_udp_mux(scheme, peer, node, frame)
    {
        return Err(denied("UdpMux not authorized on this path"));
    }
    STREAMS.acquire(node, 256, 32)
}

struct Relay {
    started: Instant,
    last_ms: AtomicU64,
    metrics: Option<Arc<RuleMetrics>>,
    buckets: Option<Arc<RateBuckets>>,
}

impl Relay {
    async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        mut input: R,
        mut output: W,
        up: bool,
    ) -> Result<(), CoreError> {
        while let Some(packet) = udp_mux::read(&mut input).await? {
            match (up, packet.op) {
                (_, Op::Close) | (true, Op::Open | Op::Data) | (false, Op::Reply) => {}
                _ => return Err(denied("UdpMux frame has wrong direction")),
            }
            let len = packet.payload.len();
            if let Some(buckets) = &self.buckets {
                if up {
                    buckets.upload.acquire(len).await;
                } else {
                    buckets.download.acquire(len).await;
                }
            }
            mux::send(&mut output, packet.op, packet.id, &packet.payload).await?;
            if let Some(metrics) = &self.metrics {
                metrics.add_forwarded(len as u64);
            }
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
) -> Result<(), CoreError> {
    bounded(udp_mux::ready(src)).await?;
    let (from_src, to_src) = tokio::io::split(src);
    let (from_dst, to_dst) = tokio::io::split(dst);
    let relay = Relay {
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
    use relvo_transport::frame::{FrameCmd, NextHopSpec, RvFrameHeader};
    use std::net::SocketAddr;
    use std::sync::LazyLock;
    use uuid::Uuid;

    struct Legacy;
    impl TunnelPolicy for Legacy {}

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

    #[test]
    fn verified_identity_and_explicit_policy_are_both_required() {
        let mut frame = RvFrameHeader {
            flags: 0,
            hop_ttl: 7,
            rule_id: Uuid::from_u128(8),
            cmd: FrameCmd::UdpMux,
            remaining_hops: vec![],
            target: "example.test:53".into(),
            grant: None,
        };
        let addr = "127.0.0.1:0".parse().unwrap();
        let identity = Some(Uuid::from_u128(3));
        assert!(authorize(&Legacy, "tls", addr, identity, &frame).is_err());
        for node in [None, Some(Uuid::nil()), Some(Uuid::from_u128(4))] {
            assert!(authorize(&Explicit, "tls", addr, node, &frame).is_err());
        }
        for scheme in ["raw", "cdn_wss", "quic"] {
            assert!(authorize(&Explicit, scheme, addr, identity, &frame).is_err());
        }
        drop(authorize(&Explicit, "wss", addr, identity, &frame).unwrap());
        frame.remaining_hops.push(NextHopSpec {
            next_node_id: Uuid::nil(),
            scheme_code: 1,
            endpoint: "untrusted.test:53".into(),
            via_endpoint: None,
        });
        assert!(authorize(&Explicit, "tls", addr, identity, &frame).is_err());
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
