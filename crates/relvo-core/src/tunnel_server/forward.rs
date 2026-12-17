//! Shared forwarding helpers for `TunnelServerModule`: cumulative establishment
//! deadlines, hop dialing, and activity-aware bidirectional copying.

mod copy;
mod datagram;
mod meter;

pub(super) use meter::Meter;

pub(super) use copy::{copy_bidirectional_counted, copy_bidirectional_paced};
use datagram::forward_udp;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use relvo_proto::v1::OutboundProxyProto;
use relvo_sys_io::{
    IdleWindow, PipePool, RelayDirection,
    splice::{RelayOptions, splice_bidirectional_tcp_with_options},
};
use relvo_transport::frame::FrameCmd;
use relvo_transport::proxy_proto::{encode_ppv2, wrap_udp_ppv2};
use relvo_transport::registry::TransportRegistry;
use relvo_transport::{TransportError, TunnelEndpoint, TunnelSession};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::grant_budget::Lease;
use super::{EgressPolicy, EgressSocket, TunnelStream, denied};
use crate::CoreError;
use crate::metrics::RuleMetrics;
use crate::sockopt::{SocketOptions, bind_udp, connect_tcp};
use crate::tcp::pacing::RateBuckets;

/// Total ceiling for one hop/egress establishment sequence (connect, stream
/// open, frame/prefix write). Individual operations inside the sequence share
/// this budget instead of each receiving a fresh timeout.
pub(crate) const ESTABLISH_DEADLINE: Duration = Duration::from_secs(10);

pub(crate) fn remaining(deadline: Instant) -> Result<Duration, TransportError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(TransportError::Timeout)
}

/// Dial an approved relay hop. Enforced expected-node rule: `tls`/`wss`
/// hops always authenticate via `connect_hop` (fails closed Auth when no
/// private registration exists). Other schemes connect plainly, but when
/// the hop carries a non-nil expected node the session must report it as
/// its authenticated `peer_node_id`, else fail closed with Auth. A nil
/// expected node is the only no-binding case. Mirrors `tcp.rs` `dial_tunnel`.
pub(crate) async fn dial_hop(
    registry: &TransportRegistry,
    target: &TunnelEndpoint,
    node: uuid::Uuid,
) -> Result<Arc<dyn TunnelSession>, TransportError> {
    if matches!(target.scheme.as_str(), "tls" | "wss") {
        return registry.connect_hop(target, node).await;
    }
    let session = registry.connect(target).await?;
    if node != uuid::Uuid::nil() && session.peer_node_id() != Some(node) {
        if let Err(error) = session.close().await {
            tracing::warn!(%error, "closing mismatched-peer hop session");
        }
        return Err(TransportError::Auth(format!(
            "peer node mismatch for scheme {}: expected {}, authenticated {:?}",
            target.scheme,
            node,
            session.peer_node_id()
        )));
    }
    Ok(session)
}

fn elapsed_millis(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Builds the outbound Proxy Protocol prefix for one egress connection.
/// `source` is the accepted tunnel peer socket address and
/// `destination` is the resolved+validated target candidate socket
/// address for this attempt — both are per-connection values supplied
/// by the caller, never by the frame or the static policy table. The
/// mode/command selection itself comes from `policy.rule`.
pub(crate) fn proxy_prefix(
    policy: &EgressPolicy,
    cmd: FrameCmd,
    source: SocketAddr,
    destination: SocketAddr,
) -> Result<Bytes, CoreError> {
    if !uses_proxy_v2(policy, cmd)? {
        return Ok(Bytes::new());
    }
    match cmd {
        FrameCmd::TcpConnect => encode_ppv2(source, destination),
        FrameCmd::UdpStream => wrap_udp_ppv2(source, destination, &[]),
        _ => return Err(denied("unsupported outbound mode for command")),
    }
    .map_err(|error| denied(error.to_string()))
}

/// Resolves and validates the outbound PP mode/command selection
/// and the local policy opt-in, without addresses. Called before
/// DNS resolution so metadata/mode errors fail closed with their
/// own diagnosis instead of being masked by resolution failures;
/// `proxy_prefix` re-resolves per candidate (cheap, pure).
pub(crate) fn uses_proxy_v2(policy: &EgressPolicy, cmd: FrameCmd) -> Result<bool, CoreError> {
    use OutboundProxyProto::{Auto, Off, TcpStream, UdpDgram, Unspecified};
    let mode = OutboundProxyProto::try_from(policy.rule.outbound_proxy_proto)
        .map_err(|_| denied("unsupported Proxy Protocol mode"))?;
    match (mode, cmd) {
        (Off | Unspecified, _) => return Ok(false),
        (TcpStream | Auto, FrameCmd::TcpConnect) | (UdpDgram | Auto, FrameCmd::UdpStream) => {}
        _ => return Err(denied("unsupported outbound mode for command")),
    }
    if policy.proxy.is_none() {
        return Err(denied(
            "no metadata: egress policy does not opt into outbound Proxy Protocol",
        ));
    }
    Ok(true)
}

pub(crate) async fn dial(
    addr: SocketAddr,
    opts: &SocketOptions,
    cmd: FrameCmd,
) -> io::Result<EgressSocket> {
    match cmd {
        FrameCmd::TcpConnect => Ok(EgressSocket::Tcp(connect_tcp(addr, opts).await?)),
        FrameCmd::UdpStream => {
            let ip = match (addr, opts.bind_ip) {
                (SocketAddr::V4(_), None) => Ipv4Addr::UNSPECIFIED.into(),
                (SocketAddr::V6(_), None) => Ipv6Addr::UNSPECIFIED.into(),
                (_, Some(ip)) if ip.is_ipv4() == addr.is_ipv4() => ip,
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            };
            let udp = UdpSocket::from_std(bind_udp(SocketAddr::new(ip, 0), opts)?)?;
            udp.connect(addr).await?;
            Ok(EgressSocket::Udp(udp))
        }
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

/// Optional forwarding knobs for [`forward_connected_opts`]: idle
/// window, establishment deadline, rate buckets, and rule metrics.
#[derive(Default)]
pub(super) struct ForwardOpts<'a> {
    pub(super) lease: Option<&'a Lease>,
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) deadline: Option<Instant>,
    pub(crate) rate_buckets: Option<Arc<RateBuckets>>,
    pub(crate) metrics: Option<Arc<RuleMetrics>>,
}
/// Forwards between already-connected endpoints with an optional outbound Proxy Protocol prefix.
pub async fn forward_connected(
    stream: TunnelStream,
    socket: EgressSocket,
    prefix: Bytes,
    splice_pool: Option<&PipePool>,
) -> Result<(), CoreError> {
    forward_connected_opts(stream, socket, prefix, splice_pool, ForwardOpts::default()).await
}

pub(super) async fn forward_connected_opts(
    stream: TunnelStream,
    socket: EgressSocket,
    prefix: Bytes,
    splice_pool: Option<&PipePool>,
    opts: ForwardOpts<'_>,
) -> Result<(), CoreError> {
    let ForwardOpts {
        lease,
        idle_timeout,
        deadline,
        rate_buckets,
        metrics,
    } = opts;
    match (stream, socket) {
        (src, EgressSocket::Tcp(mut dst)) => {
            // Send the locally generated prefix before installing either meter.
            // The deadline also covers waiting for its bandwidth allowance.
            if !prefix.is_empty() {
                let send = async {
                    if let Some(buckets) = &rate_buckets {
                        buckets.upload.acquire(prefix.len()).await;
                    }
                    dst.write_all(&prefix).await
                };
                if let Some(deadline) = deadline {
                    timeout(remaining(deadline)?, send)
                        .await
                        .map_err(|_| TransportError::Timeout)??;
                } else {
                    send.await?;
                }
            }
            let meter = Meter::new(FrameCmd::TcpConnect, metrics.as_deref());
            match (src, splice_pool, lease) {
                (TunnelStream::Raw(src), Some(pool), None) => {
                    let record = |_: RelayDirection, n: usize| {
                        if let Some(metrics) = &metrics {
                            metrics.add_forwarded(n as u64);
                        }
                    };
                    let options = RelayOptions {
                        idle_timeout: idle_timeout.map(IdleWindow::new),
                        on_write: if metrics.is_some() {
                            Some(&record)
                        } else {
                            None
                        },
                    };
                    if let Some(buckets) = &rate_buckets {
                        buckets
                            .relay_with_options(src, dst, &[], &[], pool, options)
                            .await?;
                    } else {
                        splice_bidirectional_tcp_with_options(src, dst, &[], &[], pool, options)
                            .await?;
                    }
                }
                (mut src, _, Some(lease)) => {
                    copy_bidirectional_paced(
                        &mut lease.meter(src.io()),
                        &mut lease.meter(&mut dst),
                        rate_buckets.as_deref(),
                        idle_timeout,
                        meter,
                    )
                    .await?;
                }
                (mut src, _, None) => {
                    if let Some(buckets) = &rate_buckets {
                        copy_bidirectional_paced(
                            src.io(),
                            &mut dst,
                            Some(buckets),
                            idle_timeout,
                            meter,
                        )
                        .await?;
                    } else {
                        copy_bidirectional_counted(src.io(), &mut dst, idle_timeout, meter).await?;
                    }
                }
            }
        }
        (_, EgressSocket::Udp(_)) if lease.is_some() => {
            return Err(denied("grant requires TCP egress"));
        }
        (mut src, EgressSocket::Udp(dst)) => {
            return forward_udp(src.io(), dst, prefix, idle_timeout, rate_buckets, metrics).await;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/tunnel_server/receiver.rs"]
mod tests;
