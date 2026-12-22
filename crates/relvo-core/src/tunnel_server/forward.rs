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
use relvo_transport::frame::{FLAG_PROXY_PROTO, FrameCmd, RvFrameHeader, proxy::Origin};
use relvo_transport::proxy_proto::{encode_ppv1, encode_ppv2, wire_endpoints, wrap_udp_ppv2};
use relvo_transport::registry::TransportRegistry;
use relvo_transport::{TransportError, TunnelEndpoint, TunnelSession};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::FlowPermit;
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
    if registry.supports_native_route(&target.scheme) {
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

/// Resolve the output format independently from the sender, before DNS or dial.
pub(super) async fn origin(
    policy: &EgressPolicy,
    frame: &RvFrameHeader,
    stream: &mut TunnelStream,
) -> Result<Option<Origin>, CoreError> {
    use OutboundProxyProto::{Off, Unspecified, V1, V2};
    let mode = OutboundProxyProto::try_from(policy.rule.outbound_proxy_proto)
        .map_err(|_| denied("unsupported Proxy Protocol mode"))?;
    let flagged = frame.flags == FLAG_PROXY_PROTO;
    match (mode, frame.cmd) {
        (Off | Unspecified, _) if !flagged && policy.proxy.is_none() => return Ok(None),
        (V1 | V2, FrameCmd::TcpConnect) | (V2, FrameCmd::UdpStream | FrameCmd::UdpMux) => {}
        _ => return Err(denied("unsupported outbound mode for command")),
    }
    if !flagged || policy.proxy.is_none() {
        return Err(denied("missing or unauthorized Proxy Protocol metadata"));
    }
    if frame.cmd == FrameCmd::UdpMux {
        return Ok(None); // Each admitted OPEN supplies a separate address.
    }
    let source = super::handshake(Origin::read(stream.io())).await??;
    if source.v2() != (mode == V2) {
        return Err(denied("Proxy Protocol version differs from egress policy"));
    }
    Ok(Some(source))
}

/// The source is informational only. The destination always comes from
/// the validated local policy, including when the two IP families differ.
pub(super) fn proxy_prefix(
    origin: Option<Origin>,
    cmd: FrameCmd,
    destination: SocketAddr,
) -> Result<Bytes, CoreError> {
    let Some(origin) = origin else {
        return Ok(Bytes::new());
    };
    let (source, target) = wire_endpoints(origin.client(), destination);
    match (cmd, origin.v2()) {
        (FrameCmd::TcpConnect, false) => encode_ppv1(source, target),
        (FrameCmd::TcpConnect, true) => encode_ppv2(source, target),
        (FrameCmd::UdpStream | FrameCmd::UdpMux, true) => wrap_udp_ppv2(source, target, &[]),
        _ => return Err(denied("unsupported outbound mode for command")),
    }
    .map_err(|error| denied(error.to_string()))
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
pub struct ForwardOpts<'a> {
    pub permit: Option<&'a dyn FlowPermit>,
    pub idle_timeout: Option<Duration>,
    pub deadline: Option<Instant>,
    pub rate_buckets: Option<Arc<RateBuckets>>,
    pub metrics: Option<Arc<RuleMetrics>>,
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

/// Forward payload between admitted, connected endpoints. When a permit is
/// present, the caller owns admission and must run the entire flow (including
/// reservation and dialing) under its expiration guard.
pub async fn forward_connected_opts(
    stream: TunnelStream,
    socket: EgressSocket,
    prefix: Bytes,
    splice_pool: Option<&PipePool>,
    opts: ForwardOpts<'_>,
) -> Result<(), CoreError> {
    let ForwardOpts {
        permit: lease,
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
                    let record = |direction: RelayDirection, n: usize| {
                        if let Some(metrics) = &metrics {
                            metrics.record_forwarded(
                                matches!(direction, RelayDirection::AtoB),
                                n as u64,
                            );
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
