//! Route an admitted RV frame and establish its final connection.
use std::io;
use std::net::SocketAddr;
use std::time::Instant;

use relvo_proto::v1::DnsPolicy;
use relvo_transport::frame::{
    FLAG_HAS_GRANT, FLAG_PROXY_PROTO, FrameCmd, FrameError, RvFrameHeader, proxy::Origin,
    read_header, write_header,
};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use uuid::Uuid;

use super::FlowPermit;
use super::{
    EgressPolicy, TunnelServerModule, TunnelStream, denied, diagnostic, forward, handshake, mux,
    open_stream,
};
use crate::dns::DnsError;
use crate::guard::{GuardError, check_egress_rule, decrement_hop_ttl, validate_resolved_endpoint};
use crate::sockopt::SocketOptions;
use crate::{CoreError, TransportError};

impl TunnelServerModule {
    pub(super) async fn handle(
        &self,
        mut stream: TunnelStream,
        peer: SocketAddr,
        peer_node_id: Option<Uuid>,
        source: diagnostic::AcceptedSource,
        session: Option<std::sync::Arc<dyn crate::TunnelSession>>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(), CoreError> {
        let (frame, lease) = self
            .admission
            .while_current(async {
                let mut io = stream.io();
                let header = handshake(read_header(&mut io)).await?;
                let frame = header.map_err(frame_error)?;
                if matches!(
                    frame.cmd,
                    FrameCmd::TcpConnect | FrameCmd::UdpStream | FrameCmd::UdpMux
                ) {
                    let local = self.inner.policy.route_stage(frame.rule_id);
                    if local.map(|s| s.plan) != frame.plan
                        || local.is_some_and(|s| {
                            s.remaining.checked_add(1) != Some(frame.hop_ttl)
                                || peer_node_id.is_none()
                                || !self.inner.transports.supports_native_route(&source.scheme)
                        })
                    {
                        return Err(denied("unrecognised route plan or invalid edge position"));
                    }
                }
                if frame.flags == relvo_transport::frame::FLAG_REVERSE_DIR {
                    // park enforces the exact registration command, header,
                    // authenticated peer, transport capability and placement.
                    return Ok((frame, None));
                }
                if self.inner.transports.is_assigned_stream(&source.scheme)
                    && ((frame.cmd != FrameCmd::TcpConnect
                        && !(frame.cmd == FrameCmd::UdpMux
                            && self.inner.transports.is_assigned_udp(&source.scheme)))
                        || frame.plan.is_some()
                        || !matches!(frame.flags, 0 | FLAG_PROXY_PROTO))
                {
                    return Err(denied("unsupported assigned stream command or hop"));
                }
                // A client origin is only meaningful on a separately
                // authenticated data path. Never combine it with a grant.
                let lease = if frame.flags == FLAG_PROXY_PROTO {
                    if peer_node_id.is_none_or(|id| id.is_nil())
                        || !matches!(
                            frame.cmd,
                            FrameCmd::TcpConnect | FrameCmd::UdpStream | FrameCmd::UdpMux
                        )
                    {
                        return Err(denied("unauthorized proxy flags"));
                    }
                    None
                } else if frame.flags == FLAG_HAS_GRANT {
                    let grant = frame
                        .grant
                        .as_ref()
                        .ok_or_else(|| denied("grant flag set without grant"))?;
                    if frame.cmd != FrameCmd::TcpConnect
                        || (frame.plan.is_some() && frame.hop_ttl != 2)
                    {
                        return Err(denied("expected an authorized TCP edge"));
                    }
                    Some(self.verify_presented_grant(grant, frame.rule_id).await?)
                } else if frame.flags != 0 {
                    return Err(denied("unsupported RV frame flags"));
                } else {
                    None
                };
                Ok((frame, lease))
            })
            .await?;
        if frame.flags == relvo_transport::frame::FLAG_REVERSE_DIR {
            return self
                .park(stream, session, peer_node_id, &source, &frame, permit)
                .await;
        }
        if frame.cmd == FrameCmd::UdpMux && self.inner.transports.is_assigned_udp(&source.scheme) {
            let TunnelStream::Boxed(control) = stream else {
                return Err(denied("missing authenticated UDP session"));
            };
            let owner = session
                .as_ref()
                .ok_or_else(|| denied("missing authenticated UDP session"))?;
            stream = TunnelStream::Boxed(owner.clone().udp_mux(control, false)?);
        }
        self.admission
            .run(
                frame.rule_id,
                self.dispatch(stream, peer, peer_node_id, source, frame, lease),
            )
            .await
    }

    pub(super) async fn dispatch(
        &self,
        mut stream: TunnelStream,
        peer: SocketAddr,
        peer_node_id: Option<Uuid>,
        source: diagnostic::AcceptedSource,
        mut frame: RvFrameHeader,
        lease: Option<Box<dyn FlowPermit>>,
    ) -> Result<(), CoreError> {
        let io = stream.io();
        frame.hop_ttl = decrement_hop_ttl(frame.hop_ttl)?;
        let policy = &self.inner.policy;
        let shared = if frame.cmd == FrameCmd::UdpMux {
            Some(mux::authorize(
                policy.as_ref(),
                &source.scheme,
                peer,
                peer_node_id,
                &frame,
                &self.inner.transports,
            )?)
        } else {
            None
        };
        if frame.cmd == FrameCmd::DiagThroughput {
            let endpoint = source
                .endpoint
                .as_deref()
                .ok_or_else(|| denied("unregistered diagnostic scope"))?;
            if frame.hop_ttl != 0 || frame.plan.is_some() {
                return Err(denied(
                    "diagnostic throughput scope must be one adjacent hop",
                ));
            }
            let diag = diagnostic::AcceptedDiag::new(
                endpoint,
                &source.scheme,
                peer,
                peer_node_id,
                &frame,
                io,
            );
            return diagnostic::bounded(policy.diagnostic_throughput(diag)).await;
        }
        if frame.plan.is_some() && frame.hop_ttl > 0 {
            let (node, target) = policy
                .relay_on(&source.scheme, peer, peer_node_id, &frame)
                .ok_or_else(|| denied("relay not approved"))?;
            if node.is_nil() || !self.inner.transports.supports_native_route(&target.scheme) {
                return Err(denied("invalid local relay decision"));
            }
            // Admission above checked both the peer and its presentation.
            // Never forward a credential to the next node. The permit still
            // covers both directions, including idle sessions and expiry.
            if lease.is_some() {
                frame.flags = 0;
                frame.grant = None;
            }
            let relay = self.relay(
                io,
                peer_node_id,
                (node, target),
                &frame,
                lease.as_deref(),
                shared.is_some(),
            );
            return if let Some(auth) = lease.as_deref() {
                auth.run(Box::pin(relay)).await
            } else {
                relay.await
            };
        }
        if frame.cmd == FrameCmd::DiagEcho {
            // Echo is served only on the accepted leg, mirroring throughput:
            // the dispatcher pairs the physical peer, transport-verified
            // `peer_node_id`, parsed header and exclusive stream into one
            // `AcceptedDiag`. On an unregistered listener there is no
            // logical endpoint/scheme to pair, so both are empty; the policy
            // must authorize from the verified peer and header, never from
            // the socket address alone.
            let (endpoint, scheme) = source
                .endpoint
                .as_deref()
                .map_or(("", ""), |ep| (ep, source.scheme.as_str()));
            let diag =
                diagnostic::AcceptedDiag::new(endpoint, scheme, peer, peer_node_id, &frame, io);
            return diagnostic::bounded(policy.diagnostic(diag)).await;
        }
        let egress = policy.egress_on(&source.scheme, peer, peer_node_id, &frame);
        let egress = egress.ok_or(CoreError::RouteNotFound(frame.rule_id))?;
        super::record_stage(&frame, peer_node_id, None, false);
        if let Some(lease) = lease.as_deref() {
            return lease
                .run(Box::pin(self.egress(
                    stream,
                    egress,
                    &frame,
                    Some(lease),
                    None,
                )))
                .await;
        }
        self.egress(stream, egress, &frame, None, shared.as_ref())
            .await
    }

    async fn relay(
        &self,
        io: &mut dyn relvo_transport::AsyncStream,
        peer_node_id: Option<Uuid>,
        (node, target): (Uuid, &crate::TunnelEndpoint),
        frame: &RvFrameHeader,
        lease: Option<&dyn FlowPermit>,
        shared: bool,
    ) -> Result<(), CoreError> {
        // Connect, stream open and the RV frame write share one cumulative
        // establishment deadline instead of one timeout per segment.
        let proxy = frame.flags == FLAG_PROXY_PROTO;
        let attempt = async {
            let origin = if proxy && !shared {
                Some(Origin::read(io).await?)
            } else {
                None
            };
            if let Some(auth) = lease {
                auth.reserve().await?;
            }
            let session = if target
                .pro_extensions
                .keys()
                .any(|key| relvo_proto::stage::is_policy(key))
            {
                self.inner
                    .policy
                    .relay_selector(frame.rule_id)
                    .ok_or_else(|| denied("missing relay selection policy"))?
                    .connect_relay(
                        frame,
                        peer_node_id.ok_or_else(|| denied("missing predecessor"))?,
                        &self.inner.transports,
                        forward::ESTABLISH_DEADLINE,
                    )
                    .await?
            } else {
                forward::dial_hop(&self.inner.transports, target, node).await?
            };
            let mut dst = open_stream(session.as_ref()).await?;
            write_header(&mut dst, frame).await.map_err(frame_error)?;
            if let Some(origin) = origin {
                origin.write(&mut dst).await?;
            }
            dst.flush().await?;
            if shared {
                relvo_transport::frame::udp_mux::require_ready(&mut dst).await?;
            }
            Ok::<_, CoreError>((dst, session))
        };
        let (mut dst, session) = timeout(forward::ESTABLISH_DEADLINE, attempt)
            .await
            .map_err(|_| TransportError::Timeout)??;
        super::record_stage(
            frame,
            peer_node_id,
            Some(session.as_ref()),
            target.via_endpoint.is_some(),
        );
        let idle = self.idle_timeout();
        let metrics = self.metrics_for_rule(frame.rule_id);
        if shared {
            return mux::relay(io, &mut dst, idle, self.rate_buckets(), metrics, proxy).await;
        }
        let meter = forward::Meter::new(frame.cmd, metrics.as_deref());
        if let Some(auth) = lease {
            forward::copy_bidirectional_paced(
                &mut auth.meter(io),
                &mut auth.meter(&mut dst),
                self.rate_buckets().as_deref(),
                idle,
                meter,
            )
            .await?;
        } else if let Some(buckets) = self.rate_buckets() {
            forward::copy_bidirectional_paced(io, &mut dst, Some(&buckets), idle, meter).await?;
        } else {
            forward::copy_bidirectional_counted(io, &mut dst, idle, meter).await?;
        }
        Ok(())
    }

    async fn egress(
        &self,
        mut stream: TunnelStream,
        policy: &EgressPolicy,
        frame: &RvFrameHeader,
        lease: Option<&dyn FlowPermit>,
        shared: Option<&mux::Permit>,
    ) -> Result<(), CoreError> {
        check_egress_rule(frame.rule_id, Some(&policy.rule))?;
        let (host, port) = (&policy.target.host, policy.target.port);
        let expected = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if host.is_empty() || frame.target != expected {
            return Err(denied("target does not match the authorized egress route"));
        }
        if port == 0 {
            return Err(GuardError::ZeroDestinationPort.into());
        }
        let rule = &policy.rule;
        let dns = match policy.target.dns_policy {
            DnsPolicy::Unspecified => DnsPolicy::try_from(rule.default_dns_policy)
                .map_err(|_| denied("unsupported egress DNS policy"))?,
            explicit => explicit,
        };
        let allow_lan = policy.target.allow_private_lan
            && !rule.guard.as_ref().is_some_and(|g| g.block_ssrf_private);
        let opts = SocketOptions {
            bind_ip: policy.egress_bind_ip.map(|ip| ip.to_canonical()),
            ..SocketOptions::default()
        };
        let pool = self.inner.splice_pool.as_deref();
        let mut last = CoreError::BlockedTarget("no usable egress address".into());
        let resolver = &self.inner.dns;
        let origin = forward::origin(policy, frame, &mut stream).await?;
        // DNS resolution, each dial attempt and the outbound Proxy Protocol
        // prefix write share one cumulative establishment deadline.
        let deadline = Instant::now() + forward::ESTABLISH_DEADLINE;
        let candidates = resolver.resolve_and_validate(host, port, dns, allow_lan, true);
        let candidates = timeout(forward::remaining(deadline)?, candidates)
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(dns_error)?;
        if let Some(lease) = lease {
            timeout(forward::remaining(deadline)?, lease.reserve())
                .await
                .map_err(|_| TransportError::Timeout)??;
        }
        if let Some(shared) = shared {
            return mux::egress(
                stream,
                shared,
                mux::Destination {
                    candidates,
                    proxy: frame.flags == FLAG_PROXY_PROTO,
                    allow_lan,
                    opts,
                    deadline,
                    idle: self.idle_timeout(),
                    buckets: self.rate_buckets(),
                    metrics: self.metrics_for_rule(frame.rule_id),
                },
            )
            .await;
        }
        for addr in candidates {
            let prefix = forward::proxy_prefix(origin, frame.cmd, addr)?;
            let attempt = async {
                let addr = validate_resolved_endpoint(addr, allow_lan)?;
                Ok::<_, CoreError>(handshake(forward::dial(addr, &opts, frame.cmd)).await??)
            };
            let sock = timeout(forward::remaining(deadline)?, attempt)
                .await
                .map_err(|_| TransportError::Timeout);
            match sock {
                Ok(Ok(socket)) => {
                    return forward::forward_connected_opts(
                        stream,
                        socket,
                        prefix,
                        pool,
                        forward::ForwardOpts {
                            permit: lease,
                            idle_timeout: self.idle_timeout(),
                            deadline: Some(deadline),
                            rate_buckets: self.rate_buckets(),
                            metrics: self.metrics_for_rule(frame.rule_id),
                        },
                    )
                    .await;
                }
                Ok(Err(error)) => last = error,
                Err(error) => last = error.into(),
            }
        }
        Err(last)
    }
}

pub(super) fn frame_error(error: FrameError) -> CoreError {
    match error {
        FrameError::Io(error) => error.into(),
        _ => TransportError::Protocol(error.to_string()).into(),
    }
}
fn dns_error(error: DnsError) -> CoreError {
    match error {
        DnsError::AllAddressesBlockedBySsrf
        | DnsError::Port25Blocked
        | DnsError::ZeroDestinationPort => CoreError::BlockedTarget(error.to_string()),
        _ => io::Error::other(error).into(),
    }
}
