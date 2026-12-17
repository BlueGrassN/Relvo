//! Route an admitted RV frame and establish its final connection.
use std::io;
use std::net::SocketAddr;
use std::time::Instant;

use relvo_proto::v1::DnsPolicy;
use relvo_transport::frame::{
    FLAG_HAS_GRANT, FrameCmd, FrameError, RvFrameHeader, read_header, write_header,
};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use uuid::Uuid;

use super::grant_budget::Lease;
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
                if self.inner.transports.is_assigned_stream(&source.scheme)
                    && (frame.cmd != FrameCmd::TcpConnect
                        || !frame.remaining_hops.is_empty()
                        || frame.flags != 0)
                {
                    return Err(denied("assigned stream requires a single TCP hop"));
                }
                if frame.flags == relvo_transport::frame::FLAG_REVERSE_DIR {
                    return Ok((frame, None));
                }
                // Only no-flags and grant-only frames proceed. A presented
                // grant is verified BEFORE relay/egress/diag dispatch and
                // fail-closed when no verifier is configured; every other
                // flag bit combination is denied as before.
                if frame.cmd == FrameCmd::UdpMux && frame.flags != 0 {
                    return Err(denied("UdpMux does not accept flags or grants"));
                }
                let lease = if frame.flags == FLAG_HAS_GRANT {
                    let grant = frame
                        .grant
                        .as_ref()
                        .ok_or_else(|| denied("grant flag set without grant"))?;
                    let verified = self.verify_presented_grant(grant, frame.rule_id).await?;
                    Some(self.check_budget(&frame, &verified)?)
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
        lease: Option<Lease>,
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
            )?)
        } else {
            None
        };
        if frame.cmd == FrameCmd::DiagThroughput {
            let endpoint = source
                .endpoint
                .as_deref()
                .ok_or_else(|| denied("unregistered diagnostic scope"))?;
            if frame.hop_ttl != 0 || !frame.remaining_hops.is_empty() {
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
        if frame.remaining_hops.len() > usize::from(frame.hop_ttl) {
            return Err(GuardError::HopTtlExhausted.into());
        }
        if let Some(hop) = frame.remaining_hops.first() {
            let approved = policy.relay_on(&source.scheme, peer, peer_node_id, &frame);
            let (node, target) = approved.ok_or_else(|| denied("relay not approved"))?;
            check_relay(hop, node, target)?;
            frame.remaining_hops.remove(0);
            // Connect, stream open and the RV frame write share one cumulative
            // establishment deadline instead of one timeout per segment.
            let attempt = async {
                let session = forward::dial_hop(&self.inner.transports, target, node).await?;
                let mut dst = open_stream(session.as_ref()).await?;
                write_header(&mut dst, &frame).await.map_err(frame_error)?;
                dst.flush().await?;
                if shared.is_some() {
                    relvo_transport::frame::udp_mux::require_ready(&mut dst).await?;
                }
                Ok::<_, CoreError>((dst, session))
            };
            let (mut dst, _session) = timeout(forward::ESTABLISH_DEADLINE, attempt)
                .await
                .map_err(|_| TransportError::Timeout)??;
            let idle = self.idle_timeout();
            let metrics = self.metrics_for_rule(frame.rule_id);
            if shared.is_some() {
                return mux::relay(io, &mut dst, idle, self.rate_buckets(), metrics).await;
            }
            let meter = forward::Meter::new(frame.cmd, metrics.as_deref());
            if let Some(buckets) = self.rate_buckets() {
                forward::copy_bidirectional_paced(io, &mut dst, Some(&buckets), idle, meter)
                    .await?;
            } else {
                forward::copy_bidirectional_counted(io, &mut dst, idle, meter).await?;
            }
            return Ok(());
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
        if let Some(lease) = &lease {
            return lease
                .run(Box::pin(self.egress(
                    stream,
                    peer,
                    egress,
                    &frame,
                    Some(lease),
                    None,
                )))
                .await;
        }
        self.egress(stream, peer, egress, &frame, None, shared.as_ref())
            .await
    }

    async fn egress(
        &self,
        stream: TunnelStream,
        peer: SocketAddr,
        policy: &EgressPolicy,
        frame: &RvFrameHeader,
        lease: Option<&Lease>,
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
        // Mode/metadata validation before resolution (fail-closed
        // with its own diagnosis; per-candidate encoding below).
        let outbound = forward::uses_proxy_v2(policy, frame.cmd)?;
        if shared.is_some() && (outbound || policy.proxy.is_some()) {
            return Err(denied("UdpMux does not support outbound Proxy Protocol"));
        }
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
            // Per-connection PP metadata: source is the accepted tunnel
            // peer, destination is this resolved candidate. A metadata
            // or mode error fails closed before dialing (retrying the
            // next candidate cannot fix it).
            let prefix = forward::proxy_prefix(policy, frame.cmd, peer, addr)?;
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
                            lease,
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

fn check_relay(
    hop: &relvo_transport::frame::NextHopSpec,
    node: Uuid,
    target: &crate::TunnelEndpoint,
) -> Result<(), CoreError> {
    let scheme = match hop.scheme_code {
        1 => "raw",
        2 => "tls",
        3 => "wss",
        4 => "cdn_wss",
        _ => return Err(denied("unsupported RV hop scheme")),
    };
    if node != hop.next_node_id
        || target.scheme != scheme
        || target.endpoint != hop.endpoint
        || target.via_endpoint != hop.via_endpoint
    {
        return Err(denied("next hop does not match the approved route"));
    }
    if (matches!(scheme, "tls" | "wss") && node == Uuid::nil())
        || (matches!(scheme, "raw" | "cdn_wss") && node != Uuid::nil())
    {
        return Err(denied("next hop node binding violates nil convention"));
    }
    Ok(())
}
