//! Tunnel-leg dialing extracted from `tcp.rs`.
//!
//! `dial_tunnel`/`dial_tunnel_cmd` open a tunnel leg for the TCP relay and
//! `open_udp_tunnel` opens the `UdpStream` leg pumped by the dispatcher's
//! UDP tunnel ingress (`serve_udp_tunnel` stays in `dispatcher.rs`); both
//! share the single-grant RV frame handshake in `dial_tunnel_cmd`.

use super::{DIAL_TIMEOUT, MAX_TUNNEL_HOPS, TcpModule, WeightedExits};
use crate::CoreError;
use crate::{
    BoxedStream, ResolvedHop, RouteDecision, TargetEndpoint, TunnelEndpoint, TunnelSession,
};
use relvo_proto::weighted::WEIGHTED_TLS;
use relvo_transport::frame::{
    DEFAULT_HOP_TTL, FLAG_HAS_GRANT, FrameCmd, NextHopSpec, RvFrameHeader, write_header,
};
use std::net::Ipv6Addr;
use std::{io, sync::Arc};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use uuid::Uuid;

impl TcpModule {
    /// Initial UDP packet admission shares the transport handshake deadline.
    pub(crate) const UDP_DIAL_TIMEOUT: std::time::Duration = DIAL_TIMEOUT;

    pub(super) async fn dial_tunnel(
        &self,
        route: &RouteDecision,
        target: &TargetEndpoint,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        self.dial_tunnel_cmd(route, target, FrameCmd::TcpConnect)
            .await
    }

    /// Opens one `UdpStream` tunnel leg for a UDP association admitted by
    /// the dispatcher. The caller keeps the returned session alive for the
    /// life of the pumped stream, mirroring the TCP tunnel relay.
    pub(crate) async fn open_udp_tunnel(
        &self,
        route: &RouteDecision,
        target: &TargetEndpoint,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        self.dial_tunnel_cmd(route, target, FrameCmd::UdpStream)
            .await
    }

    pub(crate) async fn open_udp_mux(
        &self,
        route: &RouteDecision,
        target: &TargetEndpoint,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        self.dial_tunnel_cmd(route, target, FrameCmd::UdpMux).await
    }

    async fn dial_tunnel_cmd(
        &self,
        route: &RouteDecision,
        target: &TargetEndpoint,
        cmd: FrameCmd,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        // Outbound Proxy Protocol on a tunnel leg is applied at the
        // egress node from its local egress policy (per-connection
        // source/destination metadata is built there); ingress never
        // writes a PP header on the tunnel leg and never sets
        // FLAG_PROXY_PROTO, which the tunnel server would deny.
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        let (first, remaining) = route.hops.split_first().ok_or_else(invalid)?;
        if route.hops.len() > MAX_TUNNEL_HOPS || target.host.is_empty() || target.port == 0 {
            return Err(invalid().into());
        }
        let endpoint = TunnelEndpoint {
            scheme: first.scheme.clone(),
            endpoint: first.endpoint.clone(),
            via_endpoint: first.via_endpoint.clone(),
            server_name: first.server_name.clone(),
            pinned_spki_sha256: first.pinned_spki_sha256.clone(),
            auth_credential: first.tunnel_credential.clone(),
            pro_extensions: first.pro_extensions.clone(),
        };
        // The RV frame carries a single grant slot: the first hop's
        // grant, presented to the receiving node (which verifies it
        // fail-closed). Grants provisioned on later hops are not
        // presented on this leg — relay forwards the frame grant
        // unchanged — so warn loudly instead of dropping silently.
        if remaining.iter().any(|hop| hop.grant.is_some()) {
            tracing::warn!(
                rule_id = %route.rule_id,
                "grant provisioned on a non-first hop is not presented (single frame grant slot)"
            );
        }
        let grant: Option<relvo_transport::frame::GrantAuth> = first
            .grant
            .as_ref()
            .map(relvo_transport::frame::GrantAuth::from);
        let frame = RvFrameHeader {
            flags: if grant.is_some() { FLAG_HAS_GRANT } else { 0 },
            hop_ttl: DEFAULT_HOP_TTL,
            rule_id: route.rule_id,
            cmd,
            remaining_hops: remaining.iter().map(next_hop).collect::<Result<_, _>>()?,
            target: if target.host.parse::<Ipv6Addr>().is_ok() {
                format!("[{}]:{}", target.host, target.port)
            } else {
                format!("{}:{}", target.host, target.port)
            },
            grant,
        };
        // The whole tunnel handshake (connect_hop, stream open, frame write)
        // shares the same cumulative DIAL_TIMEOUT ceiling as direct dials.
        if first.scheme == crate::tunnel_server::RETURN_TLS {
            if !remaining.is_empty()
                || frame.grant.is_some()
                || first.node_id.is_nil()
                || !matches!(cmd, FrameCmd::TcpConnect | FrameCmd::UdpMux)
            {
                return Err(invalid().into());
            }
            return self.dial_return(first.node_id, &frame).await;
        }
        let attempt =
            async {
                // Enforced expected-node rule: tls/wss always authenticate via
                // connect_hop. Other schemes connect plainly, but when the hop
                // carries a non-nil expected node the session must report it as
                // its authenticated peer_node_id, else fail closed with Auth.
                // A nil expected node is the only no-binding case.
                let session =
                    if first.pro_extensions.contains_key(WEIGHTED_TLS) {
                        if !remaining.is_empty() || cmd != FrameCmd::TcpConnect {
                            return Err(invalid().into());
                        }
                        let pair = WeightedExits::from_hop(first).map_err(|_| invalid())?;
                        let index = route.pro_extensions.get(WEIGHTED_TLS).ok_or_else(invalid)?;
                        pair.connect(self, index).await?
                    } else if matches!(endpoint.scheme.as_str(), "tls" | "wss") {
                        self.transports
                            .connect_hop(&endpoint, first.node_id)
                            .await?
                    } else {
                        let session = self.transports.connect(&endpoint).await?;
                        if first.node_id != Uuid::nil()
                            && session.peer_node_id() != Some(first.node_id)
                        {
                            if let Err(error) = session.close().await {
                                tracing::warn!(%error, "closing mismatched-peer hop session");
                            }
                            Err::<(), CoreError>(crate::TransportError::Auth(format!(
                        "peer node mismatch for scheme {}: expected {}, authenticated {:?}",
                        endpoint.scheme, first.node_id, session.peer_node_id()
                    )).into())?;
                        }
                        session
                    };
                let mut stream = session.open_stream().await?;
                write_header(&mut stream, &frame)
                    .await
                    .map_err(io::Error::other)?;
                stream.flush().await?;
                if cmd == FrameCmd::UdpMux {
                    relvo_transport::frame::udp_mux::require_ready(&mut stream).await?;
                }
                Ok::<_, CoreError>((stream, session))
            };
        match timeout(DIAL_TIMEOUT, attempt).await {
            Ok(result) => result,
            Err(_) => Err(CoreError::Io(io::ErrorKind::TimedOut.into())),
        }
    }
    async fn dial_return(
        &self,
        peer: Uuid,
        frame: &RvFrameHeader,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        timeout(DIAL_TIMEOUT, async {
            let (mut stream, session) = self.transports.reverse.take(peer, frame.rule_id).await;
            if session.peer_node_id() != Some(peer) {
                return Err(invalid().into());
            }
            write_header(&mut stream, frame)
                .await
                .map_err(io::Error::other)?;
            stream.flush().await?;
            let mut ready = [0; 3];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut ready).await?;
            if &ready != b"RV1" {
                return Err(invalid().into());
            }
            if frame.cmd == FrameCmd::UdpMux {
                relvo_transport::frame::udp_mux::require_ready(&mut stream).await?;
            }
            Ok((stream, session))
        })
        .await
        .map_err(|_| CoreError::Io(io::ErrorKind::TimedOut.into()))?
    }
}

fn next_hop(hop: &ResolvedHop) -> Result<NextHopSpec, CoreError> {
    let scheme_code = match hop.scheme.as_str() {
        "raw" => 1,
        "tls" => 2,
        "wss" => 3,
        "cdn_wss" => 4,
        scheme => return Err(crate::TransportError::UnsupportedScheme(scheme.to_owned()).into()),
    };
    Ok(NextHopSpec {
        next_node_id: hop.node_id,
        scheme_code,
        endpoint: hop.endpoint.clone(),
        via_endpoint: hop.via_endpoint.clone(),
    })
}
