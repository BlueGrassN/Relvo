//! Tunnel-leg dialing extracted from `tcp.rs`.
//!
//! `dial_tunnel`/`dial_tunnel_cmd` open a tunnel leg for the TCP relay and
//! `open_udp_tunnel` opens the `UdpStream` leg pumped by the dispatcher's
//! UDP tunnel ingress (`serve_udp_tunnel` stays in `dispatcher.rs`); both
//! share the single-grant RV frame handshake in `dial_tunnel_cmd`.

use super::{DIAL_TIMEOUT, TcpModule};
use crate::CoreError;
use crate::{BoxedStream, RouteDecision, TargetEndpoint, TunnelEndpoint, TunnelSession};
use relvo_transport::frame::{
    DEFAULT_HOP_TTL, FLAG_HAS_GRANT, FrameCmd, RvFrameHeader, write_header,
};
use relvo_transport::frame::{FLAG_PROXY_PROTO, proxy::Origin};
use relvo_transport::proxy_proto::ProxyProtoMode;
use std::net::{Ipv6Addr, SocketAddr};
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
        client: SocketAddr,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        let mode = self.config.outbound_proxy_mode;
        let origin = (mode != ProxyProtoMode::Off)
            .then(|| Origin::new(client, mode))
            .transpose()?;
        self.dial_tunnel_cmd(
            route,
            target,
            FrameCmd::TcpConnect,
            origin,
            origin.is_some(),
        )
        .await
    }

    /// Opens one `UdpStream` tunnel leg for a UDP association admitted by
    /// the dispatcher. The caller keeps the returned session alive for the
    /// life of the pumped stream, mirroring the TCP tunnel relay.
    pub(crate) async fn open_udp_tunnel(
        &self,
        route: &RouteDecision,
        target: &TargetEndpoint,
        source: Option<SocketAddr>,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        let origin = source
            .map(|client| Origin::new(client, ProxyProtoMode::V2Only))
            .transpose()?;
        self.dial_tunnel_cmd(route, target, FrameCmd::UdpStream, origin, origin.is_some())
            .await
    }

    pub(crate) async fn open_udp_mux(
        &self,
        route: &RouteDecision,
        target: &TargetEndpoint,
        send_v2: bool,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        self.dial_tunnel_cmd(route, target, FrameCmd::UdpMux, None, send_v2)
            .await
    }

    async fn dial_tunnel_cmd(
        &self,
        route: &RouteDecision,
        target: &TargetEndpoint,
        cmd: FrameCmd,
        origin: Option<Origin>,
        proxy: bool,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        let [first] = route.hops.as_slice() else {
            return Err(invalid().into());
        };
        if target.host.is_empty() || target.port == 0 {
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
        let mut frame = ingress_header(route.rule_id, first, target, cmd)?;
        if proxy {
            if first.node_id.is_nil() || frame.grant.is_some() {
                return Err(invalid().into());
            }
            frame.flags = FLAG_PROXY_PROTO;
        }
        // The whole tunnel handshake (connect_hop, stream open, frame write)
        // shares the same cumulative DIAL_TIMEOUT ceiling as direct dials.
        if let Some(scheme) = crate::tunnel_server::return_transport(&first.scheme) {
            if frame.grant.is_some()
                || first.node_id.is_nil()
                || !matches!(cmd, FrameCmd::TcpConnect | FrameCmd::UdpMux)
            {
                return Err(invalid().into());
            }
            return self
                .dial_return(first.node_id, scheme, &frame, origin)
                .await;
        }
        let attempt = async {
            // Enforced expected-node rule: tls/wss always authenticate via
            // connect_hop. Other schemes connect plainly, but when the hop
            // carries a non-nil expected node the session must report it as
            // its authenticated peer_node_id, else fail closed with Auth.
            // A nil expected node is the only no-binding case.
            let session = if first.pro_extensions.keys().any(|key| {
                relvo_proto::is_ingress_policy(key) || relvo_proto::stage::is_policy(key)
            }) {
                if cmd != FrameCmd::TcpConnect
                    && !(cmd == FrameCmd::UdpMux
                        && frame.plan.is_some()
                        && self.selector.datagram_plan() == frame.plan)
                {
                    return Err(invalid().into());
                }
                self.selector
                    .connect_ingress(route, &self.transports, DIAL_TIMEOUT)
                    .await?
            } else if self.transports.supports_native_route(&endpoint.scheme)
                || self.transports.is_assigned_stream(&endpoint.scheme)
            {
                if cmd == FrameCmd::UdpMux
                    && self.transports.is_assigned_stream(&endpoint.scheme)
                    && !self.transports.is_assigned_udp(&endpoint.scheme)
                {
                    return Err(invalid().into());
                }
                self.transports
                    .connect_hop(&endpoint, first.node_id)
                    .await?
            } else {
                let session = self.transports.connect(&endpoint).await?;
                if first.node_id != Uuid::nil() && session.peer_node_id() != Some(first.node_id) {
                    if let Err(error) = session.close().await {
                        tracing::warn!(%error, "closing mismatched-peer hop session");
                    }
                    Err::<(), CoreError>(
                        crate::TransportError::Auth(format!(
                            "peer node mismatch for scheme {}: expected {}, authenticated {:?}",
                            endpoint.scheme,
                            first.node_id,
                            session.peer_node_id()
                        ))
                        .into(),
                    )?;
                }
                session
            };
            let mut stream = session.open_stream().await?;
            write_request(&mut stream, &frame, origin).await?;
            let opened = self
                .finish_dial(cmd, &endpoint.scheme, stream, session)
                .await?;
            crate::tunnel_server::record_stage(
                &frame,
                None,
                Some(opened.1.as_ref()),
                endpoint.via_endpoint.is_some(),
            );
            Ok(opened)
        };
        match timeout(DIAL_TIMEOUT, attempt).await {
            Ok(result) => result,
            Err(_) => Err(CoreError::Io(io::ErrorKind::TimedOut.into())),
        }
    }

    // Both orientations acknowledge the mux before the transport can
    // exchange records outside the reliable stream.
    async fn finish_dial(
        &self,
        cmd: FrameCmd,
        scheme: &str,
        mut stream: BoxedStream,
        session: Arc<dyn TunnelSession>,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        if cmd == FrameCmd::UdpMux {
            relvo_transport::frame::udp_mux::require_ready(&mut stream).await?;
            if self.transports.is_assigned_udp(scheme) {
                stream = session.clone().udp_mux(stream, true)?;
            }
        }
        Ok((stream, session))
    }

    async fn dial_return(
        &self,
        peer: Uuid,
        scheme: &str,
        frame: &RvFrameHeader,
        origin: Option<Origin>,
    ) -> Result<(BoxedStream, Arc<dyn TunnelSession>), CoreError> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        timeout(DIAL_TIMEOUT, async {
            let key = relvo_transport::reverse::ReturnPeer::new(peer, scheme);
            let (mut stream, session) = self.transports.reverse.take(key, frame.rule_id).await;
            if session.peer_node_id() != Some(peer) || !session.return_valid().await {
                return Err(invalid().into());
            }
            write_request(&mut stream, frame, origin).await?;
            let mut ready = [0; 3];
            tokio::io::AsyncReadExt::read_exact(&mut stream, &mut ready).await?;
            if &ready != b"RV2" {
                return Err(invalid().into());
            }
            self.finish_dial(frame.cmd, scheme, stream, session).await
        })
        .await
        .map_err(|_| CoreError::Io(io::ErrorKind::TimedOut.into()))?
    }
}

async fn write_request(
    stream: &mut BoxedStream,
    frame: &RvFrameHeader,
    origin: Option<Origin>,
) -> io::Result<()> {
    write_header(stream, frame)
        .await
        .map_err(io::Error::other)?;
    if let Some(origin) = origin {
        origin.write(stream).await?;
    }
    stream.flush().await
}

fn ingress_header(
    rule_id: Uuid,
    first: &crate::ResolvedHop,
    target: &TargetEndpoint,
    cmd: FrameCmd,
) -> io::Result<RvFrameHeader> {
    let grant: Option<relvo_transport::frame::GrantAuth> = first
        .grant
        .as_ref()
        .map(relvo_transport::frame::GrantAuth::from);
    let stage = ingress_stage(first, cmd)?;
    Ok(RvFrameHeader {
        flags: if grant.is_some() { FLAG_HAS_GRANT } else { 0 },
        hop_ttl: stage.map_or(DEFAULT_HOP_TTL, |s| s.remaining),
        rule_id,
        cmd,
        plan: stage.map(|s| s.plan),
        target: if target.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", target.host, target.port)
        } else {
            format!("{}:{}", target.host, target.port)
        },
        grant,
    })
}

fn ingress_stage(
    first: &crate::ResolvedHop,
    cmd: FrameCmd,
) -> io::Result<Option<relvo_proto::stage::Stage>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let stage = first
        .pro_extensions
        .get(relvo_proto::stage::CAPABILITY)
        .map(|v| relvo_proto::stage::Stage::parse(v).map_err(|_| invalid()))
        .transpose()?;
    if stage.is_some_and(|s| {
        s.remaining == 0
            || first.node_id.is_nil()
            || !first.valid_stage_metadata()
            || first.tunnel_credential.is_some()
            || !matches!(cmd, FrameCmd::TcpConnect | FrameCmd::UdpMux)
            || relvo_proto::diag::native_scheme(&first.scheme).is_none()
            || (first.grant.is_some() && (cmd != FrameCmd::TcpConnect || s.remaining != 2))
    }) {
        return Err(invalid());
    }
    Ok(stage)
}
