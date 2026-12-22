use super::{EgressPolicy, denied, diagnostic};
use crate::{CoreError, TunnelEndpoint};
use async_trait::async_trait;
use relvo_transport::frame::RvFrameHeader;
use std::net::SocketAddr;
use uuid::Uuid;

/// Authorizes requests by actual peer. Frame fields are untrusted.
/// `peer_node_id` is the authenticated node identity verified by the
/// transport for this session, when one was verified (`None` for transports
/// that cannot authenticate a node, e.g. raw). It is supplied by the
/// transport, never by frame contents.
#[async_trait]
pub trait TunnelPolicy: Send + Sync {
    /// Signed local forwarding context. Only a rule with a plan
    /// can relay traffic to another node.
    fn route_stage(&self, _rule: Uuid) -> Option<relvo_proto::stage::Stage> {
        None
    }

    /// No relay policy is installed by default. A marked outbound hop
    /// without its validated selector must never dial the placeholder.
    fn relay_selector(&self, _rule: Uuid) -> Option<&dyn crate::TargetSelector> {
        None
    }

    /// Additional authorization for `UdpMux` only. Existing relay and egress
    /// approvals remain mandatory. The node is the authenticated predecessor.
    fn allow_udp_mux(
        &self,
        _scheme: &str,
        _peer: SocketAddr,
        _node: Uuid,
        _header: &RvFrameHeader,
    ) -> bool {
        false
    }

    /// Returns the approved next node ID and its configured transport endpoint.
    ///
    /// Relays require an authenticated, non-nil TLS or WSS peer. The local
    /// plan is the sole authority for the next endpoint and node identity.
    fn relay(
        &self,
        _: SocketAddr,
        _: Option<Uuid>,
        _: &RvFrameHeader,
    ) -> Option<(Uuid, &TunnelEndpoint)> {
        None
    }
    fn egress(&self, _: SocketAddr, _: Option<Uuid>, _: &RvFrameHeader) -> Option<&EgressPolicy> {
        None
    }
    /// Authorize with the real listener transport, never the frame's claimed next hop.
    /// Embedding policies which do not constrain the incoming transport retain the
    /// existing hooks; addressed signed roles must use these transport-aware hooks.
    fn relay_on(
        &self,
        _scheme: &str,
        peer: SocketAddr,
        node: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<(Uuid, &TunnelEndpoint)> {
        self.relay(peer, node, frame)
    }
    fn egress_on(
        &self,
        _scheme: &str,
        peer: SocketAddr,
        node: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<&EgressPolicy> {
        self.egress(peer, node, frame)
    }
    /// Handles final-hop Echo on the accepted leg delivered by the
    /// dispatcher. Implementations verify the peer from the leg itself
    /// (`AcceptedDiag::peer_node_id`, the transport-authenticated identity)
    /// and enforce their own byte and concurrency budgets before using the
    /// stream; a socket address or frame fields alone never prove identity.
    async fn diagnostic(&self, _: diagnostic::AcceptedDiag<'_>) -> Result<(), CoreError> {
        Err(denied("diagnostic scope was not approved"))
    }
    /// Handles one adjacent throughput leg. Verify peer identity and route scope, and
    /// enforce byte and concurrency limits before using the supplied stream.
    async fn diagnostic_throughput(
        &self,
        _: diagnostic::AcceptedDiag<'_>,
    ) -> Result<(), CoreError> {
        Err(denied("diagnostic throughput scope was not approved"))
    }
}
