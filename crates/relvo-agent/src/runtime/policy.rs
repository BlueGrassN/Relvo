//! A policy is bound to exactly one signed snapshot and its authorized probes.
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use relvo_core::tunnel_server::diagnostic::AcceptedDiag;
use relvo_core::tunnel_server::{EgressPolicy, TunnelPolicy};
use relvo_core::{CoreError, TunnelEndpoint};
use relvo_transport::frame::RvFrameHeader;
use uuid::Uuid;

pub(super) fn tunnel_endpoint_of(hop: &relvo_core::ResolvedHop) -> TunnelEndpoint {
    TunnelEndpoint {
        scheme: hop.scheme.clone(),
        endpoint: hop.endpoint.clone(),
        via_endpoint: hop.via_endpoint.clone(),
        server_name: hop.server_name.clone(),
        pinned_spki_sha256: hop.pinned_spki_sha256.clone(),
        auth_credential: hop.tunnel_credential.clone(),
        pro_extensions: hop.pro_extensions.clone(),
    }
}

pub struct SnapshotTunnelPolicy {
    signed: Arc<super::signed::SignedRoutes>,
    diag: Option<Arc<dyn TunnelPolicy>>,
}

impl std::fmt::Debug for SnapshotTunnelPolicy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SnapshotTunnelPolicy")
            .field("relay_entries", &self.relay_entry_count())
            .field("egress_entries", &self.egress_entry_count())
            .field("diag_delegate", &self.diag.is_some())
            .finish_non_exhaustive()
    }
}

impl SnapshotTunnelPolicy {
    pub(super) fn new(
        signed: Arc<super::signed::SignedRoutes>,
        diag: Option<Arc<dyn TunnelPolicy>>,
    ) -> Self {
        Self { signed, diag }
    }

    pub(super) fn installed(&self, routes: &Arc<super::signed::SignedRoutes>) -> bool {
        Arc::ptr_eq(&self.signed, routes)
    }

    #[must_use]
    pub fn relay_entry_count(&self) -> usize {
        self.signed.role_counts().0
    }

    #[must_use]
    pub fn egress_entry_count(&self) -> usize {
        self.signed.role_counts().1
    }
}

fn denied(message: &str) -> CoreError {
    CoreError::PolicyDenied(message.to_owned())
}

impl TunnelPolicy for SnapshotTunnelPolicy {
    fn route_stage(&self, rule: Uuid) -> Option<relvo_proto::stage::Stage> {
        self.signed.stage(rule)
    }

    fn relay_selector(&self, rule: Uuid) -> Option<&dyn relvo_core::TargetSelector> {
        self.signed.selector(rule)
    }

    fn allow_udp_mux(
        &self,
        scheme: &str,
        _peer: SocketAddr,
        node: Uuid,
        frame: &RvFrameHeader,
    ) -> bool {
        frame.cmd == relvo_transport::frame::FrameCmd::UdpMux
            && if self
                .signed
                .stage(frame.rule_id)
                .is_none_or(|s| s.remaining == 0)
            {
                self.signed.egress(scheme, Some(node), frame).is_some()
            } else {
                self.signed.relay(scheme, Some(node), frame).is_some()
            }
    }

    fn relay_on(
        &self,
        scheme: &str,
        _peer: SocketAddr,
        peer_node_id: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<(Uuid, &TunnelEndpoint)> {
        self.signed.relay(scheme, peer_node_id, frame)
    }

    fn egress_on(
        &self,
        scheme: &str,
        _peer: SocketAddr,
        peer_node_id: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<&EgressPolicy> {
        self.signed.egress(scheme, peer_node_id, frame)
    }

    fn diagnostic<'s, 'd, 'f>(
        &'s self,
        diag: AcceptedDiag<'d>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            match &self.diag {
                Some(delegate) => delegate.diagnostic(diag).await,
                None => Err(denied("diagnostic scope was not approved")),
            }
        })
    }

    fn diagnostic_throughput<'s, 'd, 'f>(
        &'s self,
        diag: AcceptedDiag<'d>,
    ) -> Pin<Box<dyn Future<Output = Result<(), CoreError>> + Send + 'f>>
    where
        's: 'f,
        'd: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            match &self.diag {
                Some(delegate) => delegate.diagnostic_throughput(diag).await,
                None => Err(denied("diagnostic throughput scope was not approved")),
            }
        })
    }
}
