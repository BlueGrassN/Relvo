//! A local observation of an authenticated route stage. The plan tag is
//! shared across recipients even when their snapshot versions differ.
use relvo_transport::{TunnelSession, frame::RvFrameHeader};
use uuid::Uuid;

pub(crate) fn record_stage(
    frame: &RvFrameHeader,
    previous: Option<Uuid>,
    next: Option<&dyn TunnelSession>,
    via: bool,
) {
    // Record only the accepted edge. Never log the frame, credentials,
    // target, dial address or the rest of the operator's planned route.
    if let Some(plan) = frame.plan {
        tracing::debug!(
            target: "relvo_core::route_stage",
            rule = %frame.rule_id,
            plan = %Uuid::from_bytes(plan).simple(),
            remaining = frame.hop_ttl,
            command = ?frame.cmd,
            previous = previous.map(tracing::field::display),
            next = next.and_then(TunnelSession::peer_node_id).map(tracing::field::display),
            via,
            "authenticated route stage"
        );
    }
}
