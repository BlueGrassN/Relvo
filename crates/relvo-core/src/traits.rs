use async_trait::async_trait;
use uuid::Uuid;

pub use relvo_transport::traits::*;

use crate::types::{
    BillingUsageInput, ConnectionContext, CoreError, RouteDecision, VerifiedPeerGrant,
};

pub trait RouteMatcher: Send + Sync {
    fn match_route(&self, ctx: &ConnectionContext) -> Option<Uuid>;
}

#[async_trait]
pub trait TargetSelector: Send + Sync {
    /// Validate a selector policy at its ingress or designated exit.
    /// A selector that only supplies static routes cannot authorize a policy.
    fn validate_selection(
        &self,
        _node: Uuid,
        _rule: &relvo_proto::v1::RuleSpec,
    ) -> Result<(), &'static str> {
        Err("unsupported selection policy")
    }

    /// Establish an authenticated first leg under an assigned policy. Stream
    /// opening and writing the request stay in core, outside all dial retries.
    async fn connect_ingress(
        &self,
        _route: &RouteDecision,
        _registry: &relvo_transport::registry::TransportRegistry,
        _budget: std::time::Duration,
    ) -> Result<std::sync::Arc<dyn TunnelSession>, CoreError> {
        Err(CoreError::PolicyDenied(
            "unsupported selection policy".into(),
        ))
    }

    /// Called only after authenticating the predecessor, the signed local
    /// stage and the target. No request or user bytes have been written.
    async fn connect_relay(
        &self,
        _frame: &relvo_transport::frame::RvFrameHeader,
        _previous: Uuid,
        _registry: &relvo_transport::registry::TransportRegistry,
        _budget: std::time::Duration,
    ) -> Result<std::sync::Arc<dyn TunnelSession>, CoreError> {
        Err(CoreError::PolicyDenied("unsupported relay policy".into()))
    }

    /// An opt-in listener may reuse a channel for new associations with
    /// the same opaque key. Ordinary listeners have one static channel.
    fn datagram_plan(&self) -> Option<[u8; 16]> {
        None
    }

    /// Validated identity of the immutable channel policy. An implementation
    /// may omit readiness bits only when new clients are admitted separately
    /// and cannot reach retired channels. None requires fresh authorization.
    fn datagram_authority(&self) -> Option<[u8; 32]> {
        None
    }

    fn datagram_lane(&self, _route: &RouteDecision) -> Result<u32, CoreError> {
        Err(CoreError::PolicyDenied("unsupported UDP selection".into()))
    }

    async fn select_route(
        &self,
        rule_id: Uuid,
        ctx: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError>;

    async fn report_outcome(&self, rule_id: Uuid, endpoint: &str, ok: bool, rtt_ms: Option<u32>);
}

pub trait ConnPermit: Send + Sync {
    /// A remotely revocable admission can stop its owner even during dial or pacing.
    fn termination(&self) -> Option<tokio_util::sync::CancellationToken> {
        None
    }
    fn on_datagram(&self) {}

    /// Notify an independent UDP reply loop without extending the permit lifetime.
    fn reply_observer(&self) -> Option<Box<dyn Fn() + Send + Sync>> {
        None
    }
}

pub(crate) async fn terminated(token: Option<&tokio_util::sync::CancellationToken>) {
    match token {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

#[async_trait]
pub trait TrafficInterceptor: Send + Sync {
    fn listener(&self) -> Option<&dyn crate::guard::ListenerAdapter> {
        None
    }
    /// Optional immutable admission checks for this rule generation.
    fn inspector(&self) -> Option<&dyn crate::guard::Inspector> {
        None
    }

    async fn check_and_acquire(
        &self,
        ctx: &ConnectionContext,
        first_packet: Option<&[u8]>,
    ) -> Result<Box<dyn ConnPermit>, CoreError>;
}

pub trait RateCalculator: Send + Sync {
    fn calculate_billable_bytes(&self, usage: &BillingUsageInput) -> u64;
}

#[async_trait]
pub trait PeerGrantVerifier: Send + Sync {
    async fn verify_grant(
        &self,
        grant_id: Uuid,
        proof: &[u8],
        rule_id: Uuid,
    ) -> Result<VerifiedPeerGrant, CoreError>;

    /// Authenticating a presentation is insufficient on its own. The same
    /// provider must authorize this stream and control its lifetime.
    fn open_flow(
        &self,
        _verified: &VerifiedPeerGrant,
    ) -> Result<Box<dyn crate::tunnel_server::FlowPermit>, CoreError> {
        Err(CoreError::PolicyDenied(
            "missing grant flow authorization".into(),
        ))
    }
}
