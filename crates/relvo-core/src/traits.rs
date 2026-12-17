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
    async fn select_route(
        &self,
        rule_id: Uuid,
        ctx: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError>;

    async fn report_outcome(&self, rule_id: Uuid, endpoint: &str, ok: bool, rtt_ms: Option<u32>);
}

pub trait ConnPermit: Send + Sync {}

#[async_trait]
pub trait TrafficInterceptor: Send + Sync {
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
}
