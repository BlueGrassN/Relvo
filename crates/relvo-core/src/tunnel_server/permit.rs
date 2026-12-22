//! Admission and lifetime of an externally authorized data stream.
use super::{CoreError, TunnelServerModule, denied};
use relvo_transport::AsyncStream;
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

pub trait FlowStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<S: AsyncRead + AsyncWrite + Send + Unpin> FlowStream for S {}

/// Both directions of the payload must pass through the same permit.
#[async_trait::async_trait]
pub trait FlowPermit: Send + Sync {
    /// Acquire capacity before opening a destination socket.
    async fn reserve(&self) -> io::Result<()>;
    /// Complete on withdrawal or expiry, even if the socket stays idle.
    async fn expired(&self);
    /// Wrap writes to each endpoint after locally generated prefixes.
    fn meter<'a>(&'a self, stream: &'a mut dyn AsyncStream) -> Box<dyn FlowStream + 'a>;
}

impl dyn FlowPermit + '_ {
    pub async fn run(
        &self,
        flow: impl Future<Output = Result<(), CoreError>>,
    ) -> Result<(), CoreError> {
        tokio::select! {
            biased;
            () = self.expired() => Err(denied("stream authorization expired")),
            result = flow => result,
        }
    }
}

impl TunnelServerModule {
    /// Verify the presented identity, scope and expiry before any dispatch.
    pub(super) async fn verify_presented_grant(
        &self,
        grant: &relvo_transport::frame::GrantAuth,
        rule_id: Uuid,
    ) -> Result<Box<dyn FlowPermit>, CoreError> {
        let Some(verifier) = self.grant_verifier() else {
            tracing::warn!(
                rule_id = %rule_id,
                "peer grant presented but no grant verifier configured; denying fail-closed"
            );
            return Err(denied(
                "peer grant presented but no grant verifier configured",
            ));
        };
        let grant_check = verifier
            .verify_grant(grant.grant_id, &grant.proof, rule_id)
            .await?;
        if grant_check.grant_id != grant.grant_id {
            return Err(denied("verified grant id does not match presented grant"));
        }
        if grant_check.subject_rule_id != Some(rule_id) {
            return Err(denied("verified grant is bound to a different rule"));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok());
        if now.is_none_or(|now| grant_check.expires_at_unix <= now) {
            return Err(denied("peer grant expired"));
        }
        verifier.open_flow(&grant_check)
    }
}
