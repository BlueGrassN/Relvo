//! Check the committed lease at each new ingress decision. A handler can live
//! through many lease refreshes without being rebound. Expiry also retires
//! held connections through the normal force-cutoff path.
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use relvo_core::engine::SelectorFactory;
use relvo_core::{ConnectionContext, CoreError, RouteDecision, TargetSelector};
use tokio::sync::watch;
use uuid::Uuid;

use super::grants::Grants;
use crate::conn::now_unix;
use crate::runtime::{AgentRuntime, RuntimeError};

pub(in crate::runtime) struct Ingress(watch::Sender<Arc<Grants>>);

impl Default for Ingress {
    fn default() -> Self {
        Self(watch::Sender::new(Arc::default()))
    }
}

impl Ingress {
    pub(in crate::runtime) fn publish(&self, grants: Arc<Grants>) {
        self.0.send_replace(grants);
    }

    pub(in crate::runtime) fn factory(
        &self,
        configured: Option<Arc<SelectorFactory>>,
    ) -> Arc<SelectorFactory> {
        let current = self.0.clone();
        Arc::new(move |route| {
            let inner: Arc<dyn TargetSelector> = match &configured {
                Some(factory) => factory(route),
                None => Arc::new(route.clone()),
            };
            if route.hops.first().is_some_and(|h| h.grant.is_some()) {
                Arc::new(Guarded {
                    expected: route.clone(),
                    current: current.subscribe(),
                    inner,
                })
            } else {
                inner
            }
        })
    }
}

struct Guarded {
    expected: RouteDecision,
    current: watch::Receiver<Arc<Grants>>,
    inner: Arc<dyn TargetSelector>,
}

impl TargetSelector for Guarded {
    fn select_route<'s, 'c, 'f>(
        &'s self,
        rule: Uuid,
        ctx: &'c ConnectionContext,
    ) -> Pin<Box<dyn Future<Output = Result<RouteDecision, CoreError>> + Send + 'f>>
    where
        's: 'f,
        'c: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            let denied =
                || CoreError::InvalidGrant("inactive grant or changed signed route".into());
            let grant = self
                .expected
                .hops
                .first()
                .and_then(|hop| hop.grant.as_ref())
                .ok_or_else(denied)?;
            if !self.current.borrow().live_ingress(rule, grant) {
                return Err(denied());
            }
            let mut route = self.inner.select_route(rule, ctx).await?;
            let allowed = route.rule_id == self.expected.rule_id
                && route.hops == self.expected.hops
                && route
                    .target
                    .as_ref()
                    .zip(self.expected.target.as_ref())
                    .is_some_and(|(a, b)| {
                        a.host == b.host
                            && a.port == b.port
                            && a.dns_policy == b.dns_policy
                            && a.allow_private_lan == b.allow_private_lan
                    })
                && self.current.borrow().live_ingress(rule, grant);
            if !allowed {
                if let Some(target) = &route.target {
                    let endpoint = format!("{}:{}", target.host, target.port);
                    self.inner
                        .report_outcome(rule, &endpoint, false, None)
                        .await;
                }
                return Err(denied());
            }
            let presentation = route
                .hops
                .first_mut()
                .and_then(|hop| hop.grant.as_mut())
                .ok_or_else(denied)?;
            self.current.borrow().present(rule, presentation)?;
            Ok(route)
        })
    }

    fn report_outcome<'s, 'e, 'f>(
        &'s self,
        rule: Uuid,
        endpoint: &'e str,
        ok: bool,
        rtt_ms: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'f>>
    where
        's: 'f,
        'e: 'f,
        Self: 'f,
    {
        self.inner.report_outcome(rule, endpoint, ok, rtt_ms)
    }
}

impl AgentRuntime {
    /// Next time an embedding supervisor must retire offline ingress leases.
    #[must_use]
    pub fn ingress_grant_deadline(&self) -> Option<i64> {
        self.tunnel_lifetime
            .routes
            .as_ref()?
            .grants
            .ingress_deadline
    }

    /// Revalidate the current signed view against wall time. A true result
    /// requires refreshing the caller's tunnel accept loops.
    pub async fn retire_expired_grants(&mut self) -> Result<bool, RuntimeError> {
        if self.ingress_grant_deadline().is_none_or(|d| d > now_unix()) {
            return Ok(false);
        }
        let Some(current) = self.current_snapshot() else {
            return Ok(false);
        };
        let result = self.reconcile_engine(&current, Some(&current)).await?;
        Ok(result.tunnel_rotated || result.tunnel_stale)
    }
}
