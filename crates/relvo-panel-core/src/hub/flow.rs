//! Optional control requests and signed per-rule guard configuration.
//! Session identity and authorized assignments come exclusively from the hub.
use std::sync::Arc;

use async_trait::async_trait;
use relvo_proto::v1::{ControlEnvelope, Protocol};
use sea_orm::DatabaseTransaction;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::{Hub, handlers::queue, seams::now_unix};
use crate::error::ApiError;

pub struct FlowSession<'a> {
    hub: &'a Hub,
    capability: &'static str,
    pub node_id: Uuid,
    pub session_id: Uuid,
}

impl FlowSession<'_> {
    /// Restrict authority to ingress bindings actually issued to this recipient.
    #[must_use]
    pub fn binding(&self, rule_id: Uuid) -> Option<(Protocol, Vec<u8>)> {
        let view = self.hub.sent.get(&self.node_id)?;
        let id = rule_id.to_string();
        let rule = view.snapshot.rules.iter().find(|r| r.rule_id == id)?;
        let data = rule.guard.as_ref()?.pro_extensions.get(self.capability)?;
        Some((rule.protocol(), data.clone()))
    }

    #[must_use]
    pub fn current(&self) -> bool {
        self.hub
            .slot(self.node_id)
            .is_some_and(|slot| slot.session_id == self.session_id)
    }
}

/// The already authorized ingress rows for one recipient in one snapshot.
/// The transaction and owners are borrowed only for the current projection.
#[derive(Clone, Copy)]
pub struct GuardBatch<'a> {
    pub tx: &'a DatabaseTransaction,
    pub node_id: Uuid,
    pub epoch: &'a str,
    pub routes: &'a [&'a crate::entity::route::Model],
    pub at: chrono::DateTime<chrono::Utc>,
}

/// A provider can only attach data to a requested (workspace, route) pair.
pub type GuardBindings = std::collections::HashMap<(Uuid, Uuid), Vec<u8>>;

#[derive(Clone, Copy)]
pub struct Exhausted {
    pub workspace: Uuid,
    pub route: Uuid,
    pub workspace_exhausted: bool,
    pub rule_exhausted: bool,
}

#[async_trait]
pub trait FlowCoordinator: Send + Sync {
    fn capability(&self) -> &'static str;
    async fn bindings(&self, batch: GuardBatch<'_>) -> Result<GuardBindings, ApiError>;

    /// Deleted rules that require a final signed stop at this recipient.
    /// A provider supplies only identifiers and protocols, never a listener.
    async fn withdrawals(
        &self,
        _tx: &DatabaseTransaction,
        _node: Uuid,
    ) -> Result<Vec<(Uuid, Protocol)>, ApiError> {
        Ok(Vec::new())
    }

    /// Called under the node generation lock, after matching an inactive
    /// receipt to the current authenticated session's signed view.
    async fn acknowledge_withdrawals(
        &self,
        _tx: &DatabaseTransaction,
        _node: Uuid,
        _version: i64,
        _ids: &[Uuid],
    ) -> Result<std::collections::HashSet<Uuid>, ApiError> {
        Ok(std::collections::HashSet::new())
    }

    /// Alternative bindings still use ordinary pool, overlap and quota checks.
    async fn accepts_listener(&self, _input: &crate::services::route::model::RouteInput) -> bool {
        false
    }
    /// The same decision applies to ledger transitions and fresh snapshots.
    /// Omitted entries preserve the built-in quota suspension path.
    async fn quota_overrides(
        &self,
        _tx: &DatabaseTransaction,
        _rows: &[Exhausted],
        _at: chrono::DateTime<chrono::Utc>,
    ) -> Result<std::collections::HashSet<(Uuid, Uuid)>, ApiError> {
        Ok(std::collections::HashSet::new())
    }

    async fn continue_after_quota(
        &self,
        tx: &DatabaseTransaction,
        workspace: Uuid,
        route: Uuid,
        workspace_exhausted: bool,
        rule_exhausted: bool,
    ) -> Result<bool, ApiError> {
        let row = Exhausted {
            workspace,
            route,
            workspace_exhausted,
            rule_exhausted,
        };
        Ok(self
            .quota_overrides(tx, &[row], chrono::Utc::now())
            .await?
            .contains(&(workspace, route)))
    }

    async fn request(&self, session: FlowSession<'_>, data: &[u8]) -> Option<Vec<u8>>;
}

impl Hub {
    pub fn set_flow_coordinator(
        &self,
        provider: Arc<dyn FlowCoordinator>,
    ) -> Result<(), &'static str> {
        if self
            .inspection
            .get()
            .is_some_and(|s| s.capability() == provider.capability())
        {
            return Err("duplicate guard capability");
        }
        self.snapshots.set_flow_coordinator(provider.clone())?;
        self.flow
            .set(provider)
            .map_err(|_| "flow coordinator already installed")
    }
}

pub(super) async fn dispatch(
    hub: &Arc<Hub>,
    node_id: Uuid,
    outbound: &mpsc::Sender<ControlEnvelope>,
    envelope: &ControlEnvelope,
) -> Option<bool> {
    // Share the authenticated session framing, never the policy providers.
    let (name, data) = envelope.pro_extensions.iter().next()?;
    let inspection = hub.inspection.get().filter(|p| p.capability() == name);
    let key = if let Some(source) = inspection {
        source.capability()
    } else {
        hub.flow
            .get()
            .filter(|p| p.capability() == name)?
            .capability()
    };
    let slot = hub.slot(node_id)?;
    if inspection.is_some() && slot.resumed.get().is_none() {
        return Some(true);
    }
    if !slot.tx.same_channel(outbound)
        || slot.resumed.get().is_none()
        || !envelope.reply_to.is_empty()
        || Uuid::parse_str(&envelope.msg_id).is_err()
        || envelope.pro_extensions.len() != 1
        || data.len() > relvo_proto::MAX_CONTROL_FRAME_BYTES.saturating_sub(1024)
    {
        return Some(false);
    }
    let session = FlowSession {
        hub,
        capability: key,
        node_id,
        session_id: slot.session_id,
    };
    let reply = match inspection {
        Some(source) => source.report(session, data).await?,
        None => hub.flow.get()?.request(session, data).await?,
    };
    if !hub
        .slot(node_id)
        .is_some_and(|s| s.tx.same_channel(outbound))
    {
        return Some(false);
    }
    let response = ControlEnvelope {
        msg_id: Uuid::new_v4().to_string(),
        sent_at_unix: now_unix(),
        correlation_id: envelope.correlation_id.clone(),
        reply_to: envelope.msg_id.clone(),
        pro_extensions: [(key.to_owned(), reply)].into(),
        payload: None,
    };
    Some(queue(hub, Some(node_id), outbound, response))
}
