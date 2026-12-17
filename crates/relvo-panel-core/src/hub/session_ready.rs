//! Check a proposed pinned, local path against the same authority used
//! when projecting a signed view. No snapshot or version is issued here.
use super::{Hub, snapshot_access::GroupAccess, snapshot_roles::Topology};
use crate::{
    dto::route::HopDto,
    entity::route,
    error::{ApiError, ErrorCode},
    state::AssignedStreams,
};
use sea_orm::DatabaseTransaction;
use uuid::Uuid;

impl Hub {
    /// Wait for the current session to confirm its protocol revision in `ResumeCheck`.
    #[must_use]
    pub fn has_tunnel_session(&self, node_id: Uuid) -> bool {
        self.slots
            .get(&node_id)
            .is_some_and(|slot| slot.resumed.get().is_some())
    }

    /// Require a resumed session for each participant in an updated
    /// native tunnel. An explicit egress group narrows the policy check to
    /// that group, even when the node has other memberships.
    pub async fn check_local_tunnel(
        &self,
        tx: &DatabaseTransaction,
        model: &route::Model,
        hops: &[HopDto],
        egress_group: Option<Uuid>,
    ) -> Result<(), ApiError> {
        let denied = || ApiError::forbidden("local tunnel placement is unavailable");
        let entry = model.pinned_ingress_node_id.ok_or_else(denied)?;
        let exit = hops.last().ok_or_else(denied)?.node_id;
        let topology = Topology::load(tx, AssignedStreams::default()).await?;
        let mut groups = topology.egress_groups(exit);
        if let Some(requested) = egress_group {
            groups.retain(|id| *id == requested);
        }
        if groups.is_empty()
            || !GroupAccess::default()
                .allows(tx, model.workspace_id, model.ingress_group_id, &groups)
                .await?
        {
            return Err(denied());
        }
        for participant in std::iter::once(entry).chain(hops.iter().map(|h| h.node_id)) {
            topology
                .assignment(model, hops, participant, false)
                .map_err(|_| denied())?;
            if !self.has_tunnel_session(participant) {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "tunnel session is not ready",
                ));
            }
        }
        Ok(())
    }
}
