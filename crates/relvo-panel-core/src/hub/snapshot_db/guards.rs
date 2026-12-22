//! Attach recipient-specific data only after path and grant verification.
use super::{
    ApiError, DatabaseTransaction, DbSnapshotSource, Topology, Uuid, route, rule::ProjectedRule,
};
use crate::hub::flow::{GuardBatch, GuardBindings};
use relvo_proto::v1::{RuleSpec, TunnelRole};
use std::collections::HashMap;

fn attach(
    bindings: &mut GuardBindings,
    capability: &'static str,
    targets: &mut [(&route::Model, &mut RuleSpec)],
) -> Result<(), ApiError> {
    for (owner, rule) in targets {
        if let Some(data) = bindings.remove(&(owner.workspace_id, owner.id)) {
            rule.guard
                .get_or_insert_default()
                .pro_extensions
                .insert(capability.to_owned(), data);
        }
    }
    if !bindings.is_empty() {
        return Err(ApiError::internal("unrequested guard binding"));
    }
    Ok(())
}

impl DbSnapshotSource {
    pub(super) async fn attach_guards(
        &self,
        tx: &DatabaseTransaction,
        node_id: Uuid,
        topology: &Topology,
        routes: &[route::Model],
        projected: &mut [ProjectedRule],
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), ApiError> {
        let (flow, inspection) = (self.flow.get(), self.inspection.get());
        let extensions = flow.is_some() || inspection.is_some();
        if projected.is_empty() || (!extensions && topology.sources.is_empty()) {
            return Ok(());
        }
        let owners: HashMap<_, _> = routes.iter().map(|r| (r.id, r)).collect();
        let mut targets = Vec::new();
        for (rule, _) in projected {
            if rule
                .tunnel_assignment
                .as_ref()
                .is_some_and(|a| a.role != i32::from(TunnelRole::Ingress))
            {
                continue;
            }
            let owner = Uuid::try_parse(&rule.rule_id)
                .ok()
                .filter(|id| {
                    id.hyphenated()
                        .encode_lower(&mut Uuid::encode_buffer())
                        .as_bytes()
                        == rule.rule_id.as_bytes()
                })
                .and_then(|id| owners.get(&id).copied())
                .ok_or_else(|| ApiError::internal("unknown guard owner"))?;
            if let Some(sources) = topology.sources.get(&owner.ingress_group_id) {
                sources.restrict(rule.guard.get_or_insert_default())?;
            }
            // Quota withdrawal placeholders contain no targets or signed
            // assignment and cannot confer ingress authority on a receiver.
            if extensions && !rule.targets.is_empty() {
                targets.push((owner, rule));
            }
        }
        if targets.is_empty() {
            return Ok(());
        }
        let rows: Vec<_> = targets.iter().map(|(owner, _)| *owner).collect();
        let batch = GuardBatch {
            tx,
            node_id,
            epoch: self.epoch(),
            routes: &rows,
            at,
        };
        if let Some(source) = flow {
            let mut data = source.bindings(batch).await?;
            attach(&mut data, source.capability(), &mut targets)?;
        }
        if let Some(source) = inspection {
            let mut data = source.bindings(batch).await?;
            attach(&mut data, source.capability(), &mut targets)?;
        }
        Ok(())
    }
}
