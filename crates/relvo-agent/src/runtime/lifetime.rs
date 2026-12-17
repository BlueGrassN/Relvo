//! Authorization and counters retained across tunnel listener replacements.
use std::collections::HashSet;
use std::sync::Arc;

use relvo_core::tunnel_server::admission::TunnelAdmissionControl;
use relvo_proto::SIGNED_GRANT_CAPABILITY;
use uuid::Uuid;

use super::RuntimeConfig;
use super::signed::{self, Ledger, SignedRoutes};
use crate::snapshot::Snapshot;

// Shared by all installed servers. Existing KeepExisting flows still consume their
// original permit, even after several policy or listener replacements.
pub(super) struct Lifetime {
    pub(super) control: TunnelAdmissionControl,
    pub(super) routes: Option<Arc<SignedRoutes>>,
    ledger: Ledger,
    pub(super) ingress: signed::Ingress,
    pub(super) slots: Arc<tokio::sync::Semaphore>,
}

impl Lifetime {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            control: TunnelAdmissionControl::default(),
            routes: None,
            ledger: Ledger::default(),
            ingress: signed::Ingress::default(),
            slots: Arc::new(tokio::sync::Semaphore::new(limit.max(1))),
        }
    }

    /// Called synchronously immediately after snapshot acceptance, before
    /// awaiting any engine work. A preview never renews a live budget.
    pub(super) fn advance(
        &mut self,
        config: &RuntimeConfig,
        old: Option<&Snapshot>,
        new: &Snapshot,
    ) -> HashSet<Uuid> {
        let routes = Arc::new(SignedRoutes::new(config, new, &mut self.ledger));
        let mut force = HashSet::new();
        if let Some(old) = old {
            for id in old.rules.keys().chain(new.rules.keys()) {
                let continuous = self
                    .routes
                    .as_ref()
                    .is_some_and(|a| a.grants.continuous(&routes.grants, *id));
                if force_cutoff(Some(old), new, *id, continuous) {
                    force.insert(*id);
                }
            }
        }
        let reset = old.is_none_or(|old| old.cluster_epoch != new.cluster_epoch);
        self.control.advance(|id| reset || force.contains(&id));
        routes.grants.commit();
        self.ingress.publish(routes.grants.clone());
        self.routes = Some(routes);
        force
    }

    pub(super) fn shutdown(&mut self) {
        self.control.shutdown();
    }
}

/// Ignore recipient view revisions and verified continuous lease refreshes.
/// Role, predecessor, proof, target, and other policy fields still participate.
fn same_policy<T: Clone + PartialEq>(
    previous: Option<&T>,
    replacement: Option<&T>,
    copy_revision: impl FnOnce(&mut T, &T),
) -> bool {
    match (previous, replacement) {
        (None, None) => true,
        (Some(a), Some(b)) if a == b => true,
        (Some(a), Some(b)) => {
            let mut normalized = a.clone();
            copy_revision(&mut normalized, b);
            &normalized == b
        }
        _ => false,
    }
}

fn force_cutoff(old: Option<&Snapshot>, new: &Snapshot, id: Uuid, continuous: bool) -> bool {
    use relvo_proto::v1::CutoffMode;
    let Some(old) = old else { return true };
    if old.cluster_epoch != new.cluster_epoch {
        return true;
    }
    let previous = old.rules.get(&id);
    let replacement = new.rules.get(&id);
    let grant = [previous, replacement]
        .into_iter()
        .flatten()
        .any(|r| r.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY));
    if grant && !continuous {
        return true;
    }
    if same_policy(previous, replacement, super::compile::copy_revision)
        && same_policy(old.egress.get(&id), new.egress.get(&id), |a, b| {
            a.version = b.version;
        })
    {
        return false;
    }
    // One shared stream admits new clients after its first datagram.
    // Keeping it across a policy change would preserve the old authority.
    grant
        || [previous, replacement].into_iter().flatten().any(|r| {
            r.pro_extensions
                .contains_key(relvo_proto::SIGNED_UDP_MUX_CAPABILITY)
        })
        || replacement.or(previous).is_some_and(|rule| {
            !matches!(
                CutoffMode::try_from(rule.cutoff_mode),
                Ok(CutoffMode::KeepExisting | CutoffMode::Unspecified)
            )
        })
}

#[cfg(test)]
mod cutoff_tests {
    use super::*;
    use relvo_proto::v1::{CutoffMode, EgressRulePolicy, RuleSpec, TunnelAssignment};

    #[test]
    fn only_the_node_view_version_is_ignored_for_a_force_cutoff_rule() {
        let id = Uuid::from_u128(42);
        let fixture = || Snapshot {
            cluster_epoch: "A".into(),
            config_version: 8,
            snapshot_hash: [1; 32],
            issued_at_unix: 1,
            rules: [(
                id,
                RuleSpec {
                    rule_id: id.to_string(),
                    version: 8,
                    cutoff_mode: CutoffMode::ForceTerminate.into(),
                    tunnel_assignment: Some(TunnelAssignment {
                        predecessor_node_ids: vec![Uuid::from_u128(1).to_string()],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )]
            .into_iter()
            .collect(),
            egress: [(
                id,
                EgressRulePolicy {
                    version: 8,
                    ..Default::default()
                },
            )]
            .into_iter()
            .collect(),
        };
        let old = fixture();
        let mut updated = fixture();
        updated.config_version += 1;
        updated.rules.get_mut(&id).unwrap().version = 9;
        updated.egress.get_mut(&id).unwrap().version = 9;
        updated
            .rules
            .insert(Uuid::from_u128(99), RuleSpec::default());
        assert!(!force_cutoff(Some(&old), &updated, id, false));

        let mut rotated = fixture();
        rotated
            .rules
            .get_mut(&id)
            .unwrap()
            .tunnel_assignment
            .as_mut()
            .unwrap()
            .predecessor_node_ids = vec![Uuid::from_u128(3).to_string()];
        assert!(force_cutoff(Some(&old), &rotated, id, false));
        let mut egress = fixture();
        egress.egress.get_mut(&id).unwrap().egress_bind_ip = Some("192.0.2.20".into());
        assert!(force_cutoff(Some(&old), &egress, id, false));
        let mut removed = fixture();
        removed.rules.remove(&id);
        assert!(force_cutoff(Some(&old), &removed, id, false));
        updated.cluster_epoch = "B".into();
        assert!(force_cutoff(Some(&old), &updated, id, false));
    }

    #[test]
    fn only_a_continuous_valid_lease_can_keep_granted_flows() {
        let id = Uuid::from_u128(21);
        let make = |version, marker| Snapshot {
            cluster_epoch: "A".into(),
            config_version: version,
            snapshot_hash: [1; 32],
            issued_at_unix: 1,
            rules: [(
                id,
                RuleSpec {
                    rule_id: id.to_string(),
                    cutoff_mode: CutoffMode::KeepExisting.into(),
                    version,
                    pro_extensions: [(SIGNED_GRANT_CAPABILITY.to_owned(), vec![marker])]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
            )]
            .into_iter()
            .collect(),
            egress: std::collections::BTreeMap::new(),
        };
        let old = make(1, 1);
        let mut new = make(2, 2);
        assert!(!force_cutoff(Some(&old), &new, id, true));
        assert!(force_cutoff(Some(&old), &new, id, false));
        new.rules.get_mut(&id).unwrap().listen_port_start = 4141;
        assert!(force_cutoff(Some(&old), &new, id, true));
        new.rules.clear();
        assert!(force_cutoff(Some(&old), &new, id, false));
    }
}
