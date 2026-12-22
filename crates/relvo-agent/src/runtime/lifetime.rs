//! Authorization and counters retained across tunnel listener replacements.
use std::collections::HashSet;
use std::sync::Arc;

use relvo_core::tunnel_server::admission::TunnelAdmissionControl;
use relvo_proto::SIGNED_GRANT_CAPABILITY;
use uuid::Uuid;

use super::RuntimeConfig;
use super::signed::{self, Provider, SignedRoutes};
use crate::snapshot::Snapshot;

// Shared by all installed servers. Existing KeepExisting flows still consume their
// original permit, even after several policy or listener replacements.
pub(super) struct Lifetime {
    pub(super) control: TunnelAdmissionControl,
    pub(super) routes: Option<Arc<SignedRoutes>>,
    provider: Provider,
    pub(super) ingress: signed::Ingress,
    pub(super) slots: Arc<tokio::sync::Semaphore>,
}

impl Lifetime {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            control: TunnelAdmissionControl::default(),
            routes: None,
            provider: None,
            ingress: signed::Ingress::default(),
            slots: Arc::new(tokio::sync::Semaphore::new(limit.max(1))),
        }
    }

    /// Called synchronously immediately after snapshot acceptance, before
    /// awaiting any engine work. A preview never publishes live access.
    pub(super) fn advance(
        &mut self,
        config: &RuntimeConfig,
        old: Option<&Snapshot>,
        new: &Snapshot,
    ) -> HashSet<Uuid> {
        let routes = Arc::new(SignedRoutes::new(config, new, &mut self.provider));
        let mut force = HashSet::new();
        if let Some(old) = old {
            for id in old.rules.keys().chain(new.rules.keys()) {
                let continuous = self
                    .routes
                    .as_ref()
                    .is_some_and(|a| a.grants.continuous(&routes.grants, *id));
                if force_cutoff(Some(old), new, *id, continuous)
                    && !self.routes.as_ref().is_some_and(|prior| {
                        prior.channels.get(id).is_some_and(|key| {
                            routes.channels.get(id) == Some(key) && readiness_only(old, new, *id)
                        })
                    })
                {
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

/// Only invoked after the verified selector attests an identical channel
/// authority for both publications. The entire remaining signed rule must
/// match, including the recipient, plan, target and admission policy.
fn readiness_only(old: &Snapshot, new: &Snapshot, id: Uuid) -> bool {
    use relvo_proto::v1::{CutoffMode, Protocol};
    let (Some(a), Some(b)) = (old.rules.get(&id), new.rules.get(&id)) else {
        return false;
    };
    if old.cluster_epoch != new.cluster_epoch
        || old.egress.contains_key(&id)
        || new.egress.contains_key(&id)
        || a.protocol != i32::from(Protocol::Udp)
        || !matches!(
            CutoffMode::try_from(a.cutoff_mode),
            Ok(CutoffMode::KeepExisting | CutoffMode::Unspecified)
        )
        || a.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
        || !a
            .pro_extensions
            .contains_key(relvo_proto::SIGNED_UDP_MUX_CAPABILITY)
        || !a
            .pro_extensions
            .contains_key(relvo_proto::stage::CAPABILITY)
    {
        return false;
    }
    let mut normalized = a.clone();
    let (Some(prev), Some(next)) = (normalized.hops.last_mut(), b.hops.last()) else {
        return false;
    };
    if prev.pro_extensions.len() != 1 || next.pro_extensions.len() != 1 {
        return false;
    }
    let Some((key, payload)) = prev.pro_extensions.iter_mut().next() else {
        return false;
    };
    let Some(update) = next.pro_extensions.get(key) else {
        return false;
    };
    if !relvo_proto::stage::is_policy(key) || update == payload {
        return false;
    }
    payload.clone_from(update);
    normalized.version = b.version;
    &normalized == b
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

/// A signed multiplexed UDP stream can admit many clients. Preserve it only
/// when all authority, placement and session fields match exactly and only
/// the live buckets need retuning. Never bridge an epoch, grant or hard cut.
pub(super) fn pacing_only(old: &Snapshot, new: &Snapshot, id: Uuid) -> bool {
    use relvo_proto::v1::{CutoffMode, Protocol, RateLimitSpec, RouteLifecycleState};
    fn copy_rates(a: Option<&mut RateLimitSpec>, b: Option<&RateLimitSpec>) {
        if let (Some(a), Some(b)) = (a, b) {
            a.set_byte_rates(b.upload_bytes_per_sec, b.download_bytes_per_sec);
            a.burst_bytes = b.burst_bytes;
            a.user_upload_bytes_per_sec = b.user_upload_bytes_per_sec;
            a.user_download_bytes_per_sec = b.user_download_bytes_per_sec;
        }
    }
    let (Some(a), Some(b)) = (old.rules.get(&id), new.rules.get(&id)) else {
        return false;
    };
    if a.rate_limit == b.rate_limit
        || old.cluster_epoch != new.cluster_epoch
        || a.protocol != i32::from(Protocol::Udp)
        || a.lifecycle_state != i32::from(RouteLifecycleState::Active)
        || !matches!(
            CutoffMode::try_from(a.cutoff_mode),
            Ok(CutoffMode::KeepExisting | CutoffMode::Unspecified)
        )
        || a.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
        || !a
            .pro_extensions
            .contains_key(relvo_proto::SIGNED_UDP_MUX_CAPABILITY)
    {
        return false;
    }
    // An independently assigned local edge has no route stage. Preserve
    // only an already verified mux assignment, never an unassigned rule or
    // delegated channel. The full comparison below includes the recipient,
    // predecessors, listener, direction, peer identity, target and guard.
    if !a
        .pro_extensions
        .contains_key(relvo_proto::stage::CAPABILITY)
    {
        let Some(assignment) = a.tunnel_assignment.as_ref() else {
            return false;
        };
        if a.pro_extensions
            .contains_key(relvo_proto::SIGNED_PEER_CAPABILITY)
            || relvo_proto::validate_tunnel_assignment(a, &assignment.recipient_node_id).is_err()
        {
            return false;
        }
    }
    let mut normalized = a.clone();
    normalized.version = b.version;
    copy_rates(normalized.rate_limit.as_mut(), b.rate_limit.as_ref());
    &normalized == b
        && same_policy(old.egress.get(&id), new.egress.get(&id), |s, t| {
            s.version = t.version;
            copy_rates(s.rate_limit.as_mut(), t.rate_limit.as_ref());
        })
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
    if pacing_only(old, new, id)
        || same_policy(previous, replacement, super::compile::copy_revision)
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
mod mux_pacing;

#[cfg(test)]
mod cutoff_tests {
    use super::*;
    use relvo_proto::v1::{CutoffMode, EgressRulePolicy, RuleSpec, TunnelAssignment};

    #[test]
    fn hot_udp_rates_do_not_preserve_an_old_authority() {
        use relvo_proto::v1::{GuardPolicy, Protocol, RateLimitSpec, RouteLifecycleState};
        let id = Uuid::new_v4();
        let make = |value: u64| {
            let rate = RateLimitSpec {
                upload_bytes_per_sec: value,
                download_bytes_per_sec: value + 1,
                burst_bytes: value * 32_768,
                ..Default::default()
            };
            let spec = RuleSpec {
                rule_id: id.to_string(),
                lifecycle_state: RouteLifecycleState::Active.into(),
                protocol: Protocol::Udp.into(),
                cutoff_mode: CutoffMode::KeepExisting.into(),
                rate_limit: Some(rate.clone()),
                version: value,
                pro_extensions: [
                    (relvo_proto::SIGNED_UDP_MUX_CAPABILITY.into(), b"1".to_vec()),
                    (relvo_proto::stage::CAPABILITY.into(), vec![1]),
                ]
                .into(),
                ..Default::default()
            };
            let egress = EgressRulePolicy {
                rule_id: id.to_string(),
                version: value,
                rate_limit: Some(rate),
                ..Default::default()
            };
            Snapshot {
                cluster_epoch: "one".into(),
                config_version: value,
                snapshot_hash: [0; 32],
                issued_at_unix: 1,
                rules: [(id, spec)].into(),
                egress: [(id, egress)].into(),
            }
        };
        let old = make(1);
        let rejects = |snapshot: Snapshot| {
            assert!(force_cutoff(Some(&old), &snapshot, id, false));
        };
        let mut update = make(2);
        assert!(pacing_only(&old, &update, id));
        assert!(!force_cutoff(Some(&old), &update, id, false));
        update.cluster_epoch = "two".into();
        rejects(update);
        let mut changed = make(2);
        changed.rules.get_mut(&id).unwrap().cutoff_mode = CutoffMode::ForceTerminate.into();
        rejects(changed);
        let mut changed = make(2);
        changed.rules.get_mut(&id).unwrap().user_id = Uuid::new_v4().to_string();
        rejects(changed);
        let mut changed = make(2);
        changed.egress.get_mut(&id).unwrap().guard = Some(GuardPolicy::default());
        rejects(changed);
        let mut changed = make(2);
        changed
            .rules
            .get_mut(&id)
            .unwrap()
            .rate_limit
            .as_mut()
            .unwrap()
            .max_conns = 2;
        rejects(changed);
        let mut changed = make(2);
        changed
            .rules
            .get_mut(&id)
            .unwrap()
            .pro_extensions
            .insert(relvo_proto::stage::CAPABILITY.into(), vec![2]);
        rejects(changed);
        let mut changed = make(2);
        changed.rules.clear();
        rejects(changed);
    }

    #[test]
    fn channel_continuity_cannot_override_a_changed_target_epoch_or_cutoff() {
        use relvo_proto::{
            SIGNED_UDP_MUX_CAPABILITY, stage,
            v1::{HopSpec, Protocol},
        };
        let id = Uuid::from_u128(71);
        let make = |version, value, cutoff: CutoffMode| Snapshot {
            cluster_epoch: "A".into(),
            config_version: version,
            snapshot_hash: [1; 32],
            issued_at_unix: 1,
            rules: [(
                id,
                RuleSpec {
                    rule_id: id.to_string(),
                    protocol: Protocol::Udp.into(),
                    version,
                    cutoff_mode: cutoff.into(),
                    hops: vec![HopSpec {
                        pro_extensions: [("relvo.fixture-policy.v2".into(), vec![value])].into(),
                        ..Default::default()
                    }],
                    pro_extensions: [
                        (SIGNED_UDP_MUX_CAPABILITY.into(), vec![1]),
                        (
                            stage::CAPABILITY.into(),
                            stage::Stage {
                                plan: [7; 16],
                                remaining: 1,
                            }
                            .encode(),
                        ),
                    ]
                    .into(),
                    ..Default::default()
                },
            )]
            .into(),
            egress: std::collections::BTreeMap::new(),
        };
        let old = make(1, 1, CutoffMode::KeepExisting);
        let mut changed = make(2, 2, CutoffMode::KeepExisting);
        assert!(force_cutoff(Some(&old), &changed, id, false));
        assert!(readiness_only(&old, &changed, id));
        changed.cluster_epoch = "B".into();
        assert!(!readiness_only(&old, &changed, id));
        changed.cluster_epoch = "A".into();
        let hop = &mut changed.rules.get_mut(&id).unwrap().hops[0];
        hop.endpoint = "new.example:443".into();
        assert!(!readiness_only(&old, &changed, id));
        let hard = |v| make(v, u8::try_from(v).unwrap(), CutoffMode::ForceTerminate);
        assert!(!readiness_only(&hard(1), &hard(2), id));
    }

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
