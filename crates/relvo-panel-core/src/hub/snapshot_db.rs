//! DB snapshot builder: `route` rows (+ persisted hop/guard JSON)
//! -> canonical `RuleSpec` / `EgressRulePolicy` protos per node.
//!
//! Membership mirrors `affected_nodes` and includes the pinned ingress
//! node when set, else all ingress-group members, plus every hop
//! node. Egress policies go to the last hop node (the ingress node
//! for direct routes). `RuleSpec.version` / egress `version` carry
//! the per-node snapshot `config_version` (no per-route version
//! column exists). `RuleSpec.user_id` is the route workspace's
//! first member (interim; the route table has no user column).
//! The builder scans the full route table and filters in memory.
//! Larger fleets may need a per-node route index.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, OnceLock};

use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, DbBackend, EntityTrait, IsolationLevel,
    QueryFilter, QuerySelect, SqliteTransactionMode, TransactionOptions, TransactionTrait,
};
use uuid::Uuid;

use super::seams::{GrantSource, NodeSnapshot, Projection};
use super::snapshot_access::GroupAccess;
use super::snapshot_roles::Topology;
use crate::entity::{node, route, route_node_status};
use crate::error::ApiError;
use crate::services::lifecycle::period_counted_bytes;
use crate::services::quota::{cutoff, map_db};
use crate::services::route::view::input_from_model;
use crate::state::AssignedStreams;

mod grants;
mod guards;
mod local;
mod rows;
mod rule;
mod source;

#[derive(Clone, Copy)]
enum Audience<'a> {
    DirectPreview,
    Session {
        udp_mux: bool,
        live: Option<&'a super::Hub>,
    },
}

/// DB-backed [`super::seams::SnapshotSource`].
pub struct DbSnapshotSource {
    db: DatabaseConnection,
    cluster_epoch: String,
    inspection: OnceLock<Arc<dyn super::inspection::InspectionSource>>,
    flow: OnceLock<Arc<dyn super::flow::FlowCoordinator>>,
    grants: OnceLock<Arc<dyn GrantSource>>,
    streams: OnceLock<AssignedStreams>,
}

impl DbSnapshotSource {
    #[must_use]
    pub fn new(db: DatabaseConnection, cluster_epoch: impl Into<String>) -> Self {
        Self {
            db,
            cluster_epoch: cluster_epoch.into(),
            inspection: OnceLock::new(),
            flow: OnceLock::new(),
            grants: OnceLock::new(),
            streams: OnceLock::new(),
        }
    }

    fn epoch(&self) -> &str {
        &self.cluster_epoch
    }
}

impl DbSnapshotSource {
    /// In PostgreSQL READ COMMITTED would let one snapshot mix members
    /// from one committed route version with hops from another. Lock the
    /// addressed generation until its negotiated view is durably recorded.
    async fn build(&self, node_id: Uuid, audience: Audience<'_>) -> Result<Projection, ApiError> {
        let publish = matches!(audience, Audience::Session { .. });
        let pg = self.db.get_database_backend() == DbBackend::Postgres;
        let txn = self
            .db
            .begin_with_options(TransactionOptions {
                isolation_level: pg.then_some(IsolationLevel::RepeatableRead),
                sqlite_transaction_mode: (!pg && publish)
                    .then_some(SqliteTransactionMode::Immediate),
                ..Default::default()
            })
            .await
            .map_err(map_db)?;
        let query = node::Entity::find_by_id(node_id);
        let query = if pg && publish {
            query.lock_exclusive()
        } else {
            query
        };
        let node_row = query.one(&txn).await.map_err(map_db)?;
        let topology = match audience {
            Audience::DirectPreview => Topology::load_groups(&txn).await?,
            Audience::Session { .. } => {
                Topology::load(&txn, self.streams.get().copied().unwrap_or_default()).await?
            }
        };
        let (mut snap, refresh) = self
            .build_view(&txn, &topology, node_id, node_row.as_ref(), audience)
            .await?;
        if publish && let Some(node) = node_row {
            // Fingerprint the actual authorized view independently of version:
            // all three version fields were zeroed during construction.
            snap.config_version = crate::services::tunnel_generation::record_view(
                &txn,
                node_id,
                node.config_version,
                &snap.full_hash,
            )
            .await?;
        }
        txn.commit().await.map_err(map_db)?;
        for rule in &mut snap.rules {
            rule.version = snap.config_version;
        }
        for policy in &mut snap.egress_policies {
            policy.version = snap.config_version;
        }
        let snapshot = NodeSnapshot::new(
            self.epoch(),
            snap.config_version,
            snap.rules,
            snap.egress_policies,
        );
        Ok(Projection {
            snapshot,
            refresh_grants: refresh,
        })
    }

    #[allow(clippy::too_many_lines, reason = "single flat per-node snapshot build")]
    async fn build_view(
        &self,
        db: &DatabaseTransaction,
        topology: &Topology,
        node_id: Uuid,
        node_row: Option<&node::Model>,
        audience: Audience<'_>,
    ) -> Result<(NodeSnapshot, bool), ApiError> {
        let config_version = node_row
            .as_ref()
            .map_or(0, |row| u64::try_from(row.config_version).unwrap_or(0));
        // Node-state encoding (see `snapshot_map::lifecycle_for_node`):
        // drain/paused nodes force SuspendedQuota on every rule.
        let node_status = node_row
            .as_ref()
            .map_or_else(String::new, |row| row.status.clone());
        // `no_new` semantics (smallest enforceable filter): while a
        // `no_new` node is at/over its period limit, rules never yet
        // DELIVERED to this node are withheld from its snapshot;
        // rules already delivered (a `route_node_status` row beyond
        // the initial `pending` seed: `synced` or applied_version
        // > 0) stay. The route table has no created_at and the
        // snapshot source has no push baseline, so "already
        // delivered" is the available proxy for "existing" —
        // documented approximation, tested in `hub_test`.
        // A counting failure (bad tz/config) logs loud and does not
        // gate (fail-open to today's behaviour, never a wedged
        // snapshot for a misconfigured node).
        let no_new_active = match &node_row {
            Some(row)
                if row.over_limit_action == "no_new"
                    && row.monthly_traffic_limit_bytes.is_some() =>
            {
                let limit = i128::from(row.monthly_traffic_limit_bytes.unwrap_or(i64::MAX));
                match period_counted_bytes(db, row, chrono::Utc::now()).await {
                    Ok(counted) => counted >= limit,
                    Err(err) => {
                        tracing::warn!(node_id = %node_id, error = %err, "no_new gate evaluation failed; snapshot ungated");
                        false
                    }
                }
            }
            _ => false,
        };
        let delivered: HashSet<Uuid> = if no_new_active {
            let rows = route_node_status::Entity::find()
                .filter(route_node_status::Column::NodeId.eq(node_id))
                .all(db)
                .await
                .map_err(map_db)?;
            rows.into_iter()
                .filter(|r| r.state == "synced" || r.applied_version > 0)
                .map(|r| r.route_id)
                .collect()
        } else {
            HashSet::new()
        };
        let node_groups: HashSet<Uuid> = topology
            .members
            .iter()
            .filter(|(_, members)| members.contains(&node_id))
            .map(|(group, _)| *group)
            .collect();
        let mut routes = rows::load(db).await?;
        // Released reservations survive for late accounting only. They must
        // not reappear as resumable suspensions in a signed snapshot.
        routes.retain(|route| !crate::services::route::peer::withdrawn(route));
        let reserved = routes
            .iter()
            .filter_map(|model| {
                crate::services::route::peer::dedicated_node(model)
                    .ok()
                    .flatten()
            })
            .collect::<HashSet<_>>();
        let workspaces = routes
            .iter()
            .filter(|r| {
                matches!(
                    r.lifecycle_state,
                    crate::dto::enums::RouteLifecycleState::Active
                        | crate::dto::enums::RouteLifecycleState::QuotaExceeded
                )
            })
            .map(|r| r.workspace_id)
            .collect();
        let at = chrono::Utc::now();
        let cutoffs = cutoff::load(db, workspaces, at).await.map_err(map_db)?;
        let mut users: BTreeMap<Uuid, String> = BTreeMap::new();
        let mut ordinary = GroupAccess::default();
        let mut continued = GroupAccess::continued_routes();
        let mut unsupported = Vec::new();
        let mut projected = Vec::new();
        let mut candidates = Vec::new();
        let live = match audience {
            Audience::Session { live, .. } => live,
            Audience::DirectPreview => None,
        };
        let mut waiting = Vec::new();
        let mut selected = routes.iter().filter_map(|model| {
            let ingress_side = match model.pinned_ingress_node_id {
                Some(pinned) => pinned == node_id,
                None => node_groups.contains(&model.ingress_group_id),
            };
            // A direct rule on a different ingress never contributes a leg.
            if !ingress_side && model.hops_json.as_array().is_some_and(Vec::is_empty) {
                return None;
            }
            let input = match input_from_model(model) {
                Ok(input) => input,
                Err(error) => {
                    // A malformed persisted tunnel must not become a direct route.
                    tracing::warn!(route_id = %model.id, %error, "withholding malformed stored route");
                    return None;
                }
            };
            let hops = &input.hops;
            if !hops.is_empty() && matches!(audience, Audience::DirectPreview) {
                return None;
            }
            if !ingress_side
                && !hops
                    .iter()
                    .any(|hop| hop.includes(node_id, |g| node_groups.contains(&g)))
            {
                return None;
            }
            if no_new_active && !delivered.contains(&model.id) {
                return None;
            }
            Some((model, input))
        });
        // Bound the decoded inputs and query only exhausted, eligible owners.
        let mut pending = std::collections::VecDeque::new();
        let mut overrides = HashSet::new();
        loop {
            if pending.is_empty() {
                pending.extend(selected.by_ref().take(512));
                rule::preload_users(db, &mut users, pending.iter().map(|(r, _)| r.workspace_id))
                    .await?;
                if let Some(provider) = self.flow.get() {
                    let exhausted = cutoff::exhausted(pending.iter().map(|(r, _)| *r), &cutoffs);
                    overrides = if exhausted.is_empty() {
                        HashSet::new()
                    } else {
                        provider.quota_overrides(db, &exhausted, at).await?
                    };
                }
            }
            let Some((model, mut input)) = pending.pop_front() else {
                break;
            };
            let hops = &input.hops;
            let workspace = cutoffs.get(&model.workspace_id);
            // Keep authorization for this exact existing route only. Otherwise
            // the group check would withdraw a tunnel despite its active guard.
            let access = if let Some(suspended) = rule::suspension(model, input.protocol, workspace)
            {
                if model.lifecycle_state != crate::dto::enums::RouteLifecycleState::Active
                    || !overrides.contains(&(model.workspace_id, model.id))
                {
                    projected.push((suspended, None));
                    continue;
                }
                if workspace.is_some_and(|ws| !ws.has_capacity) {
                    &mut continued
                } else {
                    &mut ordinary
                }
            } else {
                &mut ordinary
            };
            if !hops.is_empty()
                && model.protocol == "udp"
                && matches!(audience, Audience::Session { udp_mux: false, .. })
            {
                unsupported.push(model.id);
                continue;
            }
            let streams = self.streams.get().copied().unwrap_or_default();
            if input.targets.len() > 1
                && streams
                    .targets
                    .is_none_or(|validate| validate(&input).is_err())
            {
                tracing::warn!(route_id=%model.id,%node_id,"withholding unregistered target pool");
                continue;
            }
            let mut stages = Vec::new();
            let extension = if let Some(policy) = streams.policy_for(&input) {
                let eligible_exit = |hop: &crate::dto::HopDto| {
                    topology
                        .assignment(model, std::slice::from_ref(hop), hop.node_id, false, None)
                        .is_ok_and(|a| a.role == i32::from(relvo_proto::v1::TunnelRole::Egress))
                };
                match policy.authorize(db, &mut input).await.and_then(|plan| {
                    if plan.shared_egress_group != input.shared_egress_group {
                        return Err(crate::services::quota::validation(
                            "hops",
                            "billing group changed",
                        ));
                    }
                    if !plan.stages.is_empty() {
                        stages = plan.stages;
                        return Ok(None);
                    }
                    policy.project(&mut input, plan, node_id, &eligible_exit)
                }) {
                    Ok(payload) => payload,
                    Err(error) if error.code == crate::error::ErrorCode::InternalError => {
                        return Err(error);
                    }
                    Err(error) => {
                        tracing::warn!(route_id = %model.id, %node_id, %error, "withholding invalid extension route");
                        continue;
                    }
                }
            } else if input.hops.iter().any(|h| h.selection.is_some()) {
                tracing::warn!(route_id = %model.id, "withholding unregistered placement");
                continue;
            } else {
                None
            };
            let hops = &input.hops;
            let source = self.grants.get();
            let external = match hops.as_slice() {
                [hop, ..] if hop.origin == crate::dto::enums::NodeOrigin::Peer => {
                    source.and_then(|s| s.external_binding(model.metadata.as_ref()?))
                }
                _ => None,
            };
            let assignment = if hops.is_empty() {
                None
            } else {
                let placement = if stages.is_empty() {
                    topology.assignment(model, hops, node_id, source.is_some(), external.as_ref())
                } else {
                    topology.staged_assignment(model, hops, node_id, &stages, &reserved)
                };
                match placement {
                    Ok(role) => {
                        let egress_groups = hops.last().map_or_else(Vec::new, |h| {
                            h.group_id()
                                .map_or_else(|| topology.egress_groups(h.node_id), |id| vec![id])
                        });
                        let allowed = if hops
                            .first()
                            .is_some_and(|h| h.origin == crate::dto::enums::NodeOrigin::Peer)
                        {
                            access
                                .allows_peer(
                                    db,
                                    model.workspace_id,
                                    model.ingress_group_id,
                                    role.role == i32::from(relvo_proto::v1::TunnelRole::Ingress),
                                )
                                .await?
                        } else {
                            access
                                .allows(
                                    db,
                                    model.workspace_id,
                                    model.ingress_group_id,
                                    &egress_groups,
                                )
                                .await?
                        };
                        if !allowed {
                            tracing::warn!(route_id = %model.id, %node_id, "withholding tunnel outside workspace group authorization");
                            continue;
                        }
                        Some(role)
                    }
                    Err(reason) => {
                        tracing::warn!(route_id = %model.id, %node_id, reason, "withholding tunnel assignment");
                        continue;
                    }
                }
            };
            let user_id = users.get(&model.workspace_id).cloned().unwrap_or_default();
            let mut has_grant = hops.iter().any(|h| h.grant_id.is_some());
            let mut pair = rule::project(model, input, assignment, user_id, &node_status, node_id);
            if let Some(binding) = external {
                if !local::external(&mut pair.0, &binding) {
                    continue;
                }
                has_grant = pair.0.hops.first().is_some_and(|h| h.grant_id.is_some());
            }
            if let Some(extension) = extension {
                let extensions = match extension.index {
                    None => &mut pair.0.pro_extensions,
                    Some(i) => {
                        let Some(hop) = pair.0.hops.get_mut(i) else {
                            tracing::warn!(route_id=%model.id,%node_id,"invalid extension attachment point");
                            continue;
                        };
                        &mut hop.pro_extensions
                    }
                };
                extensions.insert(extension.name.to_owned(), extension.payload);
            }
            // Pinned members and group permissions can change after a save.
            // Omit only the revoked rule from the newly signed complete view.
            if model
                .target_pool_json
                .as_array()
                .is_some_and(|pool| pool.len() > 1)
                && (!rule::authorized_pool(&pair.0, topology, model.ingress_group_id, node_id)
                    || !access
                        .allows(db, model.workspace_id, model.ingress_group_id, &[])
                        .await?)
            {
                tracing::warn!(route_id = %model.id, %node_id, "withholding unauthorized direct target pool");
                continue;
            }
            if has_grant {
                if pair
                    .0
                    .hops
                    .first()
                    .and_then(|h| h.proof.as_ref())
                    .is_none_or(|proof| proof.len() != 64)
                {
                    tracing::warn!(route_id = %model.id, %node_id, "withholding malformed grant proof");
                    continue;
                }
                candidates.push(pair);
            } else {
                if relvo_proto::requires_route_stage(&pair.0)
                    && !pair
                        .0
                        .pro_extensions
                        .contains_key(relvo_proto::stage::CAPABILITY)
                {
                    let Ok(ingress) = topology.ingress_nodes(model) else {
                        continue;
                    };
                    match local::project(&mut pair.0, self.epoch(), live, &ingress, &stages) {
                        Ok(None) => {}
                        Ok(Some(id)) => {
                            waiting.push(id);
                            continue;
                        }
                        Err(reason) => {
                            tracing::warn!(route_id = %model.id, %node_id, reason, "withholding unsupported local route");
                            continue;
                        }
                    }
                }
                projected.push(pair);
            }
        }
        source::record_unsupported(db, node_id, &unsupported).await?;
        let refresh = !candidates.is_empty();
        if let Some(source) = self.grants.get()
            && refresh
        {
            let granted =
                grants::authorize(source.as_ref(), db, self.epoch(), node_id, candidates).await?;
            projected.extend(granted);
        }
        let mut rules = Vec::with_capacity(projected.len());
        let mut egress_policies = Vec::new();
        let recipient = node_id.to_string();
        projected.retain(|(rule, _)| {
            if rule.tunnel_assignment.is_some()
                && let Err(reason) = relvo_proto::validate_tunnel_assignment(rule, &recipient)
            {
                tracing::warn!(route_id = %rule.rule_id, %node_id, reason, "withholding invalid tunnel assignment");
                return false;
            }
            true
        });
        self.attach_guards(db, node_id, topology, &routes, &mut projected, at)
            .await?;
        let user_rates: BTreeMap<_, _> = crate::entity::node_user_rate::Entity::find()
            .filter(crate::entity::node_user_rate::Column::NodeId.eq(node_id))
            .all(db)
            .await
            .map_err(map_db)?
            .into_iter()
            .map(|r| (r.user_id.to_string(), r))
            .collect();
        for (mut rule, mut policy) in projected {
            if rule
                .tunnel_assignment
                .as_ref()
                .is_none_or(|a| a.role == i32::from(relvo_proto::v1::TunnelRole::Ingress))
                && let Some(rate) = user_rates.get(&rule.user_id)
            {
                let target = rule.rate_limit.get_or_insert_with(Default::default);
                target.user_upload_bytes_per_sec = u64::try_from(rate.upload_bps)
                    .map_err(|_| ApiError::internal("invalid user limit"))?
                    / 8;
                target.user_download_bytes_per_sec = u64::try_from(rate.download_bps)
                    .map_err(|_| ApiError::internal("invalid user limit"))?
                    / 8;
            }
            if rule.hops.is_empty()
                && let Some(direct) = &mut policy
            {
                direct.guard.clone_from(&rule.guard);
                direct.rate_limit.clone_from(&rule.rate_limit);
            }
            rules.push(rule);
            egress_policies.extend(policy);
        }
        local::record_waiting(db, node_id, &waiting).await?;
        if matches!(audience, Audience::Session { .. })
            && let Some(provider) = self.flow.get()
        {
            use relvo_proto::v1::{CutoffMode, RouteLifecycleState, RuleSpec};
            for (id, protocol) in provider.withdrawals(db, node_id).await? {
                rules.push(RuleSpec {
                    rule_id: id.to_string(),
                    protocol: protocol.into(),
                    lifecycle_state: RouteLifecycleState::SuspendedExpired.into(),
                    cutoff_mode: CutoffMode::ForceTerminate.into(),
                    ..Default::default()
                });
            }
        }
        rules.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        egress_policies.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        let mut view = NodeSnapshot::new(self.epoch(), 0, rules, egress_policies);
        // Internal placeholder: full_hash currently fingerprints the
        // version-zero rules. build() applies the final version and rehashes.
        view.config_version = config_version;
        Ok((view, refresh))
    }
}
