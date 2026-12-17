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
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, EntityTrait,
    FromQueryResult, IsolationLevel, QueryFilter, QuerySelect, QueryTrait, SqliteTransactionMode,
    TransactionOptions, TransactionTrait,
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
mod rule;
mod source;
mod weighted;

#[derive(Clone, Copy)]
enum Audience {
    DirectPreview,
    Session { udp_mux: bool },
}

/// DB-backed [`super::seams::SnapshotSource`].
pub struct DbSnapshotSource {
    db: DatabaseConnection,
    cluster_epoch: String,
    grants: OnceLock<Arc<dyn GrantSource>>,
    streams: OnceLock<AssignedStreams>,
}

impl DbSnapshotSource {
    #[must_use]
    pub fn new(db: DatabaseConnection, cluster_epoch: impl Into<String>) -> Self {
        Self {
            db,
            cluster_epoch: cluster_epoch.into(),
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
    async fn build(&self, node_id: Uuid, audience: Audience) -> Result<Projection, ApiError> {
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
        audience: Audience,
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
        // Decode independently: one invalid persisted guard must not abort
        // snapshots of every node. SQL/transport errors still fail the read.
        let query = route::Entity::find()
            .filter(
                route::Column::LifecycleState
                    .ne(crate::dto::enums::RouteLifecycleState::SuspendedPro),
            )
            .build(db.get_database_backend());
        let mut routes = Vec::new();
        for row in db.query_all_raw(query).await.map_err(map_db)? {
            let id: Uuid = row.try_get("", "id").map_err(map_db)?;
            match route::Model::from_query_result(&row, "") {
                Ok(route) => routes.push(route),
                Err(error) => {
                    tracing::warn!(route_id = %id, %error, "withholding undecodable stored route");
                }
            }
        }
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
        let cutoffs = cutoff::load(db, workspaces, chrono::Utc::now())
            .await
            .map_err(map_db)?;
        let mut users: BTreeMap<Uuid, String> = BTreeMap::new();
        let mut access = GroupAccess::default();
        let mut unsupported = Vec::new();
        let mut projected = Vec::new();
        let mut candidates = Vec::new();
        for model in &routes {
            let ingress_side = match model.pinned_ingress_node_id {
                Some(pinned) => pinned == node_id,
                None => node_groups.contains(&model.ingress_group_id),
            };
            // A direct rule on a different ingress never contributes a leg.
            if !ingress_side && model.hops_json.as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            let mut input = match input_from_model(model) {
                Ok(input) => input,
                Err(error) => {
                    // A malformed persisted tunnel must not become a direct route.
                    tracing::warn!(route_id = %model.id, %error, "withholding malformed stored route");
                    continue;
                }
            };
            let hops = &input.hops;
            if !hops.is_empty() && matches!(audience, Audience::DirectPreview) {
                continue;
            }
            if !ingress_side && !hops.iter().any(|hop| hop.node_id == node_id) {
                continue;
            }
            if no_new_active && !delivered.contains(&model.id) {
                continue;
            }
            if let Some(suspended) =
                rule::quota_suspension(model, input.protocol, cutoffs.get(&model.workspace_id))
            {
                projected.push((suspended, None));
                continue;
            }
            if !hops.is_empty()
                && model.protocol == "udp"
                && matches!(audience, Audience::Session { udp_mux: false })
            {
                unsupported.push(model.id);
                continue;
            }
            let alternative = if crate::services::route::weighted::requested(&input) {
                match weighted::project(
                    db,
                    topology,
                    model,
                    &mut input,
                    node_id,
                    self.streams.get().is_some_and(|s| s.weighted_tls),
                )
                .await
                {
                    Ok(payload) => payload,
                    Err(error) if error.code == crate::error::ErrorCode::InternalError => {
                        return Err(error);
                    }
                    Err(error) => {
                        tracing::warn!(route_id = %model.id, %node_id, %error, "withholding invalid weighted route");
                        continue;
                    }
                }
            } else {
                None
            };
            let hops = &input.hops;
            let assignment = if hops.is_empty() {
                None
            } else {
                match topology.assignment(model, hops, node_id, self.grants.get().is_some()) {
                    Ok(role) => {
                        let egress_groups = hops
                            .last()
                            .map_or_else(Vec::new, |h| topology.egress_groups(h.node_id));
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
            let user_id = rule::workspace_user(db, &mut users, model.workspace_id).await?;
            let has_grant = hops.iter().any(|h| h.grant_id.is_some());
            let mut pair = rule::project(model, input, assignment, user_id, &node_status, node_id);
            if let Some(payload) = alternative {
                pair.0.hops[0]
                    .pro_extensions
                    .insert(relvo_proto::weighted::WEIGHTED_TLS.to_owned(), payload);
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
        for (rule, policy) in projected {
            if rule.tunnel_assignment.is_some()
                && let Err(reason) = relvo_proto::validate_tunnel_assignment(&rule, &recipient)
            {
                tracing::warn!(route_id = %rule.rule_id, %node_id, reason, "withholding invalid tunnel assignment");
                continue;
            }
            rules.push(rule);
            egress_policies.extend(policy);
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
