//! Hub interfaces shared by production services and test doubles.
//! All methods return [`ApiError`] (never `anyhow`, never raw `DbErr`
//! JSON). Secret-bearing inputs (hop credentials inside `RuleSpec`s)
//! flow only into signed envelopes — never into logs or events.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use relvo_crypto::ed25519::VerifyingKey;
use relvo_proto::v1::{
    CertRenewRequest, CertRenewResponse, CrlUpdate, EgressRulePolicy, RuleSpec, TrafficBatchAck,
    TrafficBatchReport,
};
use relvo_proto::{SIGNED_GRANT_CAPABILITY, SIGNED_TUNNEL_ROLE_CAPABILITY};
use sea_orm::DatabaseTransaction;
use uuid::Uuid;

use crate::error::ApiError;
use crate::hub::signer::full_snapshot_hash;
use crate::state::AssignedStreams;

/// `node_id` -> enrolled Ed25519 verifying key (`NODE.ed25519_pubkey`).
#[async_trait]
pub trait NodeKeySource: Send + Sync {
    async fn node_key(&self, node_id: Uuid) -> Result<Option<VerifyingKey>, ApiError>;
}

/// Authorize a batch of single-hop candidates in the same transaction as
/// placement and generation recording. Each returned value is an opaque,
/// verified lease for this epoch, recipient and rule UUID. Missing entries
/// withdraw authority. Database errors must abort the whole projection.
#[async_trait]
pub trait GrantSource: Send + Sync {
    async fn materialize(
        &self,
        txn: &DatabaseTransaction,
        epoch: &str,
        recipient: Uuid,
        rules: &[RuleSpec],
    ) -> Result<BTreeMap<Uuid, Vec<u8>>, ApiError>;
}

impl super::Hub {
    /// Enable only explicitly registered certificate-only stream plugins.
    pub fn set_assigned_streams(&self, streams: AssignedStreams) -> Result<(), &'static str> {
        self.snapshots.set_assigned_streams(streams)
    }

    /// Install the database-backed grant authority once, during assembly.
    pub fn set_grant_source(&self, source: Arc<dyn GrantSource>) -> Result<(), &'static str> {
        self.snapshots.set_grant_source(source)
    }

    /// Update the live slot even when the resulting snapshot is unchanged.
    /// A newly added candidate may be awaiting authorization and cause no diff.
    pub(super) async fn snapshot_for_slot(
        &self,
        node_id: Uuid,
        slot: &super::Slot,
    ) -> Result<NodeSnapshot, ApiError> {
        let projection = self
            .snapshots
            .project(
                node_id,
                &self.cluster_epoch,
                slot.udp_mux.get() == Some(&true),
            )
            .await?;
        slot.refresh_grants.store(
            projection.refresh_grants,
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(projection.snapshot)
    }
}

/// One node's current snapshot material. `full_hash` is the §4.1.6
/// full-snapshot hash ([`full_snapshot_hash`] over a template with
/// the same epoch/version/rules/egress) — the value `ResumeCheck`
/// compares against.
#[derive(Clone, PartialEq)]
pub struct NodeSnapshot {
    pub config_version: u64,
    pub rules: Vec<RuleSpec>,
    pub egress_policies: Vec<EgressRulePolicy>,
    pub full_hash: [u8; 32],
}

impl std::fmt::Debug for NodeSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSnapshot")
            .field("config_version", &self.config_version)
            .field("rules", &"[REDACTED]")
            .field("egress_policies", &"[REDACTED]")
            .field("full_hash", &self.full_hash)
            .finish()
    }
}

impl NodeSnapshot {
    pub(crate) fn extensions_for<'a>(rules: impl IntoIterator<Item = &'a RuleSpec>) -> Vec<String> {
        let mut transports = std::collections::BTreeSet::new();
        let (mut has_tunnel, mut grants) = (false, false);
        for rule in rules {
            has_tunnel |= rule.tunnel_assignment.is_some();
            for hop in &rule.hops {
                if hop
                    .pro_extensions
                    .contains_key(relvo_proto::weighted::WEIGHTED_TLS)
                {
                    transports.insert(relvo_proto::weighted::WEIGHTED_TLS.to_owned());
                }
                if hop.pro_extensions.contains_key(&hop.scheme) {
                    transports.insert(hop.scheme.clone());
                }
            }
            if rule
                .pro_extensions
                .contains_key(relvo_proto::SIGNED_UDP_MUX_CAPABILITY)
            {
                transports.insert(relvo_proto::SIGNED_UDP_MUX_CAPABILITY.to_owned());
            }
            if rule
                .pro_extensions
                .contains_key(relvo_proto::SIGNED_PEER_CAPABILITY)
            {
                transports.insert(relvo_proto::SIGNED_PEER_CAPABILITY.to_owned());
            }
            grants |= rule.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY);
        }
        let mut required = Vec::new();
        if has_tunnel {
            required.push(SIGNED_TUNNEL_ROLE_CAPABILITY.to_owned());
        }
        if grants {
            required.push(SIGNED_GRANT_CAPABILITY.to_owned());
        }
        required.extend(transports);
        required
    }

    /// Ordinary providers may supply native signed assignments. Only the
    /// database provider can authorize grants and assigned stream plugins.
    fn for_recipient(mut self, epoch: &str, node_id: Uuid, udp_mux: bool) -> Self {
        let node = node_id.to_string();
        let mut egress_ids = std::collections::HashSet::new();
        self.rules.retain(|rule| {
            let mux = rule
                .pro_extensions
                .contains_key(relvo_proto::SIGNED_UDP_MUX_CAPABILITY);
            if rule.pro_extensions.contains_key(SIGNED_GRANT_CAPABILITY)
                || (mux && (!udp_mux || rule.tunnel_assignment.is_none()))
                || rule.hops.iter().any(|hop| {
                    !hop.pro_extensions.is_empty() || !matches!(hop.scheme.as_str(), "tls" | "wss")
                })
            {
                return false;
            }
            if rule.hops.is_empty() && rule.tunnel_assignment.is_none() {
                egress_ids.insert(rule.rule_id.clone());
                return true;
            }
            let Ok(role) = relvo_proto::validate_tunnel_assignment(rule, &node) else {
                return false;
            };
            if role == relvo_proto::v1::TunnelRole::Egress {
                egress_ids.insert(rule.rule_id.clone());
            }
            true
        });
        self.egress_policies
            .retain(|e| egress_ids.contains(&e.rule_id));
        Self::new(epoch, self.config_version, self.rules, self.egress_policies)
    }

    /// Build with the canonical full hash computed from the parts.
    #[must_use]
    pub fn new(
        cluster_epoch: &str,
        config_version: u64,
        rules: Vec<RuleSpec>,
        egress_policies: Vec<EgressRulePolicy>,
    ) -> Self {
        let template = relvo_proto::v1::FullSnapshot {
            cluster_epoch: cluster_epoch.to_owned(),
            config_version,
            required_extensions: Self::extensions_for(&rules),
            rules: rules.clone(),
            egress_policies: egress_policies.clone(),
            ..Default::default()
        };
        let full_hash = full_snapshot_hash(&template);
        Self {
            config_version,
            rules,
            egress_policies,
            full_hash,
        }
    }
}

/// A session's published view and its periodic grant refresh requirement.
#[derive(Debug)]
pub struct Projection {
    pub snapshot: NodeSnapshot,
    /// Candidates may need rechecking even when no grants were issued.
    pub refresh_grants: bool,
}

/// Per-node snapshot reads and route-to-node resolution.
#[async_trait]
pub trait SnapshotSource: Send + Sync {
    fn set_assigned_streams(&self, _streams: AssignedStreams) -> Result<(), &'static str> {
        Err("snapshot source does not support assigned streams")
    }

    /// Only providers with transactional grant projection can opt in.
    fn set_grant_source(&self, _source: Arc<dyn GrantSource>) -> Result<(), &'static str> {
        Err("snapshot source does not support transactional grants")
    }

    fn grants_enabled(&self) -> bool {
        false
    }

    /// Read without publishing or advancing the session generation.
    /// The database exposes only direct rules here for diagnostics.
    async fn preview(&self, node_id: Uuid) -> Result<NodeSnapshot, ApiError>;

    /// All sessions require signed tunnel roles. Only UDP multiplexing is
    /// negotiated per connection. Durable providers apply this filter before
    /// recording the generation of the published view.
    async fn project(
        &self,
        node_id: Uuid,
        epoch: &str,
        udp_mux: bool,
    ) -> Result<Projection, ApiError> {
        let snapshot = self
            .preview(node_id)
            .await?
            .for_recipient(epoch, node_id, udp_mux);
        Ok(Projection {
            snapshot,
            refresh_grants: false,
        })
    }

    /// Nodes whose snapshot a change to `route_id` must reach
    /// (pinned ingress else ingress-group members, plus hop nodes);
    /// empty when the route no longer exists.
    async fn nodes_for_route(&self, route_id: Uuid) -> Result<Vec<Uuid>, ApiError>;
}

/// One `ROUTE_NODE_STATUS` upsert, pre-mapped from the wire report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteStatusUpsert {
    pub route_id: Uuid,
    pub node_id: Uuid,
    /// DB vocabulary: `synced | pending | failed`.
    pub state: String,
    pub last_error: String,
    pub applied_version: i64,
}

/// One result per submitted status in input order. Only committed rows
/// may drive a port waiter or publish a route event.
pub enum StatusResult {
    Stored,
    Unbound,
    Superseded,
    Failed(ApiError),
}

/// `ROUTE_NODE_STATUS` sink (transactional upsert in the DB impl).
#[async_trait]
pub trait RouteStatusSink: Send + Sync {
    async fn upsert(&self, upsert: &RouteStatusUpsert) -> Result<(), ApiError>;

    /// The DB implementation validates placement and upserts a small
    /// homogeneous batch in one transaction. Preserve the original
    /// binding checks and individual errors for alternative sinks.
    async fn upsert_bound(
        &self,
        snapshots: &dyn SnapshotSource,
        rows: &[RouteStatusUpsert],
    ) -> Result<Vec<StatusResult>, ApiError> {
        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            results.push(match snapshots.nodes_for_route(row.route_id).await {
                Ok(nodes) if nodes.contains(&row.node_id) => match self.upsert(row).await {
                    Ok(()) => StatusResult::Stored,
                    Err(err) => StatusResult::Failed(err),
                },
                Ok(_) => StatusResult::Unbound,
                Err(err) => StatusResult::Failed(err),
            });
        }
        Ok(results)
    }

    /// Durable sinks can require a real replay before accepting a 304.
    async fn needs_replay(&self, _node: Uuid, _snap: &NodeSnapshot) -> Result<bool, ApiError> {
        Ok(false)
    }
}

/// Traffic ingest sink. The database implementation calls
/// `BillingService::ingest_and_flush` with the *authenticated*
/// node id; the wire `node_id` is re-validated there (forged
/// binding -> `Forbidden`, counted zero times). Ack is produced
/// only after the flush transaction commits (agent WAL contract).
#[async_trait]
pub trait TrafficSink: Send + Sync {
    async fn ingest(
        &self,
        authed_node: Uuid,
        report: &TrafficBatchReport,
    ) -> Result<TrafficBatchAck, ApiError>;
}

/// Current signed CRL. The DB impl delegates to
/// `CaService::current_crl_update` (epoch-bound signature,
/// `services/ca/crl.rs`); the hub never signs CRLs itself.
pub trait CrlSource: Send + Sync {
    fn current(&self) -> Result<(u64, CrlUpdate), ApiError>;
}

/// Certificate renewal seam. DB impl mirrors the CA ledger checks
/// (revoked/foreign serials fail closed, not-due is an explicit
/// error) and mints via `CaService::issue_node_cert` when due.
#[async_trait]
pub trait CertRenewer: Send + Sync {
    async fn renew(
        &self,
        authed_node: Uuid,
        request: &CertRenewRequest,
    ) -> Result<CertRenewResponse, ApiError>;
}

/// Route -> owning user resolution for `QuotaBudgetHint` targets.
/// DB impl: route's workspace -> first `workspace_member` (sorted
/// by user id). Interim: the route table has no user column.
#[async_trait]
pub trait HintSource: Send + Sync {
    async fn user_for_route(&self, route_id: Uuid) -> Result<Option<String>, ApiError>;
}

/// Current unix time (seconds) for envelope/issued timestamps.
#[must_use]
pub fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}
