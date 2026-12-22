//! Node management service: node CRUD, drain/resume,
//! port-pool allocation, and one-time enrollment tokens.
//!
//! Submodules: [`ports`] (port grammar + range arithmetic),
//! [`validate`] (addresses/billing/status/enum mapping), `crud`
//! (persistence), `enroll` (token issue/consume).
//!
//! Concurrency note: the update DTO carries no expected
//! `config_version`, so updates are last-write-wins; every successful
//! node mutation still bumps `config_version` atomically (+1, SQL
//! expression in the same transaction) and all validation happens
//! before any write, so a rejected update bumps nothing. Membership
//! changes bump the affected nodes' versions in the membership
//! transaction (see `services::node_group`).

pub mod ports;
pub mod validate;

mod alloc;
mod crud;
mod enroll;
mod list;
pub(crate) mod managed;
mod update;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sea_orm::prelude::Expr;
use sea_orm::sea_query::ExprTrait;
use sea_orm::{ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::entity::node;
use crate::error::ApiError;
use crate::state::AppState;

pub use ports::{
    DEFAULT_EPHEMERAL_RANGE, DEFAULT_PORT_POOL, MAX_PORT_SPEC_BYTES, MAX_PORT_SPEC_ITEMS,
    PortRange, canonicalize, effective_pool, effective_pool_or_default, ensure_port_available,
    first_available, format_port_spec, intersect_many, intersect_ranges, parse_port_spec,
    pool_exhausted_error, subtract_ranges, system_ephemeral_range,
};
pub use validate::{
    from_proto_status, to_proto_status, validate_billing_fields, validate_listen_ips,
    validate_nat_port_map, validate_public_addrs, validate_status_transition,
    validate_tunnel_endpoint,
};

pub use enroll::{ENROLL_TOKEN_TTL_SECS, hash_enroll_token};
/// Stateless node service over a pooled connection.
#[derive(Clone)]
pub struct NodeService {
    pub db: DatabaseConnection,
    streams: crate::state::AssignedStreams,
    event_bus: Option<Arc<dyn crate::traits::EventBus>>,
    /// Panel domain used to build install commands; may be empty.
    pub panel_domain: String,
    /// Secret base path prepended to the install script URL so
    /// the one-liner works behind the disguised mount; empty at
    /// the site root.
    pub secret_base_path: String,
    /// Cluster-level config version published into `AppState`; bumped
    /// once per successful node configuration mutation (never on
    /// token issue/consume, which are not node configuration).
    pub cluster_config_version: Option<Arc<AtomicU64>>,
    /// Only a running panel can project authenticated presence. Database-only
    /// maintenance callers keep the persisted administrative state.
    registry: Option<Arc<dashmap::DashMap<Uuid, crate::state::HubSender>>>,
}

impl NodeService {
    #[must_use]
    pub fn new(db: DatabaseConnection, panel_domain: impl Into<String>) -> Self {
        Self {
            db,
            streams: crate::state::AssignedStreams::default(),
            panel_domain: panel_domain.into(),
            secret_base_path: String::new(),
            cluster_config_version: None,
            registry: None,
            event_bus: None,
        }
    }

    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            streams: state.assigned_streams,
            panel_domain: state.panel_domain.clone(),
            secret_base_path: state.secret_base_path.clone(),
            cluster_config_version: Some(state.config_version.clone()),
            registry: Some(state.hub_registry.clone()),
            event_bus: Some(state.event_bus.clone()),
        }
    }

    /// Presence is an observation of this process's authenticated sessions.
    /// Peer nodes and administrative or billing-owned states retain their
    /// authoritative stored values, including unknown values for sanitization.
    #[must_use]
    pub fn observed_status<'a>(&self, id: Uuid, origin: &str, status: &'a str) -> &'a str {
        let Some(registry) = &self.registry else {
            return status;
        };
        if origin != "local" || !matches!(status, "online" | "offline") {
            return status;
        }
        if registry.get(&id).is_some_and(|tx| !tx.is_closed()) {
            "online"
        } else {
            "offline"
        }
    }

    pub fn bump_cluster(&self) {
        if let Some(version) = &self.cluster_config_version {
            version.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Atomically bump `config_version` (+1 via SQL expression) for the
/// given nodes on an existing connection/transaction. Used by node
/// mutations and by membership changes (same transaction).
pub(crate) async fn bump_node_versions<C>(conn: &C, node_ids: &[Uuid]) -> Result<(), ApiError>
where
    C: ConnectionTrait,
{
    if node_ids.is_empty() {
        return Ok(());
    }
    let mut ids: Vec<Uuid> = node_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    node::Entity::update_many()
        .col_expr(
            node::Column::ConfigVersion,
            Expr::col(node::Column::ConfigVersion).add(1_i64),
        )
        .filter(node::Column::Id.is_in(ids))
        .exec(conn)
        .await?;
    Ok(())
}
