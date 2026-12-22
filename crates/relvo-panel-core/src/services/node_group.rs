//! Node-group service: group CRUD plus M:N membership
//! (`weight` / `priority` / `is_backup`).
//!
//! Membership mutations run in one transaction together with the
//! affected nodes' `config_version` bumps (union of old and new
//! member nodes for replace-all), so a membership change and its
//! version bump commit or roll back atomically. Group scalar updates
//! and group deletion likewise bump current member nodes in the same
//! transaction. Deleting a group deletes its membership rows
//! explicitly in that transaction; deleting a *node* that still has
//! memberships is refused with `Conflict` instead (see
//! `services::node`).

pub mod validate;

mod crud;
mod invalidation;
mod membership;
mod placement;
pub mod sources;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sea_orm::DatabaseConnection;

use crate::state::AppState;
use crate::traits::EventBus;

pub use validate::{validate_bps, validate_member_weight};

/// Stateless node-group service over a pooled connection.
#[derive(Clone)]
pub struct NodeGroupService {
    pub db: DatabaseConnection,
    streams: crate::state::AssignedStreams,
    event_bus: Option<Arc<dyn EventBus>>,
    pub cluster_config_version: Option<Arc<AtomicU64>>,
}

impl NodeGroupService {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            streams: crate::state::AssignedStreams::default(),
            event_bus: None,
            cluster_config_version: None,
        }
    }

    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            streams: state.assigned_streams,
            event_bus: Some(state.event_bus.clone()),
            cluster_config_version: Some(state.config_version.clone()),
        }
    }

    pub(crate) fn bump_cluster(&self) {
        if let Some(version) = &self.cluster_config_version {
            version.fetch_add(1, Ordering::SeqCst);
        }
    }
}
