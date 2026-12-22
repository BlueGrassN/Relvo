//! Route service: CRUD + lifecycle actions + batch,
//! all mutations in one SQLite transaction (validate -> insert/update
//! -> per-node `config_version` bump -> commit), then post-commit
//! publication to the hub via `AppState.event_bus` and an update
//! to `rule_billing_cache`. The service never calls the hub directly.
//!
//! Splits: `route/model.rs` (mapping), `route/ports.rs` (allocation),
//! `route/validate.rs` (save-time checks including loop detection).

pub mod actions;
pub(crate) mod addresses;
pub use endpoint::{registered_tls_endpoint, registered_wss_endpoint};
mod batch;
pub(crate) mod direct;
pub(crate) mod endpoint;
pub mod helpers;
mod hops;
pub(crate) use hops::hops_from_value;
pub mod extension;
mod intervals;
pub mod model;
pub(crate) mod patch;
pub mod peer;
pub mod ports;
mod preview;
mod reserved;
pub(crate) mod reverse;
pub use reverse::matches_native_reverse;
mod scalars;
pub use scalars::validate_proxy_modes;
mod search;
pub(crate) use search::RouteFilter;
pub(crate) mod streams;
pub mod validate;
pub(crate) mod view;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use dashmap::DashMap;
use sea_orm::{
    ColumnTrait, Condition, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect,
};
use uuid::Uuid;

use crate::dto::envelope::PageQuery;
use crate::dto::route::{RouteCreateRequest, RouteResponse};
use crate::entity::route;
use crate::error::{ApiError, ErrorCode};
use crate::services::quota::{begin_immediate, map_db, not_found};
use crate::state::{AppState, RuleBillingMeta};
use crate::traits::{EventBus, PanelEvent};
use model::input_from_create;
use ports::load_existing;
use validate::prepare_with_capabilities;

/// Select routes eligible under independent deadlines.
/// The predicate runs in the caller's transaction and is
/// shared by explicit operations, grant changes and scheduled resets.
#[async_trait::async_trait]
pub trait RouteActivationGate: Send + Sync {
    /// Resolve an explicit cap edit while the route is locked. Implementors
    /// may preserve the requested value separately from an external ceiling.
    async fn edit_traffic_limit(
        &self,
        _txn: &sea_orm::DatabaseTransaction,
        _id: Uuid,
        requested: Option<i64>,
    ) -> Result<Option<i64>, ApiError> {
        Ok(requested)
    }

    /// Explicit opt-in by an assembly that can enforce every preserved rule
    /// extension. Routine renewals never release these suspensions.
    fn allows_extension_resume(&self) -> bool {
        false
    }

    fn eligible_routes(&self, now: chrono::DateTime<Utc>) -> Condition;
}

#[derive(Clone, Default)]
pub(crate) struct Capabilities {
    reservation: Option<Uuid>,
    flow: Option<Arc<dyn crate::hub::flow::FlowCoordinator>>,
    activation_gate: Option<Arc<dyn RouteActivationGate>>,
    selector: Option<Arc<dyn relvo_core::TargetSelector>>,
    streams: crate::state::AssignedStreams,
}

impl From<&AppState> for Capabilities {
    fn from(state: &AppState) -> Self {
        Self {
            reservation: None,
            flow: state.flow_coordinator.clone(),
            activation_gate: state.route_activation_gate.clone(),
            selector: state.target_selector.clone(),
            streams: state.assigned_streams,
        }
    }
}

#[derive(Clone)]
pub struct RouteService {
    db: sea_orm::DatabaseConnection,
    event_bus: Option<Arc<dyn EventBus>>,
    capabilities: Capabilities,
    config_version: Option<Arc<AtomicU64>>,
    billing_cache: Option<Arc<DashMap<Uuid, RuleBillingMeta>>>,
}

impl RouteService {
    #[must_use]
    pub fn new(db: sea_orm::DatabaseConnection) -> Self {
        Self {
            db,
            event_bus: None,
            capabilities: Capabilities::default(),
            config_version: None,
            billing_cache: None,
        }
    }

    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            event_bus: Some(state.event_bus.clone()),
            capabilities: Capabilities::from(state),
            config_version: Some(state.config_version.clone()),
            billing_cache: Some(state.rule_billing_cache.clone()),
        }
    }

    pub fn with_publish_context(
        db: sea_orm::DatabaseConnection,
        event_bus: Arc<dyn EventBus>,
        config_version: Arc<AtomicU64>,
        billing_cache: Arc<DashMap<Uuid, RuleBillingMeta>>,
    ) -> Self {
        Self {
            db,
            event_bus: Some(event_bus),
            capabilities: Capabilities::default(),
            config_version: Some(config_version),
            billing_cache: Some(billing_cache),
        }
    }

    async fn stage_change(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        before: Option<&route::Model>,
        model: &route::Model,
        action: &str,
    ) -> Result<(), ApiError> {
        if let Some(bus) = &self.event_bus {
            bus.stage_route(txn, before, model, action).await?;
        }
        Ok(())
    }

    async fn finish(&self, model: &route::Model, actor_id: Option<Uuid>, action: &str) {
        if let Some(version) = &self.config_version {
            version.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(cache) = &self.billing_cache {
            helpers::sync_cache(cache, &self.db, std::slice::from_ref(model)).await;
        }
        if let Some(bus) = &self.event_bus {
            let event = PanelEvent {
                event_id: Uuid::new_v4(),
                event_type: "route.changed".to_owned(),
                actor_id,
                payload: serde_json::json!({
                    "route_id": model.id,
                    "workspace_id": model.workspace_id,
                    "action": action,
                    "lifecycle_state": model.lifecycle_state,
                }),
                occurred_at_unix: Utc::now().timestamp(),
            };
            if let Err(err) = bus.publish(event).await {
                tracing::warn!(error = %err, action, "route event publish failed");
            }
        }
    }

    async fn finish_delete(&self, route_id: Uuid, workspace_id: Uuid, actor_id: Option<Uuid>) {
        if let Some(version) = &self.config_version {
            version.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(cache) = &self.billing_cache {
            cache.remove(&route_id);
        }
        if let Some(bus) = &self.event_bus {
            let event = PanelEvent {
                event_id: Uuid::new_v4(),
                event_type: "route.changed".to_owned(),
                actor_id,
                payload: serde_json::json!({
                    "route_id": route_id,
                    "workspace_id": workspace_id,
                    "action": "deleted",
                }),
                occurred_at_unix: Utc::now().timestamp(),
            };
            if let Err(err) = bus.publish(event).await {
                tracing::warn!(error = %err, "route event publish failed");
            }
        }
    }

    pub async fn create(
        &self,
        req: &RouteCreateRequest,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        self.create_in_transaction(txn, req, actor_id).await
    }

    pub(crate) async fn create_authorized(
        &self,
        authorizer: &dyn crate::traits::PolicyAuthorizer,
        subject: &crate::traits::AuthSubject,
        req: &RouteCreateRequest,
    ) -> Result<RouteResponse, ApiError> {
        let txn = self.creation_transaction(authorizer, subject, req).await?;
        self.create_in_transaction(txn, req, Some(subject.user_id))
            .await
    }

    async fn creation_transaction(
        &self,
        authorizer: &dyn crate::traits::PolicyAuthorizer,
        subject: &crate::traits::AuthSubject,
        req: &RouteCreateRequest,
    ) -> Result<sea_orm::DatabaseTransaction, ApiError> {
        use crate::traits::{AuthAction, AuthResource};
        match authorizer
            .authorize(
                subject,
                AuthAction::Create,
                AuthResource::Route,
                Some(req.workspace_id),
            )
            .await
        {
            Ok(()) => begin_immediate(&self.db).await,
            Err(denied)
                if denied.code == ErrorCode::Forbidden
                    && subject.tenant_id == Some(req.workspace_id) =>
            {
                let txn = begin_immediate(&self.db).await?;
                authorizer
                    .authorize_personal_route(&txn, subject, req, denied)
                    .await?;
                Ok(txn)
            }
            Err(err) => Err(err),
        }
    }

    async fn create_in_transaction(
        &self,
        txn: sea_orm::DatabaseTransaction,
        req: &RouteCreateRequest,
        actor_id: Option<Uuid>,
    ) -> Result<RouteResponse, ApiError> {
        let operation = self.create_in(&txn, req).await?;
        let response = self.display(operation.model())?;
        txn.commit().await.map_err(map_db)?;
        self.publish_operation(operation, actor_id).await;
        Ok(response)
    }

    pub async fn get(&self, id: Uuid) -> Result<RouteResponse, ApiError> {
        let model = route::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(map_db)?
            .ok_or_else(|| not_found("route", id))?;
        self.display(&model)
    }

    /// Resolve the scope once for both the policy check and the rows/count query.
    /// An unfiltered list is reserved for a platform (non-tenant) administrator.
    pub(crate) async fn list_authorized(
        &self,
        authorizer: &dyn crate::traits::PolicyAuthorizer,
        subject: &crate::traits::AuthSubject,
        requested: Option<Uuid>,
        page: &PageQuery,
        filter: RouteFilter,
    ) -> Result<(Vec<RouteResponse>, u64), ApiError> {
        use crate::services::auth::ROLE_SUPER_ADMIN;
        use crate::traits::{AuthAction, AuthResource};

        let workspace = requested.or(subject.tenant_id);
        if workspace.is_none() && subject.role != ROLE_SUPER_ADMIN {
            return Err(ApiError::forbidden("A workspace is required"));
        }
        // The installed policy must authorize an explicitly selected
        // workspace even when the subject has no default workspace.
        authorizer
            .authorize(subject, AuthAction::Read, AuthResource::Route, workspace)
            .await?;
        let users = subject.role == ROLE_SUPER_ADMIN
            && page.q.is_some()
            && authorizer
                .authorize(subject, AuthAction::Read, AuthResource::User, None)
                .await
                .is_ok();
        self.filtered_list(workspace, page, filter, users).await
    }

    /// Internal query on an already-authorized workspace. Both the total
    /// and pagination are derived from the very same filtered query.
    pub async fn list(
        &self,
        workspace_id: Option<Uuid>,
        page: &PageQuery,
    ) -> Result<(Vec<RouteResponse>, u64), ApiError> {
        self.filtered_list(workspace_id, page, RouteFilter::default(), false)
            .await
    }

    async fn filtered_list(
        &self,
        workspace_id: Option<Uuid>,
        page: &PageQuery,
        filter: RouteFilter,
        users: bool,
    ) -> Result<(Vec<RouteResponse>, u64), ApiError> {
        let mut query = route::Entity::find();
        if let Some(ws) = workspace_id {
            query = query.filter(route::Column::WorkspaceId.eq(ws));
        }
        if let Some(protocol) = filter.protocol {
            query = query.filter(
                route::Column::Protocol.eq(crate::services::quota::model::enum_str(&protocol)?),
            );
        }
        if let Some(state) = filter.lifecycle_state {
            query = query.filter(route::Column::LifecycleState.eq(state));
        }
        if let Some(q) = page.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
            if q.len() > 512 {
                return Err(crate::services::quota::validation(
                    "q",
                    "search term too long",
                ));
            }
            query = query.filter(search::search(self.db.get_database_backend(), q, users));
        }
        let total = query.clone().count(&self.db).await.map_err(map_db)?;
        let rows = query
            .order_by_asc(route::Column::SortOrder)
            .order_by_asc(route::Column::Id)
            .offset(page.offset())
            .limit(u64::from(page.effective_per_page()))
            .all(&self.db)
            .await
            .map_err(map_db)?;
        let (groups, nodes) = addresses::load_groups_and_nodes(&self.db, &rows).await?;
        let mut results = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut response = self.display(row)?;
            // Display values are independent of the optimistic editing revision.
            response.ingress_public_addrs = addresses::public_hosts(row, &groups, &nodes)?;
            results.push(response);
        }
        Ok((results, total))
    }
}
