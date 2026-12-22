//! Node CRUD persistence: create/get/update/delete and drain/resume
//! (list lives in `list`, allocation in `alloc`, merged-update
//! validation in `update`). Every successful mutation bumps the
//! node's `config_version` by exactly one inside its transaction.

use sea_orm::prelude::Expr;
use sea_orm::sea_query::ExprTrait;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, IntoActiveModel,
    PaginatorTrait, QueryFilter, QuerySelect, Set,
};
use uuid::Uuid;

use super::NodeService;
use super::ports;
use super::update::validate_node_update;
use super::validate::{
    billing_direction_from_str, billing_direction_to_str, origin_from_str,
    over_limit_action_from_str, over_limit_action_to_str, status_from_str, status_to_str,
    validate_billing_fields, validate_ed25519_pubkey, validate_endpoint_with, validate_listen_ips,
    validate_name, validate_nat_port_map, validate_public_addrs, validate_status_transition,
};
use crate::dto::{NodeCreateRequest, NodeResponse, NodeStatus};
use crate::entity::{enroll_token, node, node_group_member};
use crate::error::{ApiError, ErrorCode};
use crate::services::lifecycle::sweep::node_fuse;
use crate::traits::{EventBus, PanelEvent};

pub(super) fn not_found(id: Uuid) -> ApiError {
    let mut err = ApiError::not_found("node not found");
    err.params.insert("id".to_string(), id.to_string());
    err
}

pub(super) fn invalid(field: &str, message: impl Into<String>) -> ApiError {
    super::validate::validation_failed(field, message)
}

impl NodeService {
    pub(super) fn response(&self, model: &node::Model) -> Result<NodeResponse, ApiError> {
        Ok(NodeResponse {
            id: model.id,
            origin: origin_from_str(&model.origin)?,
            peer_grant_id: model.peer_grant_id,
            name: model.name.clone(),
            status: status_from_str(self.observed_status(model.id, &model.origin, &model.status))?,
            port_pool_spec: model.port_pool_spec.clone(),
            reserved_ports: model.reserved_ports.clone(),
            nat_port_map: model.nat_port_map.clone(),
            listen_ips: model.listen_ips.clone(),
            public_addrs: model.public_addrs.clone(),
            tunnel_endpoint: super::validate::public_endpoint(&model.tunnel_endpoint, self.streams),
            ed25519_pubkey: model.ed25519_pubkey.clone(),
            monthly_traffic_limit_bytes: model.monthly_traffic_limit_bytes,
            billing_reset_day: model.billing_reset_day,
            billing_timezone: model.billing_timezone.clone(),
            node_billing_direction: billing_direction_from_str(&model.node_billing_direction)?,
            over_limit_action: over_limit_action_from_str(&model.over_limit_action)?,
            provider: model.provider.clone(),
            expires_at: model.expires_at,
            max_offline_secs: model.max_offline_secs,
            config_version: u64::try_from(model.config_version).unwrap_or(0),
        })
    }
}

pub(super) fn canonical_pool_spec(
    pool_spec: &str,
    reserved_spec: &str,
) -> Result<(String, String), ApiError> {
    let reserved = ports::parse_port_spec(reserved_spec, "reserved_ports")?;
    let pool_ranges = if pool_spec.trim().is_empty() {
        vec![ports::PortRange::new(
            *ports::DEFAULT_PORT_POOL.start(),
            *ports::DEFAULT_PORT_POOL.end(),
        )]
    } else {
        ports::parse_port_spec(pool_spec, "port_pool_spec")?
    };
    if ports::subtract_ranges(&pool_ranges, &reserved).is_empty() {
        return Err(invalid(
            "port_pool_spec",
            "effective port pool is empty after reserved_ports subtraction",
        ));
    }
    Ok((
        ports::format_port_spec(&pool_ranges),
        ports::format_port_spec(&reserved),
    ))
}

impl NodeService {
    pub async fn create_node(&self, req: NodeCreateRequest) -> Result<NodeResponse, ApiError> {
        let txn = crate::services::quota::begin_immediate(&self.db).await?;
        let response = self.create_node_in(&txn, req).await?;
        txn.commit().await?;
        self.bump_cluster();
        Ok(response)
    }

    /// Includes the node's managed group. Bump the cluster after commit.
    pub async fn create_node_in(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        req: NodeCreateRequest,
    ) -> Result<NodeResponse, ApiError> {
        let name = validate_name(&req.name, "name")?;
        let timezone = validate_billing_fields(
            req.billing_reset_day,
            &req.billing_timezone,
            req.monthly_traffic_limit_bytes,
            req.max_offline_secs,
        )?;
        let listen_ips = validate_listen_ips(&req.listen_ips)?;
        let public_addrs = validate_public_addrs(&req.public_addrs, "public_addrs")?;
        let tunnel_endpoint = validate_endpoint_with(&req.tunnel_endpoint, self.streams)?;
        let nat_port_map = match &req.nat_port_map {
            Some(value) => Some(validate_nat_port_map(value)?),
            None => None,
        };
        let (port_pool_spec, reserved_ports) =
            canonical_pool_spec(&req.port_pool_spec, &req.reserved_ports)?;
        let ed25519_pubkey = validate_ed25519_pubkey(&req.ed25519_pubkey)?;
        // Server-assigned provenance: client-supplied
        let mut model = node::Model {
            id: Uuid::new_v4(),
            origin: "local".to_string(),
            peer_grant_id: None,
            name,
            status: status_to_str(NodeStatus::Offline).to_string(),
            port_pool_spec,
            reserved_ports,
            nat_port_map,
            listen_ips,
            public_addrs,
            tunnel_endpoint,
            ed25519_pubkey,
            monthly_traffic_limit_bytes: req.monthly_traffic_limit_bytes,
            billing_reset_day: req.billing_reset_day,
            billing_timezone: timezone,
            node_billing_direction: billing_direction_to_str(req.node_billing_direction)
                .to_string(),
            over_limit_action: over_limit_action_to_str(req.over_limit_action).to_string(),
            provider: req.provider.clone().filter(|p| !p.trim().is_empty()),
            expires_at: req.expires_at,
            max_offline_secs: req.max_offline_secs,
            min_retained_seq_id: 0,
            config_version: 0,
        };
        let managed = super::managed::configure_new(&mut model)?;
        let active: node::ActiveModel = model.into();
        let inserted = active.insert(txn).await?;
        if managed {
            super::managed::create_group(txn, &inserted).await?;
        }
        self.response(&inserted)
    }

    pub async fn get_node(&self, id: Uuid) -> Result<NodeResponse, ApiError> {
        let model = node::Entity::find_by_id(id)
            .one(&self.db)
            .await?
            .ok_or_else(|| not_found(id))?;
        self.response(&model)
    }

    pub async fn get_node_model(&self, id: Uuid) -> Result<node::Model, ApiError> {
        node::Entity::find_by_id(id)
            .one(&self.db)
            .await?
            .ok_or_else(|| not_found(id))
    }

    pub async fn update_node(
        &self,
        id: Uuid,
        req: crate::dto::NodeUpdateRequest,
    ) -> Result<NodeResponse, ApiError> {
        self.update_node_with_bus(id, req, None).await
    }

    pub(crate) fn changes_quota(req: &crate::dto::NodeUpdateRequest) -> bool {
        req.monthly_traffic_limit_bytes.is_some()
            || req.billing_reset_day.is_some()
            || req.billing_timezone.is_some()
            || req.node_billing_direction.is_some()
            || req.over_limit_action.is_some()
    }

    pub(crate) async fn update_node_with_bus(
        &self,
        id: Uuid,
        req: crate::dto::NodeUpdateRequest,
        bus: Option<&dyn EventBus>,
    ) -> Result<NodeResponse, ApiError> {
        let txn = crate::services::quota::begin_immediate(&self.db).await?;
        let (response, event, changed) = self.update_node_in(&txn, id, req).await?;
        txn.commit().await?;
        if changed {
            self.bump_cluster();
        }
        if let (Some(bus), Some(event)) = (bus, event)
            && let Err(error) = bus.publish(event).await
        {
            tracing::warn!(%id,%error,"node quota event publish failed");
        }
        Ok(response)
    }

    /// Return the staged response and an optional quota event for the caller
    /// to publish only after committing the change.
    pub async fn update_node_in(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        id: Uuid,
        req: crate::dto::NodeUpdateRequest,
    ) -> Result<(NodeResponse, Option<PanelEvent>, bool), ApiError> {
        let recheck = Self::changes_quota(&req) || req.status == Some(NodeStatus::Offline);
        let is_empty = !recheck
            && req.name.is_none()
            && req.status.is_none()
            && req.port_pool_spec.is_none()
            && req.reserved_ports.is_none()
            && req.nat_port_map.is_none()
            && req.listen_ips.is_none()
            && req.public_addrs.is_none()
            && req.tunnel_endpoint.is_none()
            && req.ed25519_pubkey.is_none()
            && req.provider.is_none()
            && req.expires_at.is_none()
            && req.max_offline_secs.is_none();
        if is_empty {
            return Ok((
                self.response(&super::managed::lock_node(txn, id).await?)?,
                None,
                false,
            ));
        }
        let current = super::managed::lock_node(txn, id).await?;
        let mut merged = validate_node_update(&current, &req, self.streams)?;
        super::managed::configure_update(txn, &current, &mut merged, req.tunnel_endpoint.is_some())
            .await?;
        // Atomic version bump in this transaction, then field update
        // on the freshly bumped row held by the same transaction.
        let bumped = node::Entity::update_many()
            .col_expr(
                node::Column::ConfigVersion,
                Expr::col(node::Column::ConfigVersion).add(1_i64),
            )
            .filter(node::Column::Id.eq(id))
            .exec(txn)
            .await?;
        if bumped.rows_affected == 0 {
            return Err(not_found(id));
        }
        let fresh = node::Entity::find_by_id(id)
            .one(txn)
            .await?
            .ok_or_else(|| not_found(id))?;
        let mut active = fresh.into_active_model();
        active.name = Set(merged.name);
        active.status = Set(merged.status);
        active.port_pool_spec = Set(merged.port_pool_spec);
        active.reserved_ports = Set(merged.reserved_ports);
        active.nat_port_map = Set(merged.nat_port_map);
        active.listen_ips = Set(merged.listen_ips);
        active.public_addrs = Set(merged.public_addrs);
        active.tunnel_endpoint = Set(merged.tunnel_endpoint);
        active.ed25519_pubkey = Set(merged.ed25519_pubkey);
        active.monthly_traffic_limit_bytes = Set(merged.monthly_traffic_limit_bytes);
        active.billing_reset_day = Set(merged.billing_reset_day);
        active.billing_timezone = Set(merged.billing_timezone);
        active.node_billing_direction = Set(merged.node_billing_direction);
        active.over_limit_action = Set(merged.over_limit_action);
        active.provider = Set(merged.provider);
        active.expires_at = Set(merged.expires_at);
        active.max_offline_secs = Set(merged.max_offline_secs);
        // The same locked period and policy must determine the committed
        // status. Reuse this mutation's single version increment.
        let mut updated = active.update(txn).await?;
        let mut event = None;
        if recheck {
            let decision = node_fuse(txn, &updated, chrono::Utc::now()).await?;
            if let Some(status) = decision.status {
                let mut active = updated.into_active_model();
                active.status = Set(status.to_owned());
                updated = active.update(txn).await?;
            }
            event = decision.event;
        }
        self.stage_status(txn, id, &current.status, &updated.status)
            .await?;
        Ok((self.response(&updated)?, event, true))
    }

    async fn stage_status(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        id: Uuid,
        before: &str,
        after: &str,
    ) -> Result<(), ApiError> {
        if before != after
            && let Some(bus) = &self.event_bus
        {
            bus.stage(
                txn,
                &PanelEvent {
                    event_id: Uuid::new_v4(),
                    event_type: "node.status_changed".into(),
                    actor_id: None,
                    payload: serde_json::json!({"node_id":id,"status":after}),
                    occurred_at_unix: chrono::Utc::now().timestamp(),
                },
            )
            .await?;
        }
        Ok(())
    }

    pub async fn delete_node(&self, id: Uuid) -> Result<(), ApiError> {
        let txn = crate::services::quota::begin_immediate(&self.db).await?;
        Self::delete_node_in(&txn, id).await?;
        txn.commit().await?;
        self.bump_cluster();
        Ok(())
    }

    pub async fn delete_node_in(
        txn: &sea_orm::DatabaseTransaction,
        id: Uuid,
    ) -> Result<(), ApiError> {
        let query = node::Entity::find_by_id(id);
        let query = if txn.get_database_backend() == DbBackend::Postgres {
            query.lock_exclusive()
        } else {
            query
        };
        let _current = query.one(txn).await?.ok_or_else(|| not_found(id))?;
        // The historical FK uses ON DELETE SET NULL. That would change a
        // pinned rule into a *group-wide* ingress grant. Never widen signed
        // roles as a side effect of deleting a node; require an explicit edit.
        if crate::entity::route::Entity::find()
            .filter(crate::entity::route::Column::PinnedIngressNodeId.eq(id))
            .count(txn)
            .await?
            > 0
        {
            let mut err = ApiError::new(
                ErrorCode::Conflict,
                "node is a pinned route ingress; explicitly reassign or delete its routes first",
            );
            err.params.insert("id".to_string(), id.to_string());
            return Err(err);
        }
        let members = node_group_member::Entity::find()
            .filter(node_group_member::Column::NodeId.eq(id))
            .count(txn)
            .await?;
        if members > 0 {
            let mut err = ApiError::new(
                ErrorCode::Conflict,
                "node belongs to one or more node groups; remove it from its groups before deletion",
            );
            err.params.insert("id".to_string(), id.to_string());
            return Err(err);
        }
        enroll_token::Entity::delete_many()
            .filter(enroll_token::Column::NodeId.eq(id))
            .exec(txn)
            .await?;
        node::Entity::delete_many()
            .filter(node::Column::Id.eq(id))
            .exec(txn)
            .await?;
        Ok(())
    }

    async fn set_status(&self, id: Uuid, target: NodeStatus) -> Result<NodeResponse, ApiError> {
        let txn = crate::services::quota::begin_immediate(&self.db).await?;
        let response = self.set_status_in(&txn, id, target).await?;
        txn.commit().await?;
        self.bump_cluster();
        Ok(response)
    }

    pub async fn set_status_in(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        id: Uuid,
        target: NodeStatus,
    ) -> Result<NodeResponse, ApiError> {
        let mut current = super::managed::lock_node(txn, id).await?;
        let prior = current.status.clone();
        validate_status_transition(status_from_str(&current.status)?, target)?;
        if target == NodeStatus::Offline {
            status_to_str(target).clone_into(&mut current.status);
            if node_fuse(txn, &current, chrono::Utc::now())
                .await?
                .status
                .is_some()
            {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "node traffic limit is still reached",
                ));
            }
        }
        let result = node::Entity::update_many()
            .col_expr(node::Column::Status, Expr::val(status_to_str(target)))
            .col_expr(
                node::Column::ConfigVersion,
                Expr::col(node::Column::ConfigVersion).add(1_i64),
            )
            .filter(node::Column::Id.eq(id))
            .exec(txn)
            .await?;
        if result.rows_affected == 0 {
            return Err(not_found(id));
        }
        let updated = super::managed::lock_node(txn, id).await?;
        self.stage_status(txn, id, &prior, &updated.status).await?;
        self.response(&updated)
    }

    pub async fn drain_node(&self, id: Uuid) -> Result<NodeResponse, ApiError> {
        self.set_status(id, NodeStatus::Drain).await
    }

    pub async fn resume_node(&self, id: Uuid) -> Result<NodeResponse, ApiError> {
        self.set_status(id, NodeStatus::Offline).await
    }
}
