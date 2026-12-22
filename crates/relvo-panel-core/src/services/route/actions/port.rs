//! Change a single listener without holding a SQL transaction across a
//! network wait. Keep the original port reserved until commit or compensation.
use std::collections::BTreeMap;

use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    IntoActiveModel, QuerySelect, Set,
};
use uuid::Uuid;

use super::super::{
    RouteService, helpers,
    model::{RouteInput, route_ports},
    ports::{
        ExistingRoute, IngressScope, candidate_nodes, check_conflicts, listener, load_existing,
        lookup::Lookup, reservation::Reservation, resolve_ports,
    },
    validate::{Source, prepare_listener},
    view::input_from_model,
};
use super::PendingOperation;
use crate::{
    entity::route,
    error::ApiError,
    hub::{
        Hub,
        pending::{PortOutcome, PortWait},
    },
    services::quota::{begin_immediate, conflict, map_db, not_found, validation},
};

/// The caller holds this handle across all attempts of the same request.
/// The model can contain credentials and is intentionally opaque.
pub struct PortChange {
    service: RouteService,
    original: route::Model,
    current: route::Model,
    previous: Option<route::Model>,
    socket: ExistingRoute,
    versions: BTreeMap<Uuid, u64>,
    attempts: usize,
    _lease: Reservation,
}

pub struct PortAttempt {
    pub port: u16,
    pub ingress: Vec<Uuid>,
    pub wait: Option<PortWait>,
}

async fn locked(tx: &DatabaseTransaction, id: Uuid) -> Result<route::Model, ApiError> {
    let mut query = route::Entity::find_by_id(id);
    if tx.get_database_backend() == DbBackend::Postgres {
        query = query.lock_exclusive();
    }
    query
        .one(tx)
        .await
        .map_err(map_db)?
        .ok_or_else(|| not_found("route", id))
}

fn matches_expected(model: &route::Model, expected: &route::Model) -> bool {
    // Billing is live during the wait and should never be overwritten.
    let mut expected = expected.clone();
    expected.traffic_used_bytes = model.traffic_used_bytes;
    expected.traffic_reset_at = model.traffic_reset_at;
    *model == expected
}

async fn versions(
    tx: &DatabaseTransaction,
    model: &route::Model,
) -> Result<BTreeMap<Uuid, u64>, ApiError> {
    let nodes = candidate_nodes(tx, model.ingress_group_id, model.pinned_ingress_node_id).await?;
    if nodes.is_empty() {
        return Err(conflict("no ingress nodes"));
    }
    nodes
        .into_iter()
        .map(|node| {
            let version = u64::try_from(node.config_version)
                .map_err(|_| conflict("invalid ingress version"))?;
            Ok((node.id, version))
        })
        .collect()
}

impl RouteService {
    pub async fn begin_port_change(
        &self,
        workspace: Uuid,
        id: Uuid,
    ) -> Result<PortChange, ApiError> {
        let tx = begin_immediate(&self.db).await?;
        let change = self.capture_port(&tx, workspace, id, None).await?;
        tx.commit().await.map_err(map_db)?;
        Ok(change)
    }

    /// Capture the exact version and placement of a newly staged listener.
    /// Call only after `create_in` validated every listener in this same
    /// transaction. No route is changed by arming the watch.
    pub async fn begin_port_change_in(
        &self,
        tx: &DatabaseTransaction,
        workspace: Uuid,
        staged: &PendingOperation,
    ) -> Result<PortChange, ApiError> {
        self.capture_port(tx, workspace, staged.model().id, Some(staged))
            .await
    }

    async fn capture_port(
        &self,
        tx: &DatabaseTransaction,
        workspace: Uuid,
        id: Uuid,
        staged: Option<&PendingOperation>,
    ) -> Result<PortChange, ApiError> {
        let model = locked(tx, id).await?;
        super::super::peer::ordinary(&model)?;
        if model.workspace_id != workspace {
            return Err(ApiError::forbidden("workspace changed"));
        }
        let (start, end) = route_ports(&model);
        if model.lifecycle_state != crate::dto::enums::RouteLifecycleState::Active
            || model.matcher_type != "port"
            || start != end
            || !(1..=65535).contains(&start)
            || model
                .expires_at
                .is_some_and(|expires| expires <= chrono::Utc::now())
        {
            return Err(validation("rule_id", "expected an active single-port rule"));
        }
        let versions = versions(tx, &model).await?;
        let socket = if let Some(op) = staged {
            if !op.matches_created(&model) {
                return Err(conflict("staged listener changed"));
            }
            // The confirmation and the compensating lease must refer to
            // exactly the same locked membership, including all group nodes.
            let scope = match model.pinned_ingress_node_id {
                Some(node) => IngressScope::Pinned(node),
                None => IngressScope::Group {
                    id: model.ingress_group_id,
                    nodes: std::sync::Arc::new(versions.keys().copied().collect()),
                },
            };
            listener(&model, scope)?
        } else {
            let input = input_from_model(&model)?;
            self.capabilities.require_available(&model, &input)?;
            Lookup::current(tx, &input, Some(id))
                .await?
                .rows
                .into_iter()
                .find(|row| row.id == id)
                .ok_or_else(|| not_found("route", id))?
        };
        let lease = Reservation::acquire(&socket)?;
        Ok(PortChange {
            service: self.clone(),
            original: model.clone(),
            current: model,
            previous: None,
            socket,
            versions,
            attempts: 0,
            _lease: lease,
        })
    }
}

impl PortChange {
    /// A failed registration is never evidence of a successful bind.
    pub fn watch_current(&self, hub: &Hub) -> Result<PortAttempt, ApiError> {
        let port = u16::try_from(route_ports(&self.current).0)
            .map_err(|_| validation("port", "invalid port"))?;
        Ok(PortAttempt {
            port,
            ingress: self.versions.keys().copied().collect(),
            wait: Some(hub.watch_port(self.current.id, port, &self.versions)?),
        })
    }

    /// Wait for one terminal result per ingress. A projection delayed until
    /// its receiver is ready may be signed after the transaction generation.
    pub async fn observe(&mut self, wait: PortWait) -> PortOutcome {
        let Ok(port) = u16::try_from(route_ports(&self.current).0) else {
            return PortOutcome::Rejected;
        };
        wait.result(self.current.id, port, &mut self.versions).await
    }

    async fn checked(&self) -> Result<DatabaseTransaction, ApiError> {
        let tx = begin_immediate(&self.service.db).await?;
        let current = locked(&tx, self.current.id).await?;
        if !matches_expected(&current, &self.current)
            || versions(&tx, &current).await? != self.versions
            || current
                .expires_at
                .is_some_and(|expires| expires <= chrono::Utc::now())
        {
            return Err(conflict("port placement changed concurrently"));
        }
        Ok(tx)
    }

    /// No manual port is inferred to be automatic. The caller must explicitly
    /// request allocation and pass the ports rejected during this operation.
    async fn prepare(
        &self,
        tx: &DatabaseTransaction,
        manual: Option<u16>,
        rejected: &[u16],
    ) -> Result<RouteInput, ApiError> {
        let mut input = input_from_model(&self.current)?;
        let id = self.current.id;
        let mut existing;
        let source = if let Some(port) = manual {
            if port == 0 {
                return Err(validation("port", "expected a nonzero port"));
            }
            input.listen_port_start = u32::from(port);
            Source::Current
        } else {
            existing = load_existing(tx).await?;
            input.listen_port_start = 0;
            input.listen_port_end = 0;
            input.matcher_value.clear();
            // Exclude the original and every failed candidate without
            // counting those sockets again against workspace quotas.
            let count = existing.len();
            for port in
                std::iter::once(self.socket.start).chain(rejected.iter().copied().map(u32::from))
            {
                existing.push(ExistingRoute {
                    id: Uuid::nil(),
                    start: port,
                    end: port,
                    ..self.socket.clone()
                });
            }
            input.listen_port_start = resolve_ports(tx, &input, &existing, Some(id)).await?.0;
            existing.truncate(count);
            Source::Snapshot(&existing)
        };
        input.listen_port_end = input.listen_port_start;
        input.matcher_value = input.listen_port_start.to_string();
        prepare_listener(tx, &mut input, source, Some(id), &self.service.capabilities).await?;
        Ok(input)
    }

    pub async fn apply(
        &mut self,
        manual: Option<u16>,
        rejected: &[u16],
        hub: Option<&Hub>,
    ) -> Result<PortAttempt, ApiError> {
        let (tx, attempt) = self.stage(manual, rejected, hub).await?;
        tx.commit().await.map_err(map_db)?;
        if hub.is_none() {
            self.publish_commit(false).await;
        }
        Ok(attempt)
    }

    /// Stage the listener and ingress versions in a caller-owned transaction.
    /// Publish only after the caller commits its matching operation receipt.
    pub async fn stage(
        &mut self,
        manual: Option<u16>,
        rejected: &[u16],
        hub: Option<&Hub>,
    ) -> Result<(DatabaseTransaction, PortAttempt), ApiError> {
        let tx = self.checked().await?;
        let input = self.prepare(&tx, manual, rejected).await?;
        let port = u16::try_from(input.listen_port_start)
            .map_err(|_| validation("port", "invalid port"))?;
        let mut active = self.current.clone().into_active_model();
        active.matcher_value = Set(input.matcher_value.clone());
        let mut guard = self.current.guard_policy_json.clone();
        guard.listen_port_start = u32::from(port);
        guard.listen_port_end = u32::from(port);
        active.guard_policy_json = Set(guard);
        let updated = active.update(&tx).await.map_err(map_db)?;
        let affected = helpers::affected_nodes(&tx, &input).await?;
        helpers::bump_nodes(&tx, &affected).await?;
        let next = versions(&tx, &updated).await?;
        let wait = hub
            .map(|h| h.watch_port(updated.id, port, &next))
            .transpose()?;
        if wait.is_none() {
            self.service
                .stage_change(&tx, Some(&self.current), &updated, "updated")
                .await?;
        }
        self.previous = Some(std::mem::replace(&mut self.current, updated));
        self.versions = next;
        self.attempts += 1;
        Ok((
            tx,
            PortAttempt {
                port,
                ingress: self.versions.keys().copied().collect(),
                wait,
            },
        ))
    }

    pub async fn publish_commit(&self, confirmed: bool) {
        let action = if confirmed {
            "port_confirmed"
        } else {
            "updated"
        };
        self.service.finish(&self.current, None, action).await;
    }

    #[must_use]
    pub fn attempts(&self) -> usize {
        self.attempts
    }

    pub async fn confirm(&self) -> Result<(), ApiError> {
        let tx = self.confirmation().await?;
        tx.commit().await.map_err(map_db)?;
        self.publish_commit(true).await;
        Ok(())
    }

    /// Recheck the exact candidate under the lock held until the
    /// confirmation receipt has been archived.
    pub async fn confirmation(&self) -> Result<DatabaseTransaction, ApiError> {
        let tx = self.checked().await?;
        self.service
            .stage_change(&tx, Some(&self.original), &self.current, "port_confirmed")
            .await?;
        Ok(tx)
    }

    /// Restore the durable placement under a deadline. The explicit push
    /// avoids depending on the optional event pump during shutdown.
    pub async fn restore_until(&self, hub: &Hub, deadline: tokio::time::Instant) -> bool {
        let cleanup = async {
            let (tx, restored) = self.stage_restore().await?;
            tx.commit().await.map_err(map_db)?;
            self.publish_restore(hub, restored).await;
            Ok::<_, ApiError>(())
        };
        match tokio::time::timeout_at(deadline, cleanup).await {
            Ok(Ok(())) => true,
            Ok(Err(error)) => {
                tracing::error!(rule=%self.original.id, %error, "listener restoration failed");
                false
            }
            Err(error) => {
                tracing::error!(rule=%self.original.id, %error, "listener restoration timed out");
                false
            }
        }
    }

    /// Never overwrite a different edit or a newer port selection. A
    /// cancellation during SQL commit may leave either side of that commit.
    pub async fn stage_restore(
        &self,
    ) -> Result<(DatabaseTransaction, Option<route::Model>), ApiError> {
        let tx = begin_immediate(&self.service.db).await?;
        let Some(previous) = &self.previous else {
            return Ok((tx, None));
        };
        let row = locked(&tx, self.original.id).await?;
        if matches_expected(&row, &self.original) {
            return Ok((tx, None));
        }
        if !matches_expected(&row, &self.current) && !matches_expected(&row, previous) {
            return Err(conflict("rule changed while restoring listener"));
        }
        // Compensation must lock the placement even when the group has
        // emptied and there are no ingress versions left to confirm.
        candidate_nodes(&tx, row.ingress_group_id, row.pinned_ingress_node_id).await?;
        let existing = super::super::ports::load_listeners(&tx).await?;
        let current = existing
            .iter()
            .find(|entry| entry.id == row.id)
            .ok_or_else(|| not_found("route", row.id))?;
        check_conflicts(
            &existing,
            Some(row.id),
            &current.scope,
            &self.socket.listen_ip,
            self.socket.protocol,
            self.socket.start,
            self.socket.end,
        )?;
        let affected = helpers::affected_nodes(&tx, &input_from_model(&row)?).await?;
        let mut active = row.clone().into_active_model();
        active.matcher_value = Set(self.original.matcher_value.clone());
        active.guard_policy_json = Set(self.original.guard_policy_json.clone());
        let updated = active.update(&tx).await.map_err(map_db)?;
        helpers::bump_nodes(&tx, &affected).await?;
        self.service
            .stage_change(&tx, Some(&row), &updated, "port_restored")
            .await?;
        Ok((tx, Some(updated)))
    }

    pub async fn publish_restore(&self, hub: &Hub, restored: Option<route::Model>) {
        if let Some(updated) = restored {
            self.service.finish(&updated, None, "port_restored").await;
        }
        let ingress: Vec<_> = self.versions.keys().copied().collect();
        hub.notify_routes_changed(&ingress).await;
    }
}
