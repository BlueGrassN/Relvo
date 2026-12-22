//! Route write helpers (split from `route.rs` for size): billing
//! cache sync, affected-node computation, node version bumps, and
//! prepared-route insertion. Refresh the cache only after commit.

use std::collections::HashSet;

use chrono::Utc;
use dashmap::DashMap;
use sea_orm::ExprTrait;
use sea_orm::sea_query::Expr;
use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};
use uuid::Uuid;

use super::hops::hops_to_value;
use super::model::{RouteInput, canonical_matcher_value, persisted_guard};
use crate::entity::{node, node_group_member, route, route_node_status};
use crate::error::ApiError;
use crate::services::billing::{meta, update_rule_cache};
use crate::services::lifecycle::period::initial_reset_at;
use crate::services::quota::map_db;
use crate::state::RuleBillingMeta;

/// Re-read committed rows in batches. One transaction may have edited a
/// route more than once. Only the current placement and rates belong here.
pub(crate) async fn sync_cache(
    cache: &DashMap<Uuid, RuleBillingMeta>,
    db: &sea_orm::DatabaseConnection,
    models: &[route::Model],
) {
    for chunk in models.chunks(400) {
        let ids: HashSet<_> = chunk.iter().map(|row| row.id).collect();
        match meta::load_routes(db, &ids).await {
            Ok((routes, bad)) => {
                for (route_id, (_, reason)) in bad {
                    tracing::warn!(%route_id, %reason, "billing cache skip: invalid route");
                }
                update_rule_cache(cache, &routes, &ids);
            }
            Err(error) => {
                tracing::warn!(%error, "billing cache refresh failed");
                for id in ids {
                    cache.remove(&id);
                }
            }
        }
    }
}

pub(crate) async fn affected_nodes<C: ConnectionTrait>(
    conn: &C,
    input: &RouteInput,
) -> Result<Vec<Uuid>, ApiError> {
    let mut ids: Vec<Uuid> = Vec::new();
    let push = |id: Uuid, ids: &mut Vec<Uuid>| {
        if id != Uuid::nil() && !ids.contains(&id) {
            ids.push(id);
        }
    };
    if let Some(pinned) = input.pinned_ingress_node_id {
        push(pinned, &mut ids);
    } else if let Some(group_id) = input.ingress_group_id {
        let members = node_group_member::Entity::find()
            .filter(node_group_member::Column::GroupId.eq(group_id))
            .all(conn)
            .await
            .map_err(map_db)?;
        for m in members {
            push(m.node_id, &mut ids);
        }
    }
    extend_members(conn, &input.hops, &mut ids).await?;
    Ok(ids)
}

pub(crate) async fn extend_members<C: ConnectionTrait>(
    conn: &C,
    hops: &[crate::dto::HopDto],
    ids: &mut Vec<Uuid>,
) -> Result<(), ApiError> {
    let mut seen: HashSet<_> = ids.iter().copied().collect();
    let mut groups = HashSet::new();
    for hop in hops {
        if let Some(group) = hop.group_id() {
            groups.insert(group);
        } else if hop.selection.is_none() && !hop.node_id.is_nil() && seen.insert(hop.node_id) {
            ids.push(hop.node_id);
        }
    }
    if !groups.is_empty() {
        for member in node_group_member::Entity::find()
            .filter(node_group_member::Column::GroupId.is_in(groups))
            .all(conn)
            .await?
        {
            if seen.insert(member.node_id) {
                ids.push(member.node_id);
            }
        }
    }
    Ok(())
}

pub(crate) async fn bump_nodes<C: ConnectionTrait>(
    conn: &C,
    node_ids: &[Uuid],
) -> Result<(), ApiError> {
    if node_ids.is_empty() {
        return Ok(());
    }
    node::Entity::update_many()
        .col_expr(
            node::Column::ConfigVersion,
            Expr::col(node::Column::ConfigVersion).add(1_i64),
        )
        .filter(node::Column::Id.is_in(node_ids.iter().copied()))
        .exec(conn)
        .await
        .map_err(map_db)?;
    Ok(())
}

pub(crate) fn active_from_input(
    input: &RouteInput,
    id: Uuid,
) -> Result<route::ActiveModel, ApiError> {
    let mut guard = persisted_guard(
        &input.guard,
        &input.trusted_proxies,
        &input.rate_limit,
        input.listen_port_start,
        input.listen_port_end,
    );
    guard.shared_egress_group = input.shared_egress_group;
    Ok(route::ActiveModel {
        id: Set(id),
        workspace_id: Set(input.workspace_id),
        ingress_group_id: Set(input
            .ingress_group_id
            .ok_or_else(|| ApiError::internal("missing resolved ingress group"))?),
        pinned_ingress_node_id: Set(input.pinned_ingress_node_id),
        external_ref: Set(input.external_ref.clone()),
        metadata: Set(input.metadata.clone()),
        remark: Set(input.remark.clone()),
        tags: Set(serde_json::to_value(&input.tags)
            .map_err(|_| ApiError::internal("cannot encode route tags"))?),
        sort_order: Set(input.sort_order),
        lifecycle_state: Set(if input.traffic_limit_bytes == Some(0) {
            crate::dto::enums::RouteLifecycleState::QuotaExceeded
        } else {
            crate::dto::enums::RouteLifecycleState::Active
        }),
        protocol: Set(crate::services::quota::model::enum_str(&input.protocol)?),
        matcher_type: Set(crate::services::quota::model::enum_str(
            &input.matcher_type,
        )?),
        matcher_value: Set(canonical_matcher_value(input)),
        port_map_mode: Set(crate::services::quota::model::enum_str(
            &input.port_map_mode,
        )?),
        direction: Set(crate::services::quota::model::enum_str(&input.direction)?),
        hops_json: Set(hops_to_value(&input.hops)?),
        target_pool_json: Set(serde_json::to_value(&input.targets)
            .map_err(|_| ApiError::internal("cannot encode route targets"))?),
        dns_policy: Set(crate::services::quota::model::enum_str(&input.dns_policy)?),
        listen_ip_override: Set(input.listen_ip_override.clone()),
        egress_bind_ip_override: Set(input.egress_bind_ip_override.clone()),
        tcp_idle_timeout_secs: Set(input
            .tcp_idle_timeout_secs
            .and_then(|v| i32::try_from(v).ok())),
        udp_idle_timeout_secs: Set(input
            .udp_idle_timeout_secs
            .and_then(|v| i32::try_from(v).ok())),
        inbound_proxy_protocol: Set(crate::services::quota::model::enum_str(
            &input.inbound_proxy_protocol,
        )?),
        outbound_proxy_protocol: Set(crate::services::quota::model::enum_str(
            &input.outbound_proxy_protocol,
        )?),
        guard_policy_json: Set(guard),
        multiplier_override_bps: Set(input.multiplier_override_bps),
        traffic_limit_bytes: Set(input.traffic_limit_bytes),
        traffic_used_bytes: Set(0),
        traffic_reset_cycle: Set(crate::services::quota::model::enum_str(
            &input.traffic_reset_cycle,
        )?),
        // Stamp the first future anchor for cycling routes
        // so the sweep can find due resets. A `None` cycle has no anchor.
        traffic_reset_at: Set(initial_reset_at(input.traffic_reset_cycle, Utc::now())),
        traffic_alert_pct: Set(input.traffic_alert_pct),
        bandwidth_up_bps: Set(input.bandwidth_up_bps),
        bandwidth_down_bps: Set(input.bandwidth_down_bps),
        cutoff_mode_override: Set(input.cutoff_mode_override),
        max_concurrent_conns_override: Set(input
            .max_concurrent_conns_override
            .and_then(|v| i32::try_from(v).ok())),
        max_concurrent_per_ip_override: Set(input
            .max_concurrent_per_ip_override
            .and_then(|v| i32::try_from(v).ok())),
        expires_at: Set(input.expires_at),
    })
}

/// Insert a prepared route in `conn` (no commit), bump node
/// versions, and create pending status rows for affected nodes.
pub(super) async fn create_one<C: ConnectionTrait>(
    conn: &C,
    input: &RouteInput,
) -> Result<route::Model, ApiError> {
    let id = Uuid::new_v4();
    let model = active_from_input(input, id)?
        .insert(conn)
        .await
        .map_err(map_db)?;
    let affected = affected_nodes(conn, input).await?;
    bump_nodes(conn, &affected).await?;
    crate::services::billing::meta::ensure_billable(conn, &[id]).await?;
    insert_status_rows(conn, id, &affected).await?;
    Ok(model)
}

pub(crate) async fn insert_status_rows<C: ConnectionTrait>(
    conn: &C,
    route_id: Uuid,
    node_ids: &[Uuid],
) -> Result<(), ApiError> {
    for node_id in node_ids {
        route_node_status::ActiveModel {
            route_id: Set(route_id),
            node_id: Set(*node_id),
            state: Set("pending".to_owned()),
            last_error: Set(String::new()),
            reported_version: Set(0),
            applied_version: Set(0),
            actual_listen_port: Set(None),
            updated_at: Set(Utc::now()),
        }
        .insert(conn)
        .await
        .map_err(map_db)?;
    }
    Ok(())
}
