//! Batched billing-metadata loaders for a flush (one `IN` query per
//! table over distinct ids — never per-item queries).
//!
//! Combine ingress and eligible hop factors with `combine_multiplier_bps`
//! in ingress-group mode. See `super::hops` for deterministic role/group
//! selection, matching `route/helpers.rs::sync_cache`. A route override
//! replaces the result. Both `build` and cache refresh use this authoritative
//! `RouteMeta.effective_multiplier_bps` snapshot. Overhead comes from the
//! ingress group's `overhead_factor_bps`. Missing hops and combine failures
//! reject only the affected route.
//!
//! Stored-config parse failures are **per-entity**: loaders return
//! `(loaded, bad)` maps so one node's bad timezone or one route's
//! bad group rejects only batches referencing that entity
//! (fail-closed for those batches, siblings unaffected).

mod grants;
mod legs;

pub(super) use grants::{load_grants_for_workspaces, load_policies};

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect,
};
use uuid::Uuid;

use crate::dto::enums::NodeBillingDirection;
use crate::entity::{node, node_group, node_group_member, route};
use crate::error::{ApiError, ErrorCode};
use crate::services::rate_calculator::{
    BillingDirection, MultiplierMode, combine_multiplier_bps, effective_multiplier,
    parse_billing_timezone, validate_billing_reset_day,
};

use super::types::validation;
use legs::{leg_factors_bps, load_leg_inputs};

/// Per-entity stored-config failures: `entity_id -> (code, message)`.
pub type BadMetaMap = HashMap<Uuid, (ErrorCode, String)>;

#[derive(Debug, Clone)]
pub struct NodeMeta {
    pub id: Uuid,
    pub status: String,
    pub min_retained_seq_id: i64,
    pub config_version: i64,
    pub billing_direction: NodeBillingDirection,
    pub tz: chrono_tz::Tz,
    pub reset_day: i32,
    pub monthly_limit: Option<i64>,
    pub over_limit_action: String,
    /// Original row, for fuse evaluation / updates.
    pub row: node::Model,
}

#[derive(Debug, Clone)]
pub struct RouteMeta {
    /// Local node and exact billable leg of an externally bound route.
    pub peer_leg: Option<super::hops::LocalReporters>,
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub external_ref: Option<String>,
    pub ingress_group_id: Uuid,
    pub pinned_ingress_node_id: Option<Uuid>,
    /// Ingress-group member nodes (`NODE_GROUP_MEMBER` for the group).
    pub ingress_member_node_ids: HashSet<Uuid>,
    pub traffic_limit: Option<i64>,
    pub traffic_used: i64,
    pub lifecycle_state: crate::dto::enums::RouteLifecycleState,
    pub expires_at: Option<DateTime<Utc>>,
    pub cutoff_override: Option<crate::dto::enums::CutoffMode>,
    pub alert_pct: Option<i32>,
    pub traffic_reset_cycle: crate::dto::enums::ResetCycle,
    pub traffic_reset_at: Option<DateTime<Utc>>,
    pub effective_multiplier_bps: i64,
    pub overhead_bps: i64,
    pub billing_direction: BillingDirection,
    pub multiplier_mode: MultiplierMode,
}

fn in_ids<T>(values: impl Iterator<Item = T>) -> Vec<T> {
    values.collect()
}

/// Match the route service's route-before-node lock order. Once these
/// locks return, a concurrent DELETE either committed its archive or must
/// wait for the live inserts and counter updates to finish.
pub(super) async fn lock_routes(
    txn: &DatabaseTransaction,
    parsed: &[super::flush::Parsed],
) -> Result<(), ApiError> {
    if txn.get_database_backend() == DbBackend::Postgres {
        let mut ids: Vec<_> = parsed
            .iter()
            .flat_map(|p| p.samples.iter().map(|d| d.route_id))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        for chunk in ids.chunks(500) {
            route::Entity::find()
                .select_only()
                .column(route::Column::Id)
                .filter(route::Column::Id.is_in(chunk.iter().copied()))
                .order_by_asc(route::Column::Id)
                .lock_exclusive()
                .into_tuple::<Uuid>()
                .all(txn)
                .await?;
        }
    }
    Ok(())
}

pub async fn load_nodes<C: ConnectionTrait, S: BuildHasher>(
    db: &C,
    node_ids: &HashSet<Uuid, S>,
) -> Result<(HashMap<Uuid, NodeMeta>, BadMetaMap), ApiError> {
    if node_ids.is_empty() {
        return Ok((HashMap::new(), HashMap::new()));
    }
    let mut select =
        node::Entity::find().filter(node::Column::Id.is_in(in_ids(node_ids.iter().copied())));
    if db.get_database_backend() == DbBackend::Postgres {
        select = select.order_by_asc(node::Column::Id).lock_exclusive();
    }
    let rows = select.all(db).await?;
    let mut out = HashMap::new();
    let mut bad = HashMap::new();
    for row in rows {
        let parsed = (|| -> Result<NodeMeta, ApiError> {
            let direction =
                NodeBillingDirection::from_str(&row.node_billing_direction).map_err(|err| {
                    validation(format!("node {} node_billing_direction: {err}", row.id))
                })?;
            let tz = parse_billing_timezone(&row.billing_timezone)
                .map_err(|err| validation(format!("node {} billing_timezone: {err}", row.id)))?;
            validate_billing_reset_day(row.billing_reset_day)
                .map_err(|err| validation(format!("node {} billing_reset_day: {err}", row.id)))?;
            if !matches!(
                row.over_limit_action.as_str(),
                "alert" | "no_new" | "drain" | "pause"
            ) {
                return Err(validation(format!(
                    "node {} over_limit_action {:?}",
                    row.id, row.over_limit_action
                )));
            }
            Ok(NodeMeta {
                id: row.id,
                status: row.status.clone(),
                min_retained_seq_id: row.min_retained_seq_id,
                config_version: row.config_version,
                billing_direction: direction,
                tz,
                reset_day: row.billing_reset_day,
                monthly_limit: row.monthly_traffic_limit_bytes,
                over_limit_action: row.over_limit_action.clone(),
                row: row.clone(),
            })
        })();
        match parsed {
            Ok(meta) => {
                out.insert(meta.id, meta);
            }
            Err(err) => {
                bad.insert(row.id, (err.code, err.message));
            }
        }
    }
    Ok((out, bad))
}

pub async fn load_routes<C: ConnectionTrait, S: BuildHasher>(
    db: &C,
    route_ids: &HashSet<Uuid, S>,
) -> Result<(HashMap<Uuid, RouteMeta>, BadMetaMap), ApiError> {
    let (routes, bad, _) = load_routes_with_hops(db, route_ids).await?;
    Ok((routes, bad))
}

/// Validate the pending topology with the same group selection, rate folding
/// and storage limits as ingest and retirement. Run after taking node locks.
pub(crate) async fn ensure_billable<C: ConnectionTrait>(
    db: &C,
    routes: &[Uuid],
) -> Result<(), ApiError> {
    ensure_billable_at(db, routes, Utc::now()).await
}

pub(crate) async fn ensure_billable_at<C: ConnectionTrait>(
    db: &C,
    routes: &[Uuid],
    at: DateTime<Utc>,
) -> Result<(), ApiError> {
    for chunk in routes.chunks(400) {
        let (terms, bad) = load_routes(db, &chunk.iter().copied().collect::<HashSet<_>>()).await?;
        if let Some((id, (_, reason))) = bad.into_iter().min_by_key(|(id, _)| *id) {
            return Err(crate::services::quota::with_params(
                ErrorCode::Conflict,
                reason,
                [("route_id".into(), id.to_string())],
            ));
        }
        super::snapshots::record(db, terms, at.timestamp()).await?;
    }
    Ok(())
}

pub(super) async fn reporting_positions(
    tx: &DatabaseTransaction,
    row: &route::Model,
) -> Result<super::hops::HopPositions, ApiError> {
    if crate::services::route::peer::paired(row) {
        return super::hops::HopPositions::for_row(row);
    }
    let (mut paths, _, _) = load_leg_inputs(tx, std::slice::from_ref(row)).await?;
    paths
        .remove(&row.id)
        .ok_or_else(|| validation("missing route positions"))
}

pub(super) async fn load_routes_with_hops<C: ConnectionTrait, S: BuildHasher>(
    db: &C,
    route_ids: &HashSet<Uuid, S>,
) -> Result<
    (
        HashMap<Uuid, RouteMeta>,
        BadMetaMap,
        HashMap<Uuid, super::hops::HopPositions>,
    ),
    ApiError,
> {
    if route_ids.is_empty() {
        return Ok((HashMap::new(), HashMap::new(), HashMap::new()));
    }
    let rows = route::Entity::find()
        .filter(route::Column::Id.is_in(in_ids(route_ids.iter().copied())))
        .all(db)
        .await
        .map_err(ApiError::from)?;
    let group_ids: HashSet<Uuid> = rows.iter().map(|r| r.ingress_group_id).collect();
    let (groups, bad_groups) = load_groups(db, &group_ids).await?;
    let members = node_group_member::Entity::find()
        .filter(node_group_member::Column::GroupId.is_in(in_ids(group_ids.iter().copied())))
        .all(db)
        .await
        .map_err(ApiError::from)?;
    let mut members_by_group: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
    for member in members {
        members_by_group
            .entry(member.group_id)
            .or_default()
            .insert(member.node_id);
    }
    let (hop_ids_by_route, leg_memberships_by_node, leg_groups) =
        load_leg_inputs(db, &rows).await?;

    let mut out = HashMap::new();
    let mut bad = HashMap::new();
    for row in rows {
        let route_id = row.id;
        let parsed = (|| -> Result<RouteMeta, ApiError> {
            if let Some((code, message)) = bad_groups.get(&row.ingress_group_id) {
                return Err(ApiError::new(*code, message.clone()));
            }
            let group = groups.get(&row.ingress_group_id).ok_or_else(|| {
                validation(format!(
                    "route {} references missing ingress group {}",
                    row.id, row.ingress_group_id
                ))
            })?;
            let factors_bps = leg_factors_bps(
                row.id,
                i64::from(group.multiplier_bps),
                hop_ids_by_route.get(&row.id),
                &leg_memberships_by_node,
                &leg_groups,
            )?;
            let combined = combine_multiplier_bps(group.multiplier_mode, &factors_bps)
                .map_err(|err| validation(format!("route {} multiplier: {err}", row.id)))?;
            let effective =
                effective_multiplier(row.multiplier_override_bps.map(i64::from), combined)
                    .map_err(|err| {
                        validation(format!("route {} multiplier override: {err}", row.id))
                    })?;
            // Mirror sync_cache's range eviction: a fold beyond
            // i32 cannot be represented in the i32 cache/DB
            // snapshots, so reject this route per-entity (the
            // flush then evicts any stale cache entry) instead
            // of letting refresh saturate it to i32::MAX.
            i32::try_from(effective).map_err(|_| {
                validation(format!(
                    "route {} multiplier out of range: {effective}",
                    row.id
                ))
            })?;
            Ok(RouteMeta {
                peer_leg: super::hops::peer_leg(&row)?,

                id: row.id,
                workspace_id: row.workspace_id,
                external_ref: row.external_ref.clone(),
                ingress_group_id: row.ingress_group_id,
                pinned_ingress_node_id: row.pinned_ingress_node_id,
                ingress_member_node_ids: members_by_group
                    .get(&row.ingress_group_id)
                    .cloned()
                    .unwrap_or_default(),
                traffic_limit: row.traffic_limit_bytes,
                traffic_used: row.traffic_used_bytes,
                lifecycle_state: row.lifecycle_state,
                expires_at: row.expires_at,
                cutoff_override: row.cutoff_mode_override,
                alert_pct: row.traffic_alert_pct,
                traffic_reset_cycle: crate::services::quota::model::parse_enum(
                    &row.traffic_reset_cycle,
                    "traffic_reset_cycle",
                    row.id,
                )?,
                traffic_reset_at: row.traffic_reset_at,
                effective_multiplier_bps: effective,
                overhead_bps: i64::from(group.overhead_factor_bps),
                billing_direction: group.billing_direction,
                multiplier_mode: group.multiplier_mode,
            })
        })();
        match parsed {
            Ok(meta) => {
                out.insert(meta.id, meta);
            }
            Err(err) => {
                bad.insert(route_id, (err.code, err.message));
            }
        }
    }
    Ok((out, bad, hop_ids_by_route))
}

struct GroupMeta {
    billing_direction: BillingDirection,
    multiplier_mode: MultiplierMode,
    multiplier_bps: i32,
    overhead_factor_bps: i32,
}

async fn load_groups<C: ConnectionTrait>(
    db: &C,
    group_ids: &HashSet<Uuid>,
) -> Result<(HashMap<Uuid, GroupMeta>, BadMetaMap), ApiError> {
    if group_ids.is_empty() {
        return Ok((HashMap::new(), HashMap::new()));
    }
    let rows = node_group::Entity::find()
        .filter(node_group::Column::Id.is_in(in_ids(group_ids.iter().copied())))
        .all(db)
        .await
        .map_err(ApiError::from)?;
    let mut out = HashMap::new();
    let mut bad = HashMap::new();
    for row in rows {
        let parsed = (|| -> Result<GroupMeta, ApiError> {
            let billing_direction = BillingDirection::from_str(&row.billing_direction)
                .map_err(|err| validation(format!("group {} billing_direction: {err}", row.id)))?;
            let multiplier_mode = MultiplierMode::from_str(&row.multiplier_mode)
                .map_err(|err| validation(format!("group {} multiplier_mode: {err}", row.id)))?;
            Ok(GroupMeta {
                billing_direction,
                multiplier_mode,
                multiplier_bps: row.multiplier_bps,
                overhead_factor_bps: row.overhead_factor_bps,
            })
        })();
        match parsed {
            Ok(group) => {
                out.insert(row.id, group);
            }
            Err(err) => {
                bad.insert(row.id, (err.code, err.message));
            }
        }
    }
    Ok((out, bad))
}

#[cfg(test)]
mod tests {
    use sea_orm::{DatabaseConnection, DbBackend, Statement, Value};
    use sea_orm_migration::prelude::MigratorTrait;

    use super::*;
    use crate::error::ErrorCode;
    use crate::migration::Migrator;

    fn u(id: Uuid) -> Value {
        Value::Uuid(Some(id))
    }

    fn s(v: &str) -> Value {
        Value::String(Some(v.to_owned()))
    }

    async fn exec(db: &DatabaseConnection, sql: &str, vals: Vec<Value>) {
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Sqlite, sql, vals))
            .await
            .expect("seed exec");
    }

    async fn seed_group_row(db: &DatabaseConnection, id: Uuid, role: &str, mode: &str, bps: i32) {
        exec(
            db,
            "INSERT INTO node_group (id, name, role, billing_direction, multiplier_mode, multiplier_bps, overhead_factor_bps, allow_private_targets) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                u(id),
                s("g"),
                s(role),
                s("both_sum"),
                s(mode),
                Value::Int(Some(bps)),
                Value::Int(Some(10_000)),
                Value::Bool(Some(false)),
            ],
        )
        .await;
    }

    async fn seed_node_row(db: &DatabaseConnection, id: Uuid) {
        exec(
            db,
            "INSERT INTO node (id, origin, name, status, port_pool_spec, reserved_ports, listen_ips, public_addrs, tunnel_endpoint, ed25519_pubkey, billing_reset_day, billing_timezone, node_billing_direction, over_limit_action, min_retained_seq_id, config_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                u(id),
                s("local"),
                s("n1"),
                s("online"),
                s("{}"),
                s("{}"),
                s("[]"),
                s("[]"),
                s("null"),
                s("pk"),
                Value::Int(Some(1)),
                s("UTC"),
                s("nic_bidir_rx_plus_tx"),
                s("alert"),
                Value::BigInt(Some(0)),
                Value::BigInt(Some(0)),
            ],
        )
        .await;
    }

    async fn seed_route_row(
        db: &DatabaseConnection,
        id: Uuid,
        ws: Uuid,
        group: Uuid,
        hops_json: &str,
    ) {
        exec(
            db,
            "INSERT INTO route (id, workspace_id, ingress_group_id, remark, tags, lifecycle_state, protocol, matcher_type, matcher_value, port_map_mode, direction, hops_json, target_pool_json, dns_policy, inbound_proxy_protocol, outbound_proxy_protocol, guard_policy_json, traffic_used_bytes, traffic_reset_cycle) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                u(id),
                u(ws),
                u(group),
                s(""),
                s("[]"),
                s("active"),
                s("tcp"),
                s("port"),
                s("443"),
                s("one_to_one"),
                s("forward"),
                s(hops_json),
                s("[]"),
                s("prefer_v4"),
                s("off"),
                s("off"),
                s(r#"{"listen_port_start":443,"listen_port_end":443}"#),
                Value::BigInt(Some(0)),
                s("none"),
            ],
        )
        .await;
    }

    /// Two ~1e9-bps legs: product fold 1e9*1e9/1e4 = 1e14 and
    /// sum fold 1.5e9+1.5e9 = 3e9 both exceed `i32::MAX`, so both
    /// routes must land in `BadMetaMap` (mirroring `sync_cache`'s
    /// range eviction); a plain sibling route still loads.
    #[tokio::test]
    async fn load_routes_rejects_i32_overflowing_folds_sibling_unaffected() {
        let db = crate::migration::connect("sqlite::memory:")
            .await
            .expect("connect");
        Migrator::up(&db, None).await.expect("migrate");
        let ws = Uuid::new_v4();
        exec(
            &db,
            "INSERT INTO workspace (id, kind, name, status) VALUES (?, ?, ?, ?)",
            vec![u(ws), s("personal"), s("ws"), s("active")],
        )
        .await;
        // Product route: ingress 1e9 x egress-leg 1e9.
        let (prod_in, prod_out, prod_route, prod_hop) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        seed_group_row(&db, prod_in, "ingress", "product", 1_000_000_000).await;
        seed_group_row(&db, prod_out, "egress", "product", 1_000_000_000).await;
        seed_node_row(&db, prod_hop).await;
        exec(
            &db,
            "INSERT INTO node_group_member (group_id, node_id, weight, priority, is_backup) VALUES (?, ?, ?, ?, ?)",
            vec![
                u(prod_out),
                u(prod_hop),
                Value::Int(Some(100)),
                Value::Int(Some(0)),
                Value::Bool(Some(false)),
            ],
        )
        .await;
        seed_route_row(
            &db,
            prod_route,
            ws,
            prod_in,
            &format!(
                "[{{\"hop_index\":0,\"node_id\":\"{prod_hop}\",\"scheme\":\"tls\",\"endpoint\":\"egress.example:9002\"}}]"
            ),
        )
        .await;
        // Sum route: ingress 1.5e9 + egress-leg 1.5e9 = 3e9 > i32::MAX.
        let (sum_in, sum_out, sum_route, sum_hop) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        seed_group_row(&db, sum_in, "ingress", "sum", 1_500_000_000).await;
        seed_group_row(&db, sum_out, "egress", "sum", 1_500_000_000).await;
        seed_node_row(&db, sum_hop).await;
        exec(
            &db,
            "INSERT INTO node_group_member (group_id, node_id, weight, priority, is_backup) VALUES (?, ?, ?, ?, ?)",
            vec![
                u(sum_out),
                u(sum_hop),
                Value::Int(Some(100)),
                Value::Int(Some(0)),
                Value::Bool(Some(false)),
            ],
        )
        .await;
        seed_route_row(
            &db,
            sum_route,
            ws,
            sum_in,
            &format!(
                "[{{\"hop_index\":0,\"node_id\":\"{sum_hop}\",\"scheme\":\"tls\",\"endpoint\":\"egress.example:9002\"}}]"
            ),
        )
        .await;
        // Sibling route: plain ingress-only, no hops.
        let (good_group, good_route) = (Uuid::new_v4(), Uuid::new_v4());
        seed_group_row(&db, good_group, "ingress", "ingress_only", 10_000).await;
        seed_route_row(&db, good_route, ws, good_group, "[]").await;

        let ids: HashSet<Uuid> = [prod_route, sum_route, good_route].into_iter().collect();
        let (loaded, bad) = load_routes(&db, &ids).await.expect("load routes");
        for route_id in [prod_route, sum_route] {
            let (code, message) = bad
                .get(&route_id)
                .unwrap_or_else(|| panic!("route {route_id} must be rejected as bad meta"));
            assert_eq!(*code, ErrorCode::ValidationFailed);
            assert!(
                message.contains("out of range"),
                "unexpected rejection reason: {message}"
            );
            assert!(!loaded.contains_key(&route_id));
        }
        let sibling = loaded.get(&good_route).expect("sibling route unaffected");
        assert_eq!(sibling.effective_multiplier_bps, 10_000);
    }
}
