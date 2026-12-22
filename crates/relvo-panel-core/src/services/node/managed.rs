//! An opt-in TLS listener is allocated once by the panel. Only the local
//! installation command may configure the socket. Routes consume its address.

use std::net::{IpAddr, SocketAddr};

use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DbBackend, EntityTrait, QueryFilter,
    QuerySelect, Set,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    crud::invalid,
    ports::{self, PortRange},
    update::MergedNodeUpdate,
};
use crate::{
    entity::{enroll_token, node, node_group, node_group_member, route},
    error::{ApiError, ErrorCode},
    services::route::model::route_ports,
};

const MODE: &str = "auto_tls";
const FIELD: &str = "tunnel_endpoint";

pub(crate) fn requested(value: &Value) -> bool {
    value.get("mode").and_then(Value::as_str) == Some(MODE)
}

fn malformed() -> ApiError {
    invalid(
        FIELD,
        "auto_tls requires one address and a server-assigned port",
    )
}

fn nested_request(value: &Value) -> bool {
    requested(value)
        || value
            .as_array()
            .is_some_and(|items| items.iter().any(nested_request))
}

fn address(value: &Value, stored: bool) -> Result<Option<&str>, ApiError> {
    if !requested(value) {
        if nested_request(value) {
            return Err(malformed());
        }
        return Ok(None);
    }
    let expected = if stored { 3 } else { 2 };
    if value.as_object().is_none_or(|o| o.len() != expected) {
        return Err(malformed());
    }
    // Node validation has already normalized the address. A network
    // prefix, even a host route, is not a dialable endpoint.
    let addr = value
        .get("addr")
        .and_then(Value::as_str)
        .filter(|s| relvo_core::dns::valid_target_host(s))
        .ok_or_else(malformed)?;
    Ok(Some(addr))
}

pub(crate) fn port(value: &Value) -> Result<Option<u16>, ApiError> {
    if address(value, true)?.is_none() {
        return Ok(None);
    }
    value
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p >= 1024 && !ports::DEFAULT_EPHEMERAL_RANGE.contains(p))
        .map(Some)
        .ok_or_else(malformed)
}

pub(crate) fn published(value: &Value) -> Option<String> {
    let port = match port(value) {
        Ok(port) => port?,
        Err(err) => {
            tracing::warn!(error = %err, "cannot publish a malformed managed TLS endpoint");
            return None;
        }
    };
    let host = value.get("addr")?.as_str()?;
    Some(host.parse::<IpAddr>().map_or_else(
        |_| format!("{host}:{port}"),
        |ip| SocketAddr::new(ip, port).to_string(),
    ))
}

pub(super) fn listener(value: &Value) -> Result<Option<String>, ApiError> {
    let Some(port) = port(value)? else {
        return Ok(None);
    };
    let host = address(value, true)?.ok_or_else(malformed)?;
    let wildcard = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        "[::]"
    } else {
        "0.0.0.0"
    };
    Ok(Some(format!("{wildcard}:{port}")))
}

fn conflict() -> ApiError {
    let mut err = ApiError::new(
        ErrorCode::Conflict,
        "managed TLS listener conflicts with the port pool or an existing route",
    );
    err.params.insert("field".into(), "port_pool_spec".into());
    err
}

fn pool(pool: &str, reserved: &str, nat: Option<&Value>) -> Result<Vec<PortRange>, ApiError> {
    if nat.is_some_and(|v| match v {
        Value::Null => false,
        Value::Object(map) => !map.is_empty(),
        Value::Array(list) => !list.is_empty(),
        _ => true,
    }) {
        return Err(invalid(
            "nat_port_map",
            "managed TLS requires equal published and local ports",
        ));
    }
    ports::effective_pool_or_default(pool, reserved)
}

fn choose(available: &[PortRange], mut used: Vec<PortRange>) -> Result<u16, ApiError> {
    used.push(PortRange::new(1, 1023));
    for ephemeral in [
        ports::DEFAULT_EPHEMERAL_RANGE,
        ports::system_ephemeral_range(),
    ] {
        used.push(PortRange::new(*ephemeral.start(), *ephemeral.end()));
    }
    ports::subtract_ranges(available, &used)
        .last()
        .map(|range| range.end)
        .ok_or_else(|| ports::pool_exhausted_error("managed TLS listener"))
}

pub(super) fn configure_new(model: &mut node::Model) -> Result<bool, ApiError> {
    let Some(addr) = address(&model.tunnel_endpoint, false)? else {
        return Ok(false);
    };
    let available = pool(
        &model.port_pool_spec,
        &model.reserved_ports,
        model.nat_port_map.as_ref(),
    )?;
    let port = choose(&available, Vec::new())?;
    model.tunnel_endpoint = json!({"mode":MODE,"addr":addr,"port":port});
    Ok(true)
}

pub(super) async fn create_group<C: ConnectionTrait>(
    txn: &C,
    model: &node::Model,
) -> Result<(), ApiError> {
    let group = Uuid::new_v4();
    node_group::ActiveModel {
        id: Set(group),
        name: Set(model.name.clone()),
        role: Set("hybrid".into()),
        public_addrs: Set(None),
        billing_direction: Set("both_sum".into()),
        multiplier_mode: Set("ingress_only".into()),
        multiplier_bps: Set(10_000),
        overhead_factor_bps: Set(10_000),
        allow_private_targets: Set(false),
        source_policy: Set(None),
    }
    .insert(txn)
    .await?;
    node_group_member::ActiveModel {
        group_id: Set(group),
        node_id: Set(model.id),
        weight: Set(1),
        priority: Set(0),
        is_backup: Set(false),
    }
    .insert(txn)
    .await?;
    Ok(())
}

pub(super) async fn lock_node<C: ConnectionTrait>(
    txn: &C,
    id: Uuid,
) -> Result<node::Model, ApiError> {
    let mut query = node::Entity::find_by_id(id);
    if txn.get_database_backend() == DbBackend::Postgres {
        query = query.lock_exclusive();
    }
    query
        .one(txn)
        .await?
        .ok_or_else(|| super::crud::not_found(id))
}

fn held_ports(model: &route::Model) -> Result<PortRange, ApiError> {
    let (start, end) = route_ports(model);
    if start == 0 || start > end {
        return Err(conflict());
    }
    Ok(PortRange::new(
        u16::try_from(start).map_err(|_| conflict())?,
        u16::try_from(end).map_err(|_| conflict())?,
    ))
}

/// Include suspended routes, which retain their sockets until deletion.
async fn held_by_node<C: ConnectionTrait>(txn: &C, id: Uuid) -> Result<Vec<PortRange>, ApiError> {
    let groups = node_group_member::Entity::find()
        .select_only()
        .column(node_group_member::Column::GroupId)
        .filter(node_group_member::Column::NodeId.eq(id))
        .into_tuple::<Uuid>()
        .all(txn)
        .await?;
    let mut held = route::Entity::find()
        .filter(
            Condition::any()
                .add(route::Column::PinnedIngressNodeId.eq(id))
                .add(
                    Condition::all()
                        .add(route::Column::PinnedIngressNodeId.is_null())
                        .add(route::Column::IngressGroupId.is_in(groups)),
                ),
        )
        .all(txn)
        .await?
        .iter()
        .map(held_ports)
        .collect::<Result<Vec<_>, _>>()?;
    held.extend(
        crate::services::route::ports::holds::load(txn)
            .await?
            .into_iter()
            .filter(|hold| hold.node_id == id)
            .map(|hold| PortRange::new(hold.first_port, hold.last_port)),
    );
    Ok(held)
}

pub(super) async fn configure_update<C: ConnectionTrait>(
    txn: &C,
    current: &node::Model,
    merged: &mut MergedNodeUpdate,
    explicit: bool,
) -> Result<(), ApiError> {
    let old = port(&current.tunnel_endpoint)?;
    let Some(addr) = address(&merged.tunnel_endpoint, !explicit)? else {
        if old.is_some() {
            return Err(invalid(
                FIELD,
                "managed TLS cannot be disabled by replacing the endpoint",
            ));
        }
        return Ok(());
    };
    if current.origin != "local" || current.peer_grant_id.is_some() {
        return Err(invalid(FIELD, "managed TLS requires a local node"));
    }
    let available = pool(
        &merged.port_pool_spec,
        &merged.reserved_ports,
        merged.nat_port_map.as_ref(),
    )?;
    let port = match old {
        Some(p) if available.iter().any(|range| range.contains_port(p)) => p,
        Some(_) => return Err(conflict()),
        None => choose(&available, held_by_node(txn, current.id).await?)?,
    };
    let updated = json!({"mode":MODE,"addr":addr,"port":port});
    if current.tunnel_endpoint != updated {
        // Invalidate commands issued for an earlier listener atomically
        // with the change. Issuance holds the same node row lock.
        enroll_token::Entity::delete_many()
            .filter(enroll_token::Column::NodeId.eq(current.id))
            .filter(enroll_token::Column::ConsumedAt.is_null())
            .exec(txn)
            .await?;
    }
    merged.tunnel_endpoint = updated;
    Ok(())
}

pub(super) fn business_pool(model: &node::Model) -> Result<Vec<PortRange>, ApiError> {
    let pool = ports::effective_pool_or_default(&model.port_pool_spec, &model.reserved_ports)?;
    Ok(match port(&model.tunnel_endpoint)? {
        Some(p) => ports::subtract_ranges(&pool, &[PortRange::single(p)]),
        None => pool,
    })
}
