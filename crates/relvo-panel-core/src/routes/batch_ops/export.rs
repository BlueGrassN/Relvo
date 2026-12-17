//! Port-table export (`GET /api/v1/routes/export-port-table`):
//! read-only, one row per (route, listen host). Host preference:
//! ingress-group `public_addrs` (`GeoDNS`) first, then the pinned
//! ingress node's `public_addrs`, then the route listen IP.
//! Content negotiation is explicit via `?fmt=json|csv` (default
//! `json`); CSV is RFC 4180 with a `Content-Disposition` filename.

use std::collections::HashMap;
use std::fmt::Write as _;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use sea_orm::sea_query::Order;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::super::routes::Subject;
use crate::dto::envelope::ApiResponse;
use crate::dto::ops::{ExportPortTableResponse, PortTableRow};
use crate::entity::{node, node_group, route};
use crate::error::ApiError;
use crate::services::quota::{map_db, validation};
use crate::services::route::model::route_ports;
use crate::services::route::ports::effective_ip;
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource};

#[derive(Debug, Deserialize)]
pub(super) struct ExportQuery {
    #[serde(default)]
    fmt: Option<String>,
    #[serde(default)]
    workspace_id: Option<Uuid>,
}

/// Only arrays of plain addresses are valid. Normalize host routes before
/// deduplicating so aliases of the same IP produce one row in input order.
pub(super) fn public_addr_hosts(value: &Value) -> Result<Vec<String>, ApiError> {
    let invalid = || ApiError::internal("invalid stored public_addrs, expected string array");
    let mut hosts = Vec::new();
    for item in value.as_array().ok_or_else(invalid)? {
        let s = item.as_str().ok_or_else(invalid)?.trim();
        let host = match s.parse::<IpNet>() {
            Ok(net) if net.prefix_len() == net.max_prefix_len() => {
                net.addr().to_canonical().to_string()
            }
            _ => s.to_owned(),
        };
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

fn csv_escape(field: &str) -> String {
    // Spreadsheet formula-injection neutralization (CWE-1236): a
    // tenant-controlled cell whose trimmed form starts with a
    // formula trigger is prefixed with a single quote so spreadsheet
    // apps render it as text. Applied before RFC4180 quoting.
    let dangerous = field
        .trim_start_matches([' ', '\t'])
        .starts_with(['=', '+', '-', '@', '|', '%', '\t', '\r']);
    let field = if dangerous {
        format!("'{field}")
    } else {
        field.to_owned()
    };
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field
    }
}

async fn authorize_read(
    state: &AppState,
    subject: &crate::traits::AuthSubject,
    owner_id: Option<Uuid>,
) -> Result<(), ApiError> {
    state
        .authorizer
        .authorize(subject, AuthAction::Read, AuthResource::Route, owner_id)
        .await
}

async fn load_groups_and_nodes(
    db: &sea_orm::DatabaseConnection,
    routes: &[route::Model],
) -> Result<(HashMap<Uuid, node_group::Model>, HashMap<Uuid, node::Model>), ApiError> {
    let mut group_ids: Vec<Uuid> = Vec::new();
    let mut node_ids: Vec<Uuid> = Vec::new();
    for r in routes {
        if !group_ids.contains(&r.ingress_group_id) {
            group_ids.push(r.ingress_group_id);
        }
        if let Some(n) = r.pinned_ingress_node_id
            && !node_ids.contains(&n)
        {
            node_ids.push(n);
        }
    }
    let groups = if group_ids.is_empty() {
        HashMap::new()
    } else {
        node_group::Entity::find()
            .filter(node_group::Column::Id.is_in(group_ids))
            .all(db)
            .await
            .map_err(map_db)?
            .into_iter()
            .map(|g| (g.id, g))
            .collect()
    };
    let nodes = if node_ids.is_empty() {
        HashMap::new()
    } else {
        node::Entity::find()
            .filter(node::Column::Id.is_in(node_ids))
            .all(db)
            .await
            .map_err(map_db)?
            .into_iter()
            .map(|n| (n.id, n))
            .collect()
    };
    Ok((groups, nodes))
}

fn resolve_rows(
    routes: &[route::Model],
    groups: &HashMap<Uuid, node_group::Model>,
    nodes: &HashMap<Uuid, node::Model>,
) -> Result<Vec<PortTableRow>, ApiError> {
    let mut rows: Vec<PortTableRow> = Vec::new();
    for r in routes {
        let mut hosts: Vec<String> = Vec::new();
        if let Some(group) = groups.get(&r.ingress_group_id)
            && let Some(addrs) = &group.public_addrs
        {
            hosts = public_addr_hosts(addrs)?;
        }
        if hosts.is_empty()
            && let Some(pinned) = r.pinned_ingress_node_id
            && let Some(node_row) = nodes.get(&pinned)
        {
            hosts = public_addr_hosts(&node_row.public_addrs)?;
        }
        if hosts.is_empty() {
            hosts.push(effective_ip(&r.listen_ip_override));
        }
        let (port_start, port_end) = route_ports(r);
        for host in hosts {
            rows.push(PortTableRow {
                route_id: r.id,
                remark: r.remark.clone(),
                external_ref: r.external_ref.clone(),
                protocol: r.protocol.clone(),
                host,
                port_start,
                port_end,
            });
        }
    }
    Ok(rows)
}

pub(super) async fn export_port_table(
    State(state): State<AppState>,
    Subject(subject): Subject,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let fmt = match query.fmt.as_deref() {
        None | Some("json") => "json",
        Some("csv") => "csv",
        Some(other) => {
            return Err(validation(
                "fmt",
                format!("unsupported export format: {other}"),
            ));
        }
    };
    let scope = query.workspace_id.or(subject.tenant_id);
    authorize_read(&state, &subject, scope).await?;

    let mut route_query = route::Entity::find();
    if let Some(ws) = scope {
        route_query = route_query.filter(route::Column::WorkspaceId.eq(ws));
    }
    let routes = route_query
        .order_by_asc(route::Column::SortOrder)
        .order_by(route::Column::Id, Order::Asc)
        .all(&state.db)
        .await
        .map_err(map_db)?;

    // Batch-load groups and pinned nodes (no N+1), then resolve rows.
    let (groups, nodes) = load_groups_and_nodes(&state.db, &routes).await?;
    let rows = resolve_rows(&routes, &groups, &nodes)?;

    if fmt == "csv" {
        let mut out = String::from("route_id,remark,protocol,host,port_start,port_end\n");
        for row in &rows {
            let _ = writeln!(
                out,
                "{},{},{},{},{},{}",
                csv_escape(&row.route_id.to_string()),
                csv_escape(&row.remark),
                csv_escape(&row.protocol),
                csv_escape(&row.host),
                row.port_start,
                row.port_end,
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"port-table.csv\""),
        );
        Ok((StatusCode::OK, headers, out).into_response())
    } else {
        let body = ExportPortTableResponse {
            total: rows.len() as u64,
            rows,
        };
        Ok(Json(ApiResponse::new(body)).into_response())
    }
}
