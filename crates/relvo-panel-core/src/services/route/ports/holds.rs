//! Additional listener reservations. The process registers only the query
//! and decoder. Reads always run on the caller's connection, after placement
//! locks in the write path, so there is no cross-database cache.

use std::{net::IpAddr, sync::OnceLock};

use sea_orm::{ConnectionTrait, DbBackend, QueryResult, Statement};
use uuid::Uuid;

use super::{ExistingRoute, IngressScope};
use crate::{dto::enums::Protocol, error::ApiError, services::quota::map_db};

pub struct ListenerHold {
    pub id: Uuid,
    pub node_id: Uuid,
    pub address: IpAddr,
    pub protocol: Protocol,
    pub first_port: u16,
    pub last_port: u16,
}

pub struct ListenerSource {
    pub select: fn(DbBackend) -> Statement,
    pub decode: fn(&QueryResult) -> Result<Vec<ListenerHold>, ApiError>,
}

static SOURCE: OnceLock<&ListenerSource> = OnceLock::new();

/// Bind once at startup. Reassembling the same server is idempotent.
pub fn install(source: &'static ListenerSource) -> Result<(), ApiError> {
    if std::ptr::eq(*SOURCE.get_or_init(|| source), source) {
        Ok(())
    } else {
        Err(ApiError::internal("listener source already installed"))
    }
}

pub async fn load<C: ConnectionTrait>(conn: &C) -> Result<Vec<ListenerHold>, ApiError> {
    let Some(source) = SOURCE.get() else {
        return Ok(Vec::new());
    };
    let query = (source.select)(conn.get_database_backend());
    let mut holds = Vec::new();
    for row in conn.query_all_raw(query).await.map_err(map_db)? {
        holds.extend((source.decode)(&row)?);
    }
    if holds.iter().any(|h| {
        h.id.is_nil() || h.node_id.is_nil() || h.first_port == 0 || h.first_port > h.last_port
    }) {
        return Err(ApiError::internal("invalid listener reservation"));
    }
    Ok(holds)
}

impl From<ListenerHold> for ExistingRoute {
    fn from(hold: ListenerHold) -> Self {
        // Anonymous reservations cannot opt in to SNI sharing, be edited
        // by route ID, or contribute to a workspace's route usage.
        Self {
            id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            dedicated_node: None,
            hold_id: Some(hold.id),
            scope: IngressScope::Pinned(hold.node_id),
            start: hold.first_port.into(),
            end: hold.last_port.into(),
            protocol: hold.protocol,
            listen_ip: hold.address.to_canonical().to_string(),
            shared_sni: None,
        }
    }
}

// Independent reservations can also consume a workspace slot without a
// local socket. The query runs inside the caller's admission transaction.
pub struct WorkspaceSource {
    pub select: fn(DbBackend, Uuid) -> Statement,
}

static WORKSPACE: OnceLock<&WorkspaceSource> = OnceLock::new();

pub fn install_workspace(source: &'static WorkspaceSource) -> Result<(), ApiError> {
    if std::ptr::eq(*WORKSPACE.get_or_init(|| source), source) {
        Ok(())
    } else {
        Err(ApiError::internal(
            "workspace capacity source already installed",
        ))
    }
}

/// Returns extra (rules, ports) held in this workspace. No provider is
/// required for an ordinary installation.
pub async fn workspace_usage<C: ConnectionTrait>(
    conn: &C,
    id: Uuid,
) -> Result<(i64, i64), ApiError> {
    let Some(source) = WORKSPACE.get() else {
        return Ok((0, 0));
    };
    let row = conn
        .query_one_raw((source.select)(conn.get_database_backend(), id))
        .await
        .map_err(map_db)?
        .ok_or_else(|| ApiError::internal("missing workspace usage"))?;
    let rules: i64 = row.try_get("", "rules").map_err(map_db)?;
    let ports: i64 = row.try_get("", "ports").map_err(map_db)?;
    if rules < 0 || ports < 0 {
        return Err(ApiError::internal("invalid workspace usage"));
    }
    Ok((rules, ports))
}
