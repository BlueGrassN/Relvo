//! Quota policy / grant service: CRUD, atomic grant
//! actions, and route-admissibility caps resolved from workspace grants.
//!
//! The earliest expiring active grant governs network rights.
//! Zero policy caps mean unlimited. Without any grants the workspace is in
//! per-route mode. Expired or spent grants never imply per-route mode.
//! Shrinking a rule ceiling does not retroactively delete existing rules.
pub mod access;
pub(crate) mod cutoff;
pub mod grant;
pub mod model;
pub mod policy;

use model::uuid_list;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr, EntityTrait,
    QueryFilter, SqliteTransactionMode, TransactionOptions, TransactionTrait,
};
use serde_json::Value;
use uuid::Uuid;

use crate::dto::enums::Protocol;
use crate::entity::{quota_grant, quota_policy};
use crate::error::{ApiError, ErrorCode};
use crate::state::AppState;
use crate::traits::{EventBus, PanelEvent};

/// Effective caps for one workspace, resolved from its active grant.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyCaps {
    pub grant_id: Uuid,
    pub policy_id: Uuid,
    pub max_rules: i32,
    pub zero_rules: bool,
    pub max_ports: i32,
    pub allowed_ingress_group_ids: Vec<Uuid>,
    pub allowed_egress_group_ids: Vec<Uuid>,
    pub allow_direct: bool,
    pub allow_udp: bool,
}

impl PolicyCaps {
    /// Policy denials (whitelist / udp / direct) -> `403 Forbidden`.
    pub fn check_route(
        &self,
        ingress_group_id: Uuid,
        egress_group_ids: &[Uuid],
        protocol: Protocol,
        has_hops: bool,
    ) -> Result<(), ApiError> {
        if !self.allowed_ingress_group_ids.is_empty()
            && !self.allowed_ingress_group_ids.contains(&ingress_group_id)
        {
            return Err(with_params(
                ErrorCode::Forbidden,
                "ingress group not allowed by quota policy",
                [
                    ("group_id".into(), ingress_group_id.to_string()),
                    ("kind".into(), "ingress".into()),
                ],
            ));
        }
        if !self.allowed_egress_group_ids.is_empty() {
            // Fail closed when no egress group is derivable (direct
            // route or nil-node last hop): a restrictive egress
            // whitelist must not be bypassable by omitting hops.
            if egress_group_ids.is_empty() {
                return Err(with_params(
                    ErrorCode::Forbidden,
                    "egress group not allowed by quota policy",
                    [("kind".into(), "egress".into())],
                ));
            }
            let allowed = egress_group_ids
                .iter()
                .any(|g| self.allowed_egress_group_ids.contains(g));
            if !allowed {
                return Err(with_params(
                    ErrorCode::Forbidden,
                    "egress group not allowed by quota policy",
                    [
                        ("group_id".into(), egress_group_ids[0].to_string()),
                        ("kind".into(), "egress".into()),
                    ],
                ));
            }
        }
        if matches!(protocol, Protocol::Udp | Protocol::TcpUdp) && !self.allow_udp {
            return Err(with_params(
                ErrorCode::Forbidden,
                "udp not allowed by quota policy",
                [("kind".into(), "udp".into())],
            ));
        }
        if !has_hops && !self.allow_direct {
            return Err(with_params(
                ErrorCode::Forbidden,
                "direct routes not allowed by quota policy",
                [("kind".into(), "direct".into())],
            ));
        }
        Ok(())
    }

    /// Cap overruns -> `402 QuotaExceeded`. `current_rules` excludes a
    /// creating route but includes an updating one; `resulting_ports` is
    /// the workspace port total after this mutation.
    pub fn check_counts(
        &self,
        current_rules: i64,
        resulting_ports: i64,
        is_create: bool,
    ) -> Result<(), ApiError> {
        if self.zero_rules || self.max_rules > 0 {
            let resulting = if is_create {
                current_rules + 1
            } else {
                current_rules
            };
            if resulting > i64::from(self.max_rules) {
                return Err(quota_exceeded(
                    "max_rules",
                    self.max_rules,
                    current_rules,
                    1,
                ));
            }
        }
        if self.max_ports > 0 && resulting_ports > i64::from(self.max_ports) {
            return Err(quota_exceeded(
                "max_ports",
                self.max_ports,
                resulting_ports,
                0,
            ));
        }
        Ok(())
    }
}

pub(crate) fn with_params(
    code: ErrorCode,
    message: impl Into<String>,
    params: impl IntoIterator<Item = (String, String)>,
) -> ApiError {
    let mut err = ApiError::new(code, message);
    err.params = params.into_iter().collect::<HashMap<_, _>>();
    err
}

pub(crate) fn validation(field: &str, message: impl Into<String>) -> ApiError {
    with_params(
        ErrorCode::ValidationFailed,
        message,
        [(field.to_owned(), field.to_owned())],
    )
}

pub(crate) fn not_found(kind: &str, id: Uuid) -> ApiError {
    with_params(
        ErrorCode::NotFound,
        "resource not found",
        [("kind".into(), kind.into()), ("id".into(), id.to_string())],
    )
}

pub(crate) fn conflict(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Conflict, message)
}

pub(crate) fn quota_exceeded(cap: &str, limit: i32, used: i64, requested: i64) -> ApiError {
    with_params(
        ErrorCode::QuotaExceeded,
        "quota cap exceeded",
        [
            ("cap".into(), cap.into()),
            ("limit".into(), limit.to_string()),
            ("used".into(), used.to_string()),
            ("requested".into(), requested.to_string()),
        ],
    )
}

/// Map a `DbErr` without leaking it: unique violations become `409`,
/// everything else becomes the redacted frozen `500`.
pub(crate) fn map_db(err: DbErr) -> ApiError {
    let text = err.to_string();
    if text.contains("UNIQUE constraint") || text.contains("duplicate") {
        ApiError::new(ErrorCode::Conflict, "duplicate resource")
    } else {
        ApiError::from(err)
    }
}

/// Begin an immediate write transaction (`BEGIN IMMEDIATE`): mutating
/// services read-then-write (port allocation, caps), so the write lock
/// must be taken up-front instead of racing a deferred snapshot into
/// `SQLITE_BUSY_SNAPSHOT`. Competing writers wait on `busy_timeout`.
pub(crate) async fn begin_immediate(
    db: &DatabaseConnection,
) -> Result<DatabaseTransaction, ApiError> {
    db.begin_with_options(TransactionOptions {
        isolation_level: None,
        access_mode: None,
        sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
    })
    .await
    .map_err(map_db)
}

/// Quota service: stateless aside from cloned DB / publish handles.
#[derive(Clone)]
pub struct QuotaService {
    db: sea_orm::DatabaseConnection,
    event_bus: Option<Arc<dyn EventBus>>,
    config_version: Option<Arc<AtomicU64>>,
}

impl QuotaService {
    #[must_use]
    pub fn new(db: sea_orm::DatabaseConnection) -> Self {
        Self {
            db,
            event_bus: None,
            config_version: None,
        }
    }

    #[must_use]
    pub fn from_state(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            event_bus: Some(state.event_bus.clone()),
            config_version: Some(state.config_version.clone()),
        }
    }

    pub fn with_publish_context(
        db: sea_orm::DatabaseConnection,
        event_bus: Arc<dyn EventBus>,
        config_version: Arc<AtomicU64>,
    ) -> Self {
        Self {
            db,
            event_bus: Some(event_bus),
            config_version: Some(config_version),
        }
    }

    /// Publish to the hub's `event_bus` subscription after commit.
    /// Delivery failures are logged without failing the committed mutation.
    /// Increment the shared `config_version` counter once per mutation.
    async fn notify(&self, event_type: &str, actor_id: Option<Uuid>, payload: Value) {
        if let Some(version) = &self.config_version {
            version.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(bus) = &self.event_bus {
            let event = PanelEvent {
                event_id: Uuid::new_v4(),
                event_type: event_type.to_owned(),
                actor_id,
                payload,
                occurred_at_unix: Utc::now().timestamp(),
            };
            if let Err(err) = bus.publish(event).await {
                tracing::warn!(error = %err, event_type, "quota event publish failed");
            }
        }
    }

    /// Resolve cap policy for a workspace on any connection (txn-safe).
    /// `None` = no grants at all = unlimited (see module docs).
    pub async fn resolve_policy<C: ConnectionTrait>(
        conn: &C,
        workspace_id: Uuid,
    ) -> Result<Option<PolicyCaps>, ApiError> {
        Self::policy_for(conn, workspace_id, access::PolicyUse::Admission).await
    }

    pub(crate) async fn policy_for<C: ConnectionTrait>(
        conn: &C,
        workspace_id: Uuid,
        purpose: access::PolicyUse,
    ) -> Result<Option<PolicyCaps>, ApiError> {
        let mut grants = quota_grant::Entity::find()
            .filter(quota_grant::Column::WorkspaceId.eq(workspace_id))
            .find_also_related(quota_policy::Entity)
            .all(conn)
            .await
            .map_err(map_db)?;
        if grants.is_empty() {
            return Ok(None);
        }
        grants.sort_by_key(|(grant, _)| (grant.expires_at.is_none(), grant.expires_at, grant.id));
        let (grant, policy, ceiling) = access::effective(&grants, Utc::now(), purpose)?;
        let max_rules = match ceiling {
            Some(cap) if policy.max_rules > 0 => cap.min(policy.max_rules),
            Some(cap) => cap,
            None => policy.max_rules,
        };
        Ok(Some(PolicyCaps {
            grant_id: grant.id,
            policy_id: policy.id,
            max_rules,
            zero_rules: ceiling == Some(0),
            max_ports: policy.max_ports,
            allowed_ingress_group_ids: uuid_list(
                &policy.allowed_ingress_group_ids,
                "allowed_ingress_group_ids",
                policy.id,
            )?,
            allowed_egress_group_ids: uuid_list(
                &policy.allowed_egress_group_ids,
                "allowed_egress_group_ids",
                policy.id,
            )?,
            allow_direct: policy.allow_direct,
            allow_udp: policy.allow_udp,
        }))
    }
}
