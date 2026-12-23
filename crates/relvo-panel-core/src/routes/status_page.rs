//! Public status page: `GET /api/v1/status-page`,
//! unauthenticated, sanitized.
//!
//! Sanitization rules (DTO-enforced, never the authed node DTO):
//! counts by node status / route lifecycle / sync state, plus
//! per-node `name`/`status`/`updated_at` (max sync-row timestamp)
//! only. Node/route/group/workspace ids, listen/public addresses,
//! tunnel endpoints, ports, keys, remarks, and external refs never
//! leave the handler. Unknown stored status strings are reported
//! as `unknown` in per-node entries and counted only in totals.
//!
//! Mounting: this router must be merged by the binary inside the
//! secret-base-path nest (`{secret}/api/v1`), so knowing the secret
//! path is the only gate on top of the rate limit — outside-secret
//! requests hit the binary's disguised 404. It is
//! never mounted at the server root by this module.
//!
//! Rate limiting: two-tier fixed-window limiter (global + per-IP,
//! verified `ConnectInfo` IP, never raw forwarding headers), bounded per-IP map.
//! The data-plane `relvo_core::ratelimit::AtomicTokenBucket` is a
//! byte-paced async bucket (waits rather than rejecting, minimum
//! 256 KiB burst), which cannot express HTTP 429 rejection, so the
//! request limiter is a local bounded token window. No lock is
//! held across an await (std mutex scope is synchronous only).

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Extension;
use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use sea_orm::{ConnectionTrait, DatabaseConnection, Statement};
use uuid::Uuid;

use crate::dto::envelope::ApiResponse;
use crate::dto::ops::{
    NodeStatusCounts, PublicNodeStatus, PublicStatusResponse, RouteStatusCounts, SyncStatusCounts,
};
use crate::error::{ApiError, ErrorCode};
use crate::services::quota::map_db;
use crate::state::AppState;

const MAX_TRACKED_IPS: usize = 10_000;
const DEFAULT_PER_IP_LIMIT: u32 = 60;
const DEFAULT_GLOBAL_LIMIT: u32 = 600;
const DEFAULT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Window {
    start: Instant,
    count: u32,
}

/// Bounded two-tier (global + per-IP) fixed-window request limiter.
#[derive(Debug)]
pub struct StatusRateLimiter {
    per_ip_limit: u32,
    global_limit: u32,
    window: Duration,
    global: Mutex<Window>,
    per_ip: DashMap<IpAddr, Window>,
}

impl Default for StatusRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl StatusRateLimiter {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_PER_IP_LIMIT, DEFAULT_GLOBAL_LIMIT, DEFAULT_WINDOW)
    }

    #[must_use]
    pub(crate) fn with_limits(per_ip_limit: u32, global_limit: u32, window: Duration) -> Self {
        Self {
            per_ip_limit,
            global_limit,
            window,
            global: Mutex::new(Window {
                start: Instant::now(),
                count: 0,
            }),
            per_ip: DashMap::new(),
        }
    }

    fn rate_limited() -> ApiError {
        ApiError::new(ErrorCode::RateLimited, "status page rate limit exceeded")
    }

    /// Admit one request or fail with `429 RATE_LIMITED`. Both tiers
    /// are checked before either counter is incremented.
    pub(crate) fn check(&self, ip: IpAddr) -> Result<(), ApiError> {
        let now = Instant::now();
        let mut global = self
            .global
            .lock()
            .map_err(|_| ApiError::internal("rate limiter unavailable"))?;
        if now.duration_since(global.start) >= self.window {
            global.start = now;
            global.count = 0;
        }
        if global.count >= self.global_limit {
            return Err(Self::rate_limited());
        }
        if let Some(mut entry) = self.per_ip.get_mut(&ip) {
            if now.duration_since(entry.start) >= self.window {
                entry.start = now;
                entry.count = 0;
            }
            if entry.count >= self.per_ip_limit {
                return Err(Self::rate_limited());
            }
            entry.count += 1;
        } else {
            if self.per_ip.len() >= MAX_TRACKED_IPS {
                self.per_ip
                    .retain(|_, w| now.duration_since(w.start) < self.window);
                if self.per_ip.len() >= MAX_TRACKED_IPS {
                    return Err(Self::rate_limited());
                }
            }
            self.per_ip.insert(
                ip,
                Window {
                    start: now,
                    count: 1,
                },
            );
        }
        global.count += 1;
        Ok(())
    }
}

fn client_ip(connect: Option<&Extension<axum::extract::ConnectInfo<SocketAddr>>>) -> IpAddr {
    connect.map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |c| c.0.ip())
}

fn sanitized_status(raw: &str) -> &str {
    match raw {
        "online" | "offline" | "drain" | "paused_quota" => raw,
        _ => "unknown",
    }
}

async fn sync_totals(db: &DatabaseConnection) -> Result<HashMap<String, u64>, ApiError> {
    group_counts(
        db,
        &format!(
            "SELECT {} AS k, COUNT(*) AS c FROM route_node_status \
             WHERE state <> 'withdrawn' GROUP BY 1",
            crate::entity::route_node_status::current_state(),
        ),
    )
    .await
}

async fn group_counts(
    db: &DatabaseConnection,
    sql: &str,
) -> Result<HashMap<String, u64>, ApiError> {
    let rows = db
        .query_all_raw(Statement::from_string(
            db.get_database_backend(),
            sql.to_owned(),
        ))
        .await
        .map_err(map_db)?;
    let mut counts: HashMap<String, u64> = HashMap::new();
    for row in &rows {
        let key: String = row.try_get("", "k").map_err(map_db)?;
        let count: i64 = row.try_get("", "c").map_err(map_db)?;
        counts.insert(key, u64::try_from(count).unwrap_or(0));
    }
    Ok(counts)
}

fn parse_ts(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = raw.parse::<DateTime<Utc>>() {
        return Some(dt);
    }
    chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f")
        .ok()
        .map(|n| n.and_utc())
}

/// A host can suppress public fields or decline publication. This hook
/// receives only the sanitized public DTO. Failure must deny publication.
#[async_trait::async_trait]
pub trait PublicFilter: Send + Sync {
    async fn apply(&self, body: &mut PublicStatusResponse) -> Result<(), ApiError>;
}

async fn status_page_handler(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<StatusRateLimiter>>,
    connect: Option<Extension<axum::extract::ConnectInfo<SocketAddr>>>,
) -> Result<Response, ApiError> {
    limiter.check(client_ip(connect.as_ref()))?;

    // Aggregates only: no whole-table entity loads (route JSON blobs
    // must not materialize on this public endpoint).
    let node_rows = state
        .db
        .query_all_raw(Statement::from_string(
            state.db.get_database_backend(),
            "SELECT id, name, origin, status FROM node".to_owned(),
        ))
        .await
        .map_err(map_db)?;
    let mut node_counts = NodeStatusCounts::default();
    let mut node_list: Vec<PublicNodeStatus> = Vec::with_capacity(node_rows.len());
    let mut updated_by_node: HashMap<Uuid, DateTime<Utc>> = HashMap::new();
    let updated_rows = state
        .db
        .query_all_raw(Statement::from_string(
            state.db.get_database_backend(),
            "SELECT node_id, CAST(MAX(updated_at) AS TEXT) AS max_updated \
             FROM route_node_status WHERE state <> 'withdrawn' GROUP BY node_id"
                .to_owned(),
        ))
        .await
        .map_err(map_db)?;
    for row in &updated_rows {
        let node_id: Uuid = row.try_get("", "node_id").map_err(map_db)?;
        let raw: Option<String> = row.try_get("", "max_updated").map_err(map_db)?;
        if let Some(ts) = raw.as_deref().and_then(parse_ts) {
            updated_by_node.insert(node_id, ts);
        }
    }
    let nodes = crate::services::node::NodeService::from_state(&state);
    for row in &node_rows {
        let id: Uuid = row.try_get("", "id").map_err(map_db)?;
        let name: String = row.try_get("", "name").map_err(map_db)?;
        let origin: String = row.try_get("", "origin").map_err(map_db)?;
        let stored: String = row.try_get("", "status").map_err(map_db)?;
        let status = nodes.observed_status(id, &origin, &stored);
        node_counts.total += 1;
        match status {
            "online" => node_counts.online += 1,
            "offline" => node_counts.offline += 1,
            "drain" => node_counts.drain += 1,
            "paused_quota" => node_counts.paused_quota += 1,
            _ => {}
        }
        node_list.push(PublicNodeStatus {
            name,
            status: sanitized_status(status).to_owned(),
            updated_at: updated_by_node.get(&id).copied(),
        });
    }
    let route_map = group_counts(
        &state.db,
        "SELECT lifecycle_state AS k, COUNT(*) AS c FROM route GROUP BY lifecycle_state",
    )
    .await?;
    let route_counts = RouteStatusCounts {
        total: route_map.values().sum(),
        active: route_map.get("active").copied().unwrap_or(0),
        suspended: route_map.get("suspended").copied().unwrap_or(0),
        expired_suspended: route_map.get("expired_suspended").copied().unwrap_or(0),
        quota_exceeded: route_map.get("quota_exceeded").copied().unwrap_or(0),
        suspended_extension: route_map.get("suspended_extension").copied().unwrap_or(0),
    };
    let sync_map = sync_totals(&state.db).await?;
    let sync_counts = SyncStatusCounts {
        total: sync_map.values().sum(),
        synced: sync_map.get("synced").copied().unwrap_or(0),
        received: sync_map.get("received").copied().unwrap_or(0),
        bound: sync_map.get("bound").copied().unwrap_or(0),
        pending: sync_map.get("pending").copied().unwrap_or(0),
        failed: sync_map.get("failed").copied().unwrap_or(0),
    };
    node_list.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.status.cmp(&b.status)));

    let mut body = PublicStatusResponse {
        generated_at: Utc::now(),
        node_counts,
        route_counts,
        sync_counts,
        nodes: node_list,
    };
    if let Some(filter) = &state.status_filter {
        filter.apply(&mut body).await?;
    }
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if state.status_filter.is_some() {
            "no-store"
        } else {
            "max-age=30"
        }),
    );
    Ok((headers, Json(ApiResponse::new(body))).into_response())
}

pub fn router() -> Router<AppState> {
    router_with_limiter(Arc::new(StatusRateLimiter::new()))
}

pub(crate) fn router_with_limiter(limiter: Arc<StatusRateLimiter>) -> Router<AppState> {
    Router::new()
        .route("/api/v1/status-page", get(status_page_handler))
        .layer(Extension(limiter))
}
