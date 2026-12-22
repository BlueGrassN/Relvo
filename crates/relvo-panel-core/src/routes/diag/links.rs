//! Recent directional observations, stripped of destination hostnames and errors.
//! Only UUID-to-UUID pairs are network links. Each assembled panel owns its window.
use super::{MATRIX_RETENTION, MatrixRows, authorize_diag};
use crate::dto::ApiResponse;
use crate::entity::node;
use crate::error::ApiError;
use crate::routes::auth::AuthSubjectExtractor;
use crate::services::auth::{AUTH_METHOD_COOKIE, ROLE_SUPER_ADMIN};
use crate::state::AppState;
use axum::{Json, extract::State, http::header, response::IntoResponse};
use sea_orm::{EntityTrait, QuerySelect};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use tokio::time::Instant;
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct LinkWindow(pub(super) MatrixRows);

#[derive(Clone, Copy, Serialize, utoipa::ToSchema)]
pub struct LinkSample {
    pub latency_ms: Option<f64>,
    pub packet_loss_pct: f64,
    pub age_secs: u64,
}

#[derive(Clone, Serialize, utoipa::ToSchema)]
pub struct Link {
    pub samples: usize,
    pub min_ms: f64,
    pub avg_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    /// Oldest to newest observations from this one directed edge.
    pub history: Vec<LinkSample>,
    pub from_node_id: Uuid,
    pub to_node_id: Uuid,
    pub latency_ms: Option<f64>,
    pub packet_loss_pct: f64,
    pub reachable: bool,
    pub age_secs: u64,
}

impl LinkWindow {
    /// The newest valid observation wins, including an unsuccessful one.
    #[must_use]
    pub fn recent(&self) -> Vec<Link> {
        let Ok(rows) = self.0.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut pairs = BTreeMap::new();
        for (at, segment) in rows.iter() {
            let age = now.saturating_duration_since(*at);
            let (Ok(from), Ok(to)) = (
                Uuid::parse_str(&segment.from_node_id),
                Uuid::parse_str(&segment.to_label),
            ) else {
                continue;
            };
            if from.is_nil()
                || to.is_nil()
                || from == to
                || age >= MATRIX_RETENTION
                || !(0.0..=100.0).contains(&segment.packet_loss_pct)
                || !segment.latency_ms.is_finite()
                || segment.latency_ms < 0.0
            {
                continue;
            }
            pairs
                .entry((from, to))
                .or_insert_with(Vec::new)
                .push((*at, segment.clone()));
        }
        drop(rows);
        pairs
            .into_iter()
            .filter_map(|((from, to), series)| {
                let stats = super::matrix_stats_over(&series, MATRIX_RETENTION, now);
                let history: Vec<_> = series
                    .iter()
                    .map(|(at, s)| LinkSample {
                        age_secs: now.saturating_duration_since(*at).as_secs(),
                        latency_ms: s.reachable.then_some(s.latency_ms),
                        packet_loss_pct: if s.reachable {
                            s.packet_loss_pct
                        } else {
                            100.0
                        },
                    })
                    .collect();
                let latest = *history.last()?;
                let loss = history.iter().map(|v| v.packet_loss_pct).sum::<f64>()
                    / f64::from(u32::try_from(history.len()).ok()?);
                Some(Link {
                    from_node_id: from,
                    to_node_id: to,
                    latency_ms: latest.latency_ms,
                    packet_loss_pct: latest.packet_loss_pct,
                    reachable: latest.latency_ms.is_some(),
                    age_secs: latest.age_secs,
                    samples: stats.samples,
                    min_ms: stats.min_ms,
                    avg_ms: stats.avg_ms,
                    max_ms: stats.max_ms,
                    p95_ms: stats.p95_ms,
                    jitter_ms: stats.jitter_ms,
                    loss_pct: loss,
                    history,
                })
            })
            .collect()
    }
}

#[utoipa::path(get, path = "/api/v1/diag/links", responses(
    (status = 200, description = "Most recent observed node pairs within one hour", body = ApiResponse<Vec<Link>>),
    (status = 403, description = "Site operator session and diagnostics scope required")
))]
pub async fn read(
    State(state): State<AppState>,
    AuthSubjectExtractor(subject): AuthSubjectExtractor,
) -> Result<impl IntoResponse, ApiError> {
    if subject.role != ROLE_SUPER_ADMIN || subject.auth_method != AUTH_METHOD_COOKIE {
        return Err(ApiError::forbidden("Operator session required"));
    }
    authorize_diag(&state, &subject).await?;
    let mut links = state.diag_links.recent();
    if !links.is_empty() {
        let current: HashSet<_> = node::Entity::find()
            .select_only()
            .column(node::Column::Id)
            .into_tuple::<Uuid>()
            .all(&state.db)
            .await?
            .into_iter()
            .collect();
        links
            .retain(|row| current.contains(&row.from_node_id) && current.contains(&row.to_node_id));
    }
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(ApiResponse::new(links)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::diag::DiagSegmentResult;
    use std::time::Duration;

    #[test]
    fn latest_directional_links_are_isolated_bounded_and_omit_private_targets() {
        let state = LinkWindow::default();
        let from = Uuid::new_v4();
        let to = Uuid::new_v4();
        let observation = |from: Uuid, target: String, reachable: bool| DiagSegmentResult {
            from_node_id: from.to_string(),
            to_label: target,
            reachable,
            latency_ms: 10.5,
            packet_loss_pct: if reachable { 2.0 } else { 100.0 },
            error_message: "private diagnostic context".into(),
            ..Default::default()
        };
        let now = Instant::now();
        {
            let mut rows = state.0.lock().expect("window");
            rows.push_back((
                now - MATRIX_RETENTION - Duration::from_secs(1),
                observation(to, Uuid::new_v4().to_string(), true),
            ));
            rows.push_back((now, observation(from, to.to_string(), true)));
            rows.push_back((now, observation(from, to.to_string(), false)));
            rows.push_back((now, observation(to, from.to_string(), true)));
            rows.push_back((now, observation(from, "private.example:443".into(), true)));
            rows.push_back((now, observation(to, to.to_string(), true)));
        }
        let links = state.clone().recent();
        assert_eq!(links.len(), 2);
        let forward = links
            .iter()
            .find(|link| link.from_node_id == from)
            .expect("forward");
        assert!(forward.latency_ms.is_none());
        assert!(!forward.reachable);
        assert_eq!(forward.samples, 2);
        assert_eq!(forward.history[0].latency_ms, Some(10.5));
        assert!(forward.history[1].latency_ms.is_none());
        assert_eq!(
            (
                forward.min_ms,
                forward.avg_ms,
                forward.max_ms,
                forward.p95_ms
            ),
            (10.5, 10.5, 10.5, 10.5)
        );
        assert_eq!(forward.loss_pct, 51.0);
        assert!(
            links
                .iter()
                .any(|link| link.from_node_id == to && link.latency_ms == Some(10.5))
        );
        assert!(
            !serde_json::to_string(&links)
                .expect("json")
                .contains("private")
        );
        assert!(LinkWindow::default().recent().is_empty());
    }
}
