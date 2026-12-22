//! Traffic cutoff follows the first unexpired allocation in billing order.
//! A spent allocation still supplies policy, even when no capacity remains.
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use sea_orm::{ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use crate::entity::{quota_grant, quota_policy, route};
use crate::services::billing::waterfall::{GrantState, sort_waterfall};

use crate::dto::enums::CutoffMode;

pub(crate) fn effective(
    overridden: Option<CutoffMode>,
    inherited: Option<CutoffMode>,
) -> CutoffMode {
    overridden.or(inherited).unwrap_or_default()
}

#[derive(Default)]
pub(crate) struct Workspace {
    policy: Option<CutoffMode>,
    pub(crate) has_capacity: bool,
}

pub(crate) fn mode(overridden: Option<CutoffMode>, workspace: Option<&Workspace>) -> CutoffMode {
    effective(overridden, workspace.and_then(|ws| ws.policy))
}

/// Missing workspace = per-route mode. Record even fully expired workspaces
/// so a refresh before the lifecycle sweep cannot reopen their listeners.
pub(crate) async fn load<C: ConnectionTrait>(
    db: &C,
    workspaces: HashSet<Uuid>,
    now: DateTime<Utc>,
) -> Result<HashMap<Uuid, Workspace>, DbErr> {
    use quota_grant::Column as G;
    let mut result: HashMap<Uuid, Workspace> = HashMap::new();
    for chunk in workspaces.into_iter().collect::<Vec<_>>().chunks(500) {
        let rows = quota_grant::Entity::find()
            .left_join(quota_policy::Entity)
            .select_only()
            .columns([
                G::Id,
                G::WorkspaceId,
                G::PolicyId,
                G::TotalBytes,
                G::UsedBytes,
                G::ResetAt,
                G::ExpiresAt,
            ])
            .column(quota_policy::Column::CutoffMode)
            .filter(G::WorkspaceId.is_in(chunk.iter().copied()))
            .into_tuple::<(
                Uuid,
                Uuid,
                Uuid,
                i64,
                i64,
                Option<DateTime<Utc>>,
                Option<DateTime<Utc>>,
                Option<CutoffMode>,
            )>()
            .all(db)
            .await?;
        let mut grants: HashMap<Uuid, Vec<GrantState>> = HashMap::new();
        let mut modes = HashMap::new();
        for (id, ws, policy_id, total_bytes, used_bytes, reset_at, expires_at, mode) in rows {
            let workspace = result.entry(ws).or_default();
            if expires_at.is_some_and(|exp| exp <= now) {
                continue;
            }
            workspace.has_capacity |= used_bytes < total_bytes;
            grants.entry(ws).or_default().push(GrantState {
                id,
                policy_id,
                total_bytes,
                used_bytes,
                reset_at,
                expires_at,
            });
            if let Some(mode) = mode {
                modes.insert(id, mode);
            }
        }
        for (ws, mut grants) in grants {
            sort_waterfall(&mut grants);
            if let Some(first) = grants.first() {
                result.entry(ws).or_default().policy = modes.remove(&first.id);
            }
        }
    }
    Ok(result)
}

/// Snapshot projection and periodic reconciliation must classify the same
/// active rows, including independent rule and workspace exhaustion.
pub(crate) fn exhausted<'a>(
    routes: impl Iterator<Item = &'a route::Model>,
    cutoffs: &HashMap<Uuid, Workspace>,
) -> Vec<crate::hub::flow::Exhausted> {
    routes
        .filter(|r| r.lifecycle_state == crate::dto::enums::RouteLifecycleState::Active)
        .filter_map(|model| {
            let workspace_exhausted = cutoffs
                .get(&model.workspace_id)
                .is_some_and(|w| !w.has_capacity);
            let rule_exhausted = model
                .traffic_limit_bytes
                .is_some_and(|n| model.traffic_used_bytes >= n);
            (workspace_exhausted || rule_exhausted).then_some(crate::hub::flow::Exhausted {
                workspace: model.workspace_id,
                route: model.id,
                workspace_exhausted,
                rule_exhausted,
            })
        })
        .collect()
}
