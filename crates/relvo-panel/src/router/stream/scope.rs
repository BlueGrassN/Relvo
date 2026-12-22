//! Allow-list the event vocabulary instead of broadcasting arbitrary events.
//! The actor of a route change is not the owner. Look up the current resource
//! by primary key; the only absent resource we can classify is a deletion
//! with a workspace taken by the publishing service from its committed row.
use super::{
    AppState, AuthResource, AuthSubject, DiagViewer, PanelEvent, ROLE_SUPER_ADMIN, SCOPE_DIAG_RUN,
    Uuid, allowed, diag_viewer, site_operator,
};
use relvo_panel_core::entity::{quota_grant, route};
use sea_orm::{EntityTrait, QuerySelect};

pub(super) enum Audience {
    Route(Uuid, Option<Uuid>, bool),
    Grant(Uuid, Option<Uuid>, bool),
    Personal(DiagViewer),
    Operator,
}

impl Audience {
    pub(super) fn parse(e: &PanelEvent) -> Option<Self> {
        let id = |key: &str| {
            e.payload
                .get(key)?
                .as_str()?
                .parse::<Uuid>()
                .ok()
                .filter(|v| !v.is_nil())
        };
        let workspace = || {
            if e.payload.get("workspace_id").is_some() {
                id("workspace_id").map(Some)
            } else {
                Some(None)
            }
        };
        let deleted =
            e.payload.get("action").and_then(serde_json::Value::as_str) == Some("deleted");
        Some(match e.event_type.as_str() {
            "route.rate" => {
                // Only an authenticated node's rule sample with a server-resolved
                // owner is eligible. Recheck the winning tenant before delivery.
                if e.actor_id != Some(id("node_id")?) {
                    return None;
                }
                Self::Route(id("route_id")?, Some(id("workspace_id")?), false)
            }
            "route.changed"
            | "route.status"
            | "route.stage_changed"
            | "route_reactivated"
            | "quota_alert"
            | "quota_exceeded" => Self::Route(
                id("route_id")?,
                workspace()?,
                deleted && e.event_type == "route.changed",
            ),
            "quota.grant_changed" => Self::Grant(id("grant_id")?, workspace()?, deleted),
            "diag.progress" | "reachability.result" => {
                let field = if e.event_type == "diag.progress" {
                    "task_id"
                } else {
                    "probe_id"
                };
                e.payload.get(field)?.as_str().filter(|v| !v.is_empty())?;
                e.actor_id.filter(|node| !node.is_nil())?;
                diag_viewer(e).map_or(Self::Operator, Self::Personal)
            }
            "node.metrics"
            | "node.status_changed"
            | "ringlog.snapshot"
            | "upgrade.status"
            | "node_quota_alert"
            | "node_quota_no_new"
            | "node_quota_fused"
            | "node_quota_restored" => {
                id("node_id")?;
                Self::Operator
            }
            "quota.policy_changed" => {
                id("policy_id")?;
                Self::Operator
            }
            _ => return None,
        })
    }

    pub(super) fn candidate(&self, s: &AuthSubject) -> bool {
        match self {
            Self::Operator => s.role == ROLE_SUPER_ADMIN,
            Self::Personal(viewer) => *viewer == DiagViewer::from(s) || s.role == ROLE_SUPER_ADMIN,
            Self::Route(_, owner, _) | Self::Grant(_, owner, _) => {
                s.role == ROLE_SUPER_ADMIN
                    || s.tenant_id
                        .is_some_and(|active| owner.is_none_or(|owner| owner == active))
            }
        }
    }

    pub(super) async fn permits(&self, app: &AppState, s: &AuthSubject) -> bool {
        let (resource, current, claimed, deleted) = match *self {
            Self::Operator => return site_operator(app, s).await,
            Self::Personal(viewer) => {
                if !s.scopes.iter().any(|scope| scope == SCOPE_DIAG_RUN)
                    || !allowed(app, s, AuthResource::Diag, None).await
                {
                    return false;
                }
                if viewer == DiagViewer::from(s) {
                    return true;
                }
                // Operators can observe diagnostics only in workspaces their
                // installed policy may read. A tenant admin is not a global
                // operator merely because a diagnostic lacks a route id.
                return site_operator(app, s).await
                    && match viewer.workspace_id {
                        Some(owner) => allowed(app, s, AuthResource::Route, Some(owner)).await,
                        None => s.tenant_id.is_none(),
                    };
            }
            Self::Route(id, claimed, deleted) => (
                AuthResource::Route,
                route::Entity::find_by_id(id)
                    .select_only()
                    .column(route::Column::WorkspaceId)
                    .into_tuple::<Uuid>()
                    .one(&app.db)
                    .await,
                claimed,
                deleted,
            ),
            Self::Grant(id, claimed, deleted) => (
                AuthResource::Quota,
                quota_grant::Entity::find_by_id(id)
                    .select_only()
                    .column(quota_grant::Column::WorkspaceId)
                    .into_tuple::<Uuid>()
                    .one(&app.db)
                    .await,
                claimed,
                deleted,
            ),
        };
        let Some(owner) = (match current {
            Ok(Some(owner)) if claimed.is_none_or(|w| w == owner) => Some(owner),
            Ok(None) if deleted => claimed,
            _ => None,
        }) else {
            return false;
        };
        (s.role == ROLE_SUPER_ADMIN || s.tenant_id == Some(owner))
            && allowed(app, s, resource, Some(owner)).await
    }
}
