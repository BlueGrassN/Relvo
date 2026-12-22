//! A preview never reserves a port or modifies the workspace. Commit still
//! validates the current placement and quota inside its write transaction.
use std::collections::HashSet;

use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QuerySelect};

use super::PreviewRow;
use crate::{
    dto::RouteCreateRequest,
    entity::{route, workspace},
    error::{ApiError, ApiErrorBody, ErrorCode},
    importer::{ImportContext, ImportItemReport, ImportOutcome, warning},
    services::{
        quota::{QuotaService, map_db},
        route::ports,
    },
    state::AppState,
    traits::{AuthAction, AuthResource, AuthSubject},
};

async fn may_preview_placement(
    state: &AppState,
    subject: &AuthSubject,
    ctx: &ImportContext,
) -> Result<bool, ApiError> {
    for (action, resource, scope) in [
        (
            AuthAction::Create,
            AuthResource::Route,
            Some(ctx.workspace_id),
        ),
        (AuthAction::Read, AuthResource::NodeGroup, None),
        (AuthAction::Read, AuthResource::Node, None),
    ] {
        if let Err(error) = state
            .authorizer
            .authorize(subject, action, resource, scope)
            .await
        {
            return match error.code {
                ErrorCode::Forbidden | ErrorCode::NotFound => Ok(false),
                _ => Err(error),
            };
        }
    }
    Ok(workspace::Entity::find_by_id(ctx.workspace_id)
        .filter(workspace::Column::Status.eq("active"))
        .one(&state.db)
        .await
        .map_err(map_db)?
        .is_some())
}

// Do not expose which permission, policy or directory lookup prevented the
// check. A parsed row can still be submitted for authoritative validation.
fn warn_unchecked(report: &mut ImportItemReport, row: &mut PreviewRow) {
    let issue = warning(
        "placement_unchecked",
        "ingress",
        "Port availability and existing references were not checked for this rule.",
    );
    report.warnings.push(issue.clone());
    row.warnings.push(issue);
}

pub(super) async fn check(
    state: &AppState,
    subject: &AuthSubject,
    ctx: &ImportContext,
    outcome: &mut ImportOutcome,
    rows: &mut [PreviewRow],
) -> Result<(), ApiError> {
    // Any authenticated user can parse a file, even without a usable placement.
    if outcome.items.is_empty() {
        return Ok(());
    }
    let mut selected = outcome
        .report
        .items
        .iter_mut()
        .zip(rows)
        .filter(|(report, _)| report.ok);
    let mut skip_checks = || {
        for (report, row) in selected.by_ref() {
            warn_unchecked(report, row);
        }
        Ok(())
    };
    if (ctx.ingress_group_id.is_none() && ctx.pinned_ingress_node_id.is_none())
        || !may_preview_placement(state, subject, ctx).await?
    {
        return skip_checks();
    }
    let Some(group) =
        ports::preview_group(&state.db, ctx.ingress_group_id, ctx.pinned_ingress_node_id).await?
    else {
        return skip_checks();
    };
    let caps = match QuotaService::resolve_policy(&state.db, ctx.workspace_id).await {
        Ok(caps) => caps,
        Err(error) if matches!(error.code, ErrorCode::QuotaExceeded | ErrorCode::NotFound) => {
            return skip_checks();
        }
        Err(error) => return Err(error),
    };
    // All supported import formats produce direct routes. Check each protocol
    // separately so a permitted TCP row never authorizes a disallowed UDP row.
    let allowed = |item: &RouteCreateRequest| {
        caps.as_ref().is_none_or(|policy| {
            !policy.zero_rules && policy.check_route(group, &[], item.protocol, false).is_ok()
        })
    };
    if !outcome.items.iter().any(allowed) {
        return skip_checks();
    }
    let Some((scope, available)) =
        ports::preview_ports(&state.db, group, ctx.pinned_ingress_node_id).await?
    else {
        return skip_checks();
    };
    let existing = ports::load_listeners(&state.db).await?;
    let refs: HashSet<String> = route::Entity::find()
        .select_only()
        .column(route::Column::ExternalRef)
        .filter(route::Column::WorkspaceId.eq(ctx.workspace_id))
        .filter(route::Column::ExternalRef.is_not_null())
        .into_tuple::<String>()
        .all(&state.db)
        .await
        .map_err(map_db)?
        .into_iter()
        .collect();
    outcome.items.retain(|item| {
        let Some((report, row)) = selected.next() else {
            return false;
        };
        if !allowed(item) {
            warn_unchecked(report, row);
            return true;
        }
        let Some(error) = placement_error(item, &scope, &available, &existing, &refs) else {
            return true;
        };
        report.ok = false;
        report.error = Some(error.clone());
        row.ok = false;
        row.error = Some(error);
        false
    });
    outcome.report.accepted = outcome.items.len();
    outcome.report.rejected = outcome.report.total - outcome.report.accepted;
    Ok(())
}

fn placement_error(
    item: &RouteCreateRequest,
    scope: &ports::IngressScope,
    available: &ports::IngressPorts,
    existing: &[ports::ExistingRoute],
    refs: &HashSet<String>,
) -> Option<ApiErrorBody> {
    let (code, reason, field, message) = if let Some(restriction) =
        available.restriction(item.listen_port_start, item.listen_port_end)
    {
        let reason = match restriction {
            ports::PortRestriction::OutsidePool => "outside_port_pool",
            ports::PortRestriction::Reserved => "reserved_port",
        };
        (
            ErrorCode::ValidationFailed,
            reason,
            "listen_port_start",
            restriction.message(),
        )
    } else if ports::check_conflicts(
        existing,
        None,
        scope,
        &ports::effective_ip(&item.listen_ip_override),
        item.protocol,
        item.listen_port_start,
        item.listen_port_end,
    )
    .is_err()
    {
        (
            ErrorCode::Conflict,
            "listen_conflict",
            "listen",
            "listener already in use at this ingress",
        )
    } else if item
        .external_ref
        .as_ref()
        .is_some_and(|id| refs.contains(id))
    {
        (
            ErrorCode::Conflict,
            "external_ref_conflict",
            "external_ref",
            "reference already exists in this workspace",
        )
    } else {
        return None;
    };
    // The conflicting route may belong to a different workspace.
    Some(ApiErrorBody {
        code,
        message: message.to_owned(),
        params: [
            ("reason_code".into(), reason.into()),
            ("field".into(), field.into()),
        ]
        .into(),
        request_id: uuid::Uuid::new_v4().to_string(),
    })
}
