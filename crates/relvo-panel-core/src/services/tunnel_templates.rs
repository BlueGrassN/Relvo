//! Personal drafts only. No route creation, node mutation or configuration
//! push. Every actual route still goes through normal route admission.

mod inventory;
mod shape;

use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    JoinType, QueryFilter, QuerySelect, RelationTrait, Set, TransactionTrait,
};
use uuid::Uuid;

use super::quota::{begin_immediate, conflict, map_db};
use crate::dto::tunnel_template::{TunnelTemplateCatalog, TunnelTemplateUpdate};
use crate::entity::{tunnel_template, workspace, workspace_member};
use crate::error::ApiError;
use crate::state::AppState;
use crate::traits::{AuthAction, AuthResource, AuthSubject};

pub(crate) const MAX_BYTES: usize = 200_000;

fn denied() -> ApiError {
    ApiError::forbidden("active membership in the current workspace required")
}

async fn authorize(
    state: &AppState,
    subject: &AuthSubject,
    workspace_id: Uuid,
    expected_user: Option<Uuid>,
    write: bool,
) -> Result<(), ApiError> {
    if subject.user_id.is_nil()
        || workspace_id.is_nil()
        || subject.tenant_id != Some(workspace_id)
        || expected_user.is_some_and(|id| id != subject.user_id)
    {
        return Err(denied());
    }
    let auth = state.authorizer.as_ref();
    auth.authorize(
        subject,
        AuthAction::Read,
        AuthResource::Route,
        Some(workspace_id),
    )
    .await?;
    if write {
        auth.authorize(
            subject,
            AuthAction::Create,
            AuthResource::Route,
            Some(workspace_id),
        )
        .await?;
    }
    Ok(())
}

async fn load(
    txn: &DatabaseTransaction,
    workspace_id: Uuid,
    user_id: Uuid,
) -> Result<TunnelTemplateCatalog, ApiError> {
    let key = (workspace_id, user_id);
    let mut member = workspace_member::Entity::find_by_id(key)
        .join(
            JoinType::InnerJoin,
            workspace_member::Relation::Workspace.def(),
        )
        .filter(workspace::Column::Status.eq("active"));
    if txn.get_database_backend() == DbBackend::Postgres {
        member = member.lock_shared();
    }
    member.one(txn).await?.ok_or_else(denied)?;
    let row = tunnel_template::Entity::find_by_id(key).one(txn).await?;
    let Some(row) = row else {
        return Ok(TunnelTemplateCatalog {
            workspace_id,
            user_id,
            revision: Uuid::nil(),
            paths: Vec::new(),
        });
    };
    // Never pass arbitrary stored JSON straight through to another browser.
    let paths: Vec<_> = serde_json::from_value(row.paths).map_err(|err| {
        tracing::error!(workspace = %workspace_id, category = ?err.classify(), "invalid template document");
        ApiError::internal("invalid saved template document")
    })?;
    if row.revision.is_nil() || shape::check(&paths).is_err() {
        return Err(ApiError::internal("invalid saved template document"));
    }
    Ok(TunnelTemplateCatalog {
        workspace_id,
        user_id,
        revision: row.revision,
        paths,
    })
}

pub async fn read(
    state: &AppState,
    subject: &AuthSubject,
    workspace_id: Uuid,
    expected_user: Option<Uuid>,
) -> Result<TunnelTemplateCatalog, ApiError> {
    authorize(state, subject, workspace_id, expected_user, false).await?;
    let txn = state.db.begin().await?;
    let catalog = load(&txn, workspace_id, subject.user_id).await?;
    txn.commit().await?;
    Ok(catalog)
}

pub async fn replace(
    state: &AppState,
    subject: &AuthSubject,
    workspace_id: Uuid,
    update: TunnelTemplateUpdate,
) -> Result<TunnelTemplateCatalog, ApiError> {
    authorize(
        state,
        subject,
        workspace_id,
        Some(update.expected_user_id),
        true,
    )
    .await?;
    shape::check(&update.paths)?;
    // Authorization can access the database. Do not wait on another pooled
    // connection inside an immediate SQLite transaction. A member can still
    // clear their catalog if the node directory becomes unavailable.
    if !update.paths.is_empty() {
        for resource in [AuthResource::Node, AuthResource::NodeGroup] {
            state
                .authorizer
                .authorize(subject, AuthAction::Read, resource, None)
                .await?;
        }
    }
    let txn = begin_immediate(&state.db).await?;
    let previous = load(&txn, workspace_id, subject.user_id).await?;
    if update.revision != previous.revision {
        return Err(conflict("template catalog changed"));
    }
    // Retained stale entries must not prevent removing another stale entry.
    let changed: Vec<_> = update
        .paths
        .iter()
        .filter(|p| !previous.paths.contains(p))
        .collect();
    inventory::check(&txn, &changed, state.assigned_streams).await?;
    let next = TunnelTemplateCatalog {
        revision: Uuid::new_v4(),
        paths: update.paths,
        ..previous
    };
    save(&txn, update.revision, &next).await?;
    txn.commit().await?;
    Ok(next)
}

async fn save(
    txn: &DatabaseTransaction,
    expected: Uuid,
    next: &TunnelTemplateCatalog,
) -> Result<(), ApiError> {
    use tunnel_template::Column as C;
    let paths = serde_json::to_value(&next.paths).map_err(|err| {
        tracing::error!(category = ?err.classify(), "template serialization failed");
        ApiError::internal("template serialization failed")
    })?;
    if expected.is_nil() {
        // The composite primary key arbitrates concurrent first saves.
        tunnel_template::ActiveModel {
            workspace_id: Set(next.workspace_id),
            user_id: Set(next.user_id),
            revision: Set(next.revision),
            paths: Set(paths),
        }
        .insert(txn)
        .await
        .map_err(map_db)?;
    } else {
        // An empty document keeps its new revision, preventing stale writes
        // from resurrecting paths after a clear.
        let result = tunnel_template::Entity::update_many()
            .col_expr(C::Revision, Expr::val(next.revision))
            .col_expr(C::Paths, Expr::val(paths))
            .filter(C::WorkspaceId.eq(next.workspace_id))
            .filter(C::UserId.eq(next.user_id))
            .filter(C::Revision.eq(expected))
            .exec(txn)
            .await?;
        if result.rows_affected != 1 {
            return Err(conflict("template catalog changed"));
        }
    }
    Ok(())
}
