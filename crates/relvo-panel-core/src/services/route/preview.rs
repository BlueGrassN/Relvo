//! A point-in-time admission check. Share the write path's authorization,
//! revision check, placement and quota checks, then release the transaction
//! before formatting the result. No rule, reservation or event is created.
use super::{
    RouteService, helpers, input_from_create,
    model::RouteInput,
    patch::apply_patch,
    validate::{Source, prepare_listener},
};
use crate::{
    dto::route::{RouteCreateRequest, RoutePreviewResponse, RouteUpdateRequest},
    error::ApiError,
    services::quota::{begin_immediate, map_db},
    traits::{AuthAction, AuthResource, AuthSubject, PolicyAuthorizer},
};
use sea_orm::DatabaseTransaction;
use uuid::Uuid;

impl RouteService {
    pub(super) async fn prepare_create(
        &self,
        txn: &DatabaseTransaction,
        req: &RouteCreateRequest,
    ) -> Result<RouteInput, ApiError> {
        let mut input = input_from_create(req);
        prepare_listener(txn, &mut input, Source::Current, None, &self.capabilities).await?;
        Ok(input)
    }

    pub(crate) async fn preview_create(
        &self,
        auth: &dyn PolicyAuthorizer,
        subject: &AuthSubject,
        req: &RouteCreateRequest,
    ) -> Result<RoutePreviewResponse, ApiError> {
        let txn = self.creation_transaction(auth, subject, req).await?;
        let input = self.prepare_create(&txn, req).await?;
        let affected = helpers::affected_nodes(&txn, &input).await?;
        txn.rollback().await.map_err(map_db)?;
        Ok(self.summary(auth, subject, &input, affected).await)
    }

    pub(crate) async fn preview_update(
        &self,
        auth: &dyn PolicyAuthorizer,
        subject: &AuthSubject,
        id: Uuid,
        req: &RouteUpdateRequest,
    ) -> Result<RoutePreviewResponse, ApiError> {
        let txn = begin_immediate(&self.db).await?;
        let edit = self
            .prepare_edit(
                &txn,
                id,
                req.expected_config_revision.as_deref(),
                async |_, _| Ok(()),
                |input| {
                    apply_patch(input, req);
                    Ok(())
                },
            )
            .await?;
        txn.rollback().await.map_err(map_db)?;
        Ok(self
            .summary(auth, subject, &edit.input, edit.affected)
            .await)
    }

    /// Evaluate a change using the ordinary admission path without ever
    /// constructing a write. Earlier accepted moves in this batch are virtual
    /// listeners so two source groups cannot move onto one conflicting socket.
    pub(crate) async fn preview_batch_edit(
        &self,
        txn: &DatabaseTransaction,
        id: Uuid,
        expected_revision: Option<&str>,
        staged: &mut Vec<super::ports::ExistingRoute>,
        edit: impl FnOnce(&mut RouteInput) -> Result<(), ApiError>,
    ) -> Result<(String, RouteInput, usize), ApiError> {
        use super::ports::{check_route, ingress_scope, listener};
        let prepared = self
            .prepare_edit(txn, id, expected_revision, async |_, _| Ok(()), edit)
            .await?;
        let input = prepared.input;
        let revision = super::view::to_response(&prepared.model)?.config_revision;
        let scope =
            ingress_scope(txn, input.ingress_group_id, input.pinned_ingress_node_id).await?;
        check_route(staged, Some(id), &scope, &input)?;
        staged.push(listener(&prepared.model, scope)?);
        Ok((revision, input, prepared.affected.len()))
    }

    async fn summary(
        &self,
        auth: &dyn PolicyAuthorizer,
        subject: &AuthSubject,
        input: &RouteInput,
        mut affected: Vec<Uuid>,
    ) -> RoutePreviewResponse {
        let see_nodes = subject.role == "super_admin"
            && auth
                .authorize(subject, AuthAction::Read, AuthResource::Node, None)
                .await
                .is_ok();
        affected.sort_unstable();
        let hop_count = if input.shared_egress_group.is_some() {
            1
        } else {
            input.hops.len()
        };
        RoutePreviewResponse {
            hop_count,
            max_hops: self.capabilities.streams.path_limit(),
            affected_node_count: affected.len(),
            affected_node_ids: see_nodes.then_some(affected),
            listen_port_start: input.listen_port_start,
            listen_port_end: input.listen_port_end,
        }
    }
}
