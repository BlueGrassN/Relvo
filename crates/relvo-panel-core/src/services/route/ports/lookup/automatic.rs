//! Read all ordinary sockets together with their eligibility in one statement.
//! If any row requires full decoding, discard this projection and use the
//! original inventory. Mixing two result sets could miss a concurrent edit.
use super::{ExistingRoute, RouteInput, disjoint, holds, load_existing, map_db, route, templates};
use crate::{
    error::ApiError,
    services::{
        quota::model::parse_enum,
        route::ports::{IngressScope, group_nodes},
    },
};
use sea_orm::{ConnectionTrait, EntityTrait, FromQueryResult, QuerySelect, sea_query::Expr};
use uuid::Uuid;

#[derive(FromQueryResult)]
struct Socket {
    id: Uuid,
    workspace_id: Uuid,
    ingress_group_id: Uuid,
    pinned_ingress_node_id: Option<Uuid>,
    protocol: String,
    matcher_value: String,
    listen_ip_override: Option<String>,
    verified: i32,
}

pub(super) async fn listeners<C: ConnectionTrait>(
    db: &C,
    input: Option<&RouteInput>,
) -> Result<Vec<ExistingRoute>, ApiError> {
    use route::Column as R;
    // Port zero is outside the valid listener range, so every proved
    // single-port socket qualifies regardless of the eventual allocation.
    let proof = disjoint(
        db.get_database_backend(),
        templates(db, input).await?,
        (0, 0),
        Vec::new(),
    );
    let sockets = route::Entity::find()
        .select_only()
        .columns([
            R::Id,
            R::WorkspaceId,
            R::IngressGroupId,
            R::PinnedIngressNodeId,
            R::Protocol,
            R::MatcherValue,
            R::ListenIpOverride,
        ])
        .expr_as(Expr::case(proof, 1_i32).finally(0_i32), "verified")
        .into_model::<Socket>()
        .all(db)
        .await
        .map_err(map_db)?;
    if sockets.iter().any(|s| s.verified != 1) {
        return load_existing(db).await;
    }
    let groups = if sockets.iter().any(|s| s.pinned_ingress_node_id.is_none()) {
        group_nodes(db).await?
    } else {
        std::collections::HashMap::new()
    };
    let mut rows = Vec::with_capacity(sockets.len());
    for socket in sockets {
        let scope = match socket.pinned_ingress_node_id {
            Some(id) => IngressScope::Pinned(id),
            None => IngressScope::Group {
                id: socket.ingress_group_id,
                nodes: groups
                    .get(&socket.ingress_group_id)
                    .cloned()
                    .unwrap_or_default(),
            },
        };
        let port = socket
            .matcher_value
            .parse::<u16>()
            .map(u32::from)
            .map_err(|_| ApiError::internal("invalid stored listener port"))?;
        rows.push(ExistingRoute::from_socket(
            socket.id,
            socket.workspace_id,
            scope,
            (port, port),
            parse_enum(&socket.protocol, "protocol", socket.id)?,
            &socket.listen_ip_override,
            None,
        ));
    }
    rows.extend(holds::load(db).await?.into_iter().map(ExistingRoute::from));
    Ok(rows)
}
