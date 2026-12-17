//! Resolve the two eligible receivers into two independent single-hop views.
//! A withdrawn membership must remove a stale permission, not retain it
//! by aborting the entire new snapshot.
use super::Topology;
use crate::{
    entity::route,
    error::{ApiError, ErrorCode},
    services::route::{model::RouteInput, weighted},
};
use relvo_proto::{Message, v1::TunnelRole};
use sea_orm::DatabaseTransaction;
use uuid::Uuid;

pub(super) async fn project(
    db: &DatabaseTransaction,
    topology: &Topology,
    model: &route::Model,
    input: &mut RouteInput,
    recipient: Uuid,
    enabled: bool,
) -> Result<Option<Vec<u8>>, ApiError> {
    let choice = weighted::authorize(db, input, enabled).await?;
    let invalid = || ApiError::new(ErrorCode::ValidationFailed, "invalid weighted TLS route");
    for hop in &mut input.hops {
        "tls".clone_into(&mut hop.scheme);
        hop.hop_index = 0;
        let role = topology
            .assignment(model, std::slice::from_ref(hop), hop.node_id, false)
            .map_err(|_| invalid())?;
        if role.role != i32::from(TunnelRole::Egress) {
            return Err(invalid());
        }
    }
    let exit = input.hops.iter().position(|h| h.node_id == recipient);
    let hop = input.hops.swap_remove(exit.unwrap_or(0));
    input.hops = vec![hop];
    Ok(exit.is_none().then(|| choice.encode_to_vec()))
}
