//! Endpoint derivation helpers: egress endpoint for
//! `switch_egress`, and the derived ingress group for a pinned-only
//! `switch_ingress` (same membership query/order as
//! `validate::resolve_ingress`: memberships in DB order, then their
//! groups in DB order, first `ingress|hybrid` wins).

use sea_orm::{ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::dto::{
    enums::TunnelDirection,
    ops::{BatchOpKind, BatchOpsRequest},
    route::HopDto,
};
use crate::entity::{node, node_group, node_group_member};
use crate::error::{ApiError, ErrorCode};
use crate::services::{
    quota::{map_db, not_found, validation, with_params},
    route::{
        endpoint::tls_address, extension::RouteInventory, model::RouteInput,
        registered_wss_endpoint,
    },
};
use crate::state::AssignedStreams;

/// First ingress/hybrid group the pinned node belongs to, resolved
/// once in the handler and passed to both validation and apply.
pub(super) async fn resolve_derived_group(
    db: &DatabaseConnection,
    pinned_node_id: Uuid,
) -> Option<Uuid> {
    let members = node_group_member::Entity::find()
        .filter(node_group_member::Column::NodeId.eq(pinned_node_id))
        .all(db)
        .await
        .ok()?;
    if members.is_empty() {
        return None;
    }
    let ids: Vec<Uuid> = members.iter().map(|m| m.group_id).collect();
    let groups = node_group::Entity::find()
        .filter(node_group::Column::Id.is_in(ids))
        .all(db)
        .await
        .ok()?;
    groups
        .iter()
        .find(|g| matches!(g.role.as_str(), "ingress" | "hybrid"))
        .map(|g| g.id)
}

pub(super) fn switch_error(reason: &str, message: &'static str) -> ApiError {
    with_params(
        ErrorCode::ValidationFailed,
        message,
        [("reason_code".into(), reason.to_owned())],
    )
}

/// One target per transaction. Each forward rule resolves its own transport.
pub(super) struct Egress {
    target: Target,
    streams: AssignedStreams,
}

enum Target {
    Placement(Uuid),
    Fixed {
        id: Uuid,
        tunnel: serde_json::Value,
        wss: Option<String>,
        allow_private: bool,
    },
}

impl Egress {
    pub(super) async fn load(
        txn: &DatabaseTransaction,
        req: &BatchOpsRequest,
        streams: AssignedStreams,
    ) -> Result<Option<Self>, ApiError> {
        if req.op != BatchOpKind::SwitchEgress {
            return Ok(None);
        }
        let Some(id) = req.params.egress_node_id else {
            let group = req.params.egress_group_id.ok_or_else(|| {
                validation("params.egress_group_id", "expected a group or a node")
            })?;
            return Ok(Some(Self {
                target: Target::Placement(group),
                streams,
            }));
        };
        let (node, allow_private) = if let Some(group_id) = req.params.egress_group_id {
            let invalid = || {
                switch_error(
                    "egress_membership",
                    "select a current member of an exit or hybrid group",
                )
            };
            crate::services::route::extension::lock_groups(txn, [group_id]).await?;
            let (group, members) = txn.group(group_id).await?.ok_or_else(invalid)?;
            if !matches!(group.role.as_str(), "egress" | "hybrid") {
                return Err(invalid());
            }
            let (_, node) = members
                .into_iter()
                .find(|(_, n)| n.id == id)
                .ok_or_else(invalid)?;
            (node, group.allow_private_targets)
        } else {
            let node = node::Entity::find_by_id(id)
                .one(txn)
                .await
                .map_err(map_db)?
                .ok_or_else(|| not_found("node", id))?;
            (node, true)
        };
        Ok(Some(Self {
            target: Target::Fixed {
                id,
                wss: registered_wss_endpoint(&node).ok(),
                tunnel: node.tunnel_endpoint,
                allow_private,
            },
            streams,
        }))
    }

    pub(super) fn assign(
        &self,
        input: &RouteInput,
        hop: &mut HopDto,
        explicit: Option<&str>,
    ) -> Result<(), ApiError> {
        let (id, tunnel, wss, allow_private) = match &self.target {
            Target::Placement(group) => {
                let policy = self
                    .streams
                    .policy_for(input)
                    .filter(|_| hop.selection.is_some())
                    .ok_or_else(|| {
                        switch_error("egress_group_unsupported", "select a node for this exit")
                    })?;
                return policy.retarget_group(hop, *group);
            }
            Target::Fixed {
                id,
                tunnel,
                wss,
                allow_private,
            } => (*id, tunnel, wss, *allow_private),
        };
        if hop.selection.is_some() {
            return Err(switch_error(
                "egress_not_fixed",
                "the final hop is resolved by a policy",
            ));
        }
        if !allow_private && input.targets.iter().any(|t| t.allow_private_lan) {
            return Err(switch_error(
                "egress_private",
                "this group does not permit private targets",
            ));
        }
        if input.direction == TunnelDirection::Reverse {
            hop.node_id = id;
            return Ok(());
        }
        if id != hop.node_id && (!hop.pinned_spki_sha256.is_empty() || !hop.via_endpoint.is_empty())
        {
            return Err(switch_error(
                "egress_bound",
                "edit a pinned or dedicated hop individually before switching nodes",
            ));
        }
        let assigned = self.streams.supports(&hop.scheme);
        hop.endpoint = explicit
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| match hop.scheme.as_str() {
                "wss" => wss.as_ref().map(|addr| {
                    // Keep an ordinary WSS upgrade path, including its query.
                    hop.endpoint
                        .split_once('/')
                        .map_or_else(|| addr.clone(), |(_, path)| format!("{addr}/{path}"))
                }),
                "cdn_wss" => None,
                _ if assigned => self.streams.listener(tunnel, &hop.scheme),
                _ => tls_address(tunnel),
            })
            .ok_or_else(|| {
                switch_error(
                    "egress_listener_required",
                    "select a matching registered listener or supply an explicit endpoint",
                )
            })?;
        if assigned || id != hop.node_id {
            // Never carry the old node's certificate name to a different
            // exit. normalize() derives it after the node ID is replaced.
            hop.server_name.clear();
        }
        hop.node_id = id;
        Ok(())
    }
}
