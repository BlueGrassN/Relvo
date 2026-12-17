//! Hop extraction from stored `hops_json` and per-leg factor
//! selection for `meta::load_routes`.

use std::collections::HashMap;

use uuid::Uuid;

/// Ordered hop node ids for per-leg factor derivation: stored
/// order (no `hop_index` sort), `Uuid::nil()` placeholders kept,
/// malformed rows fail the batch, mirroring `hops_from_value`
/// and `services/route/helpers.rs::sync_cache`, which derives
/// `is_last` from the unfiltered index.
pub(crate) fn ordered_hop_node_ids(
    value: &serde_json::Value,
) -> Result<Vec<Uuid>, crate::error::ApiError> {
    Ok(crate::services::route::hops_from_value(value)?
        .into_iter()
        .map(|hop| hop.node_id)
        .collect())
}

/// A weighted pair has two possible reporters for the same billing leg.
pub(super) struct HopPositions {
    pub ids: Vec<Uuid>,
    pub weighted: bool,
}

impl HopPositions {
    pub(super) fn for_row(
        row: &crate::entity::route::Model,
    ) -> Result<Self, crate::error::ApiError> {
        let ids = ordered_hop_node_ids(&row.hops_json)?;
        let weighted = ids.len() == 2
            && row.hops_json.as_array().is_some_and(|list| {
                list.iter()
                    .all(|hop| hop["scheme"] == crate::services::route::weighted::SCHEME)
            });
        Ok(Self { ids, weighted })
    }

    pub(super) fn exit(&self, index: usize) -> bool {
        self.weighted || index + 1 == self.ids.len()
    }
}

/// Raw leg-group row for factor derivation: only `role` and
/// `multiplier_bps` are consumed (the group id is the map key) —
/// the same fields `sync_cache` reads — so hop-group
/// `multiplier_mode`/`billing_direction` parse failures cannot
/// diverge flush from cache. Only the ingress group is fully
/// validated (`meta::load_groups`).
pub(crate) struct LegGroupMeta {
    pub role: String,
    pub multiplier_bps: i32,
}

/// Eligible leg factor for one hop node, mirroring `sync_cache`
/// exactly: among the node's groups, the smallest group id whose
/// role is eligible (`egress|hybrid` for the last hop,
/// `relay|egress|hybrid` earlier); `None` = missing leg.
pub(crate) fn leg_group_factor(
    memberships_by_node: &HashMap<Uuid, Vec<Uuid>>,
    leg_groups: &HashMap<Uuid, LegGroupMeta>,
    hop_node_id: Uuid,
    is_last: bool,
) -> Option<i64> {
    memberships_by_node.get(&hop_node_id).and_then(|group_ids| {
        group_ids
            .iter()
            .filter_map(|gid| leg_groups.get(gid).map(|g| (gid, g)))
            .filter(|(_, g)| {
                if is_last {
                    matches!(g.role.as_str(), "egress" | "hybrid")
                } else {
                    matches!(g.role.as_str(), "relay" | "egress" | "hybrid")
                }
            })
            .min_by_key(|(gid, _)| *gid)
            .map(|(_, g)| i64::from(g.multiplier_bps))
    })
}

/// Resolve a peer route's local reporting role even after suspension,
/// when legitimate final WAL batches may still arrive.
pub(super) fn peer_leg(
    row: &crate::entity::route::Model,
) -> Result<Option<(Uuid, &'static str)>, crate::error::ApiError> {
    if !crate::services::route::peer::paired(row) {
        return Ok(None);
    }
    let invalid = || super::types::validation("invalid local reporting leg".to_owned());
    let entry = row
        .metadata
        .as_ref()
        .and_then(|m| m["ingress"].as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(invalid)?;
    let [exit] = ordered_hop_node_ids(&row.hops_json)?
        .as_slice()
        .try_into()
        .map_err(|_| invalid())?;
    if entry.is_nil() || exit == Uuid::nil() || entry == exit {
        return Err(invalid());
    }
    match row.pinned_ingress_node_id {
        Some(node) if node == entry => Ok(Some((entry, "ingress"))),
        None => Ok(Some((exit, "egress"))),
        Some(_) => Err(invalid()),
    }
}
