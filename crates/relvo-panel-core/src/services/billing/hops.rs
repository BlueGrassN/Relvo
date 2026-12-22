//! Hop extraction from stored `hops_json` and per-leg factor
//! selection for `meta::load_routes`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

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

pub(super) struct GroupBinding {
    pub id: Uuid,
    pub members: Arc<BTreeSet<Uuid>>,
}

/// A chargeable leg may be served by several reporting nodes. Group members
/// share a single factor, irrespective of the number of nodes reporting.
pub(super) struct HopPositions {
    pub ids: Vec<Uuid>,
    pub groups: BTreeMap<usize, GroupBinding>,
    pub shared_egress_group: Option<Uuid>,
}

impl HopPositions {
    pub(super) fn for_row(
        row: &crate::entity::route::Model,
    ) -> Result<Self, crate::error::ApiError> {
        let hops = crate::services::route::hops_from_value(&row.hops_json)?;
        let mut groups = BTreeMap::new();
        for (index, hop) in hops.iter().enumerate() {
            if hop.selection.is_some() {
                let id = hop
                    .group_id()
                    .ok_or_else(|| super::types::validation("missing reporting group"))?;
                if row.guard_policy_json.shared_egress_group.is_some() {
                    return Err(super::types::validation("invalid reporting group"));
                }
                groups.insert(
                    index,
                    GroupBinding {
                        id,
                        members: Arc::default(),
                    },
                );
            }
        }
        Ok(Self {
            ids: hops.into_iter().map(|hop| hop.node_id).collect(),
            groups,
            shared_egress_group: row.guard_policy_json.shared_egress_group,
        })
    }

    pub(super) fn role(&self, index: usize) -> &'static str {
        if self.exit(index) { "egress" } else { "relay" }
    }

    /// A stored default endpoint may have left the group. It has no special
    /// reporting authority once a binding is present.
    pub(super) fn reporter(&self, node: Uuid, role: &str) -> Option<usize> {
        self.ids.iter().enumerate().position(|(i, default)| {
            (self.role(i) == role || role == "diag")
                && self
                    .groups
                    .get(&i)
                    .map_or(*default == node, |g| g.members.contains(&node))
        })
    }

    pub(super) fn group_at(&self, index: usize) -> Option<Uuid> {
        self.groups
            .get(&index)
            .map(|g| g.id)
            .or(self.shared_egress_group)
    }

    pub(super) fn edges(&self) -> BTreeMap<(Uuid, &'static str), Option<Uuid>> {
        let mut result = BTreeMap::new();
        for (index, default) in self.ids.iter().enumerate() {
            let role = self.role(index);
            if let Some(group) = self.groups.get(&index) {
                for node in group.members.iter() {
                    result.insert((*node, role), Some(group.id));
                }
            } else if !default.is_nil() {
                result.insert((*default, role), self.shared_egress_group);
            }
        }
        result
    }

    pub(super) fn exit(&self, index: usize) -> bool {
        self.shared_egress_group.is_some() || index + 1 == self.ids.len()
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

/// Eligible leg group for one fixed hop node, mirroring `sync_cache`
/// exactly: among the node's groups, the smallest group id whose
/// role is eligible (`egress|hybrid` for the last hop,
/// `relay|egress|hybrid` earlier); `None` = missing leg.
pub(super) fn fixed_leg_group(
    memberships_by_node: &HashMap<Uuid, Vec<Uuid>>,
    leg_groups: &HashMap<Uuid, LegGroupMeta>,
    hop_node_id: Uuid,
    is_last: bool,
) -> Option<Uuid> {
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
            .map(|(id, _)| *id)
    })
}

/// Retain exactly the reporting edges that belong to this installation,
/// including after withdrawal while final batches may still arrive.
pub(super) type LocalReporters = Vec<(Uuid, &'static str)>;
pub(super) fn peer_leg(
    row: &crate::entity::route::Model,
) -> Result<Option<LocalReporters>, crate::error::ApiError> {
    if !crate::services::route::peer::paired(row) {
        return Ok(None);
    }
    let invalid = || super::types::validation("invalid local reporting leg".to_owned());
    let local = crate::services::route::peer::reporter(row)?;
    let hops = ordered_hop_node_ids(&row.hops_json)?;
    let Some(&first) = hops.first().filter(|id| !id.is_nil()) else {
        return Err(invalid());
    };
    match (row.pinned_ingress_node_id, hops.as_slice()) {
        (Some(node), [_]) if node == local && local != first => Ok(Some(vec![(local, "ingress")])),
        (None, [_]) if local == first => Ok(Some(vec![(local, "egress")])),
        (None, [_, exit])
            if local == first
                && !exit.is_nil()
                && *exit != local
                && row.hops_json[1]["origin"] == "local" =>
        {
            Ok(Some(vec![(local, "relay"), (*exit, "egress")]))
        }
        _ => Err(invalid()),
    }
}
