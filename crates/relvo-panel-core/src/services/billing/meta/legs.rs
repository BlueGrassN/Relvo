//! Batched group resolution and per-hop factors for the local ledger.
use sea_orm::{ColumnTrait, Condition, ConnectionTrait, EntityTrait, QueryFilter};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use uuid::Uuid;

use super::super::{
    hops::{GroupBinding, HopPositions, LegGroupMeta, fixed_leg_group},
    types::validation,
};
use super::in_ids;
use crate::entity::{node_group, node_group_member, route};
use crate::error::ApiError;

/// Batched per-leg factor inputs for `load_routes` (one `IN`
/// query per table over distinct ids): ordered hop nodes per
/// route (nil placeholders kept), the hop nodes' group
/// memberships, and the raw leg-group rows (see `super::super::hops`).
pub(super) async fn load_leg_inputs<C: ConnectionTrait>(
    db: &C,
    rows: &[route::Model],
) -> Result<
    (
        HashMap<Uuid, HopPositions>,
        HashMap<Uuid, Vec<Uuid>>,
        HashMap<Uuid, LegGroupMeta>,
    ),
    ApiError,
> {
    let mut hop_ids_by_route = HashMap::new();
    let mut hop_node_ids: HashSet<Uuid> = HashSet::new();
    let mut bound = HashMap::new();
    for row in rows {
        // A paired route already names the sole locally billed group.
        // Never project another domain's multiplier into this ledger.
        if crate::services::route::peer::paired(row) {
            continue;
        }
        let hop_ids = HopPositions::for_row(row)?;
        for group in hop_ids.groups.values() {
            bound
                .entry(group.id)
                .or_insert_with(|| group.members.clone());
        }
        hop_node_ids.extend(hop_ids.ids.iter().enumerate().filter_map(|(idx, id)| {
            (!id.is_nil() && !hop_ids.groups.contains_key(&idx)).then_some(*id)
        }));
        hop_ids_by_route.insert(row.id, hop_ids);
    }
    let mut leg_memberships_by_node: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    let mut leg_groups: HashMap<Uuid, LegGroupMeta> = HashMap::new();
    if !hop_node_ids.is_empty() || !bound.is_empty() {
        let memberships = node_group_member::Entity::find()
            .filter(
                Condition::any()
                    .add(
                        node_group_member::Column::NodeId
                            .is_in(in_ids(hop_node_ids.iter().copied())),
                    )
                    .add(node_group_member::Column::GroupId.is_in(in_ids(bound.keys().copied()))),
            )
            .all(db)
            .await
            .map_err(ApiError::from)?;
        let mut leg_group_ids: HashSet<Uuid> = bound.keys().copied().collect();
        for member in memberships {
            if let Some(set) = bound.get_mut(&member.group_id) {
                Arc::make_mut(set).insert(member.node_id);
            }
            leg_group_ids.insert(member.group_id);
            leg_memberships_by_node
                .entry(member.node_id)
                .or_default()
                .push(member.group_id);
        }
        for hops in hop_ids_by_route.values_mut() {
            for group in hops.groups.values_mut() {
                if let Some(nodes) = bound.get(&group.id) {
                    group.members = nodes.clone();
                }
            }
        }
        if !leg_group_ids.is_empty() {
            let leg_rows = node_group::Entity::find()
                .filter(node_group::Column::Id.is_in(in_ids(leg_group_ids.iter().copied())))
                .all(db)
                .await
                .map_err(ApiError::from)?;
            for leg in leg_rows {
                leg_groups.insert(
                    leg.id,
                    LegGroupMeta {
                        role: leg.role,
                        multiplier_bps: leg.multiplier_bps,
                    },
                );
            }
        }
    }
    // Fixed endpoints still participate in the same group reports. Resolve
    // their existing price source but keep the reporter set a singleton.
    for hops in hop_ids_by_route
        .values_mut()
        .filter(|h| h.shared_egress_group.is_none())
    {
        for (idx, node) in hops.ids.iter().copied().enumerate() {
            if node.is_nil() || hops.groups.contains_key(&idx) {
                continue;
            }
            if let Some(id) =
                fixed_leg_group(&leg_memberships_by_node, &leg_groups, node, hops.exit(idx))
            {
                hops.groups.insert(
                    idx,
                    GroupBinding {
                        id,
                        members: Arc::new(std::collections::BTreeSet::from([node])),
                    },
                );
            }
        }
    }
    Ok((hop_ids_by_route, leg_memberships_by_node, leg_groups))
}

/// Per-leg factors for one route, ingress first — same
/// derivation as `route/helpers.rs::sync_cache` (see
/// `super::super::hops`): nil hop nodes skipped, `is_last` from the
/// unfiltered index. A missing leg is a validation error here
/// (the caller maps it to per-route rejection), never a
/// silent fallback factor.
pub(super) fn leg_factors_bps(
    route_id: Uuid,
    ingress_bps: i64,
    positions: Option<&HopPositions>,
    leg_memberships_by_node: &HashMap<Uuid, Vec<Uuid>>,
    leg_groups: &HashMap<Uuid, LegGroupMeta>,
) -> Result<Vec<i64>, ApiError> {
    let mut factors_bps: Vec<i64> = vec![ingress_bps];
    let Some(positions) = positions else {
        return Ok(factors_bps);
    };
    if let Some(group_id) = positions.shared_egress_group {
        // Every reporter must still belong to the authorized billing group.
        // A change of group may not silently reprice an in-flight batch.
        let valid = !positions.ids.is_empty()
            && positions.ids.iter().all(|node| {
                let mut eligible = leg_memberships_by_node
                    .get(node)
                    .into_iter()
                    .flatten()
                    .filter(|id| {
                        leg_groups
                            .get(id)
                            .is_some_and(|g| matches!(g.role.as_str(), "egress" | "hybrid"))
                    });
                eligible.next() == Some(&group_id) && eligible.next().is_none()
            });
        if valid && let Some(group) = leg_groups.get(&group_id) {
            factors_bps.push(i64::from(group.multiplier_bps));
            return Ok(factors_bps);
        }
        return Err(validation(format!(
            "route {route_id} requires one common egress group"
        )));
    }
    for (idx, hop_node_id) in positions.ids.iter().enumerate() {
        if let Some(binding) = positions.groups.get(&idx) {
            let factor = leg_groups
                .get(&binding.id)
                .filter(|group| {
                    matches!(group.role.as_str(), "egress" | "hybrid")
                        || (!positions.exit(idx) && group.role == "relay")
                })
                .ok_or_else(|| {
                    validation(format!(
                        "route {route_id} references an ineligible leg group"
                    ))
                })?;
            factors_bps.push(i64::from(factor.multiplier_bps));
            continue;
        }
        if *hop_node_id == Uuid::nil() {
            continue;
        }
        return Err(validation(format!(
            "route {route_id} hop node {hop_node_id}: no eligible leg group"
        )));
    }
    Ok(factors_bps)
}

#[test]
fn common_group_is_counted_once_and_rejects_ambiguous_memberships() {
    let [route, a, b, exit, other, relay] = std::array::from_fn(|_| Uuid::new_v4());
    let groups = HashMap::from([
        (
            exit,
            LegGroupMeta {
                role: "egress".into(),
                multiplier_bps: 25_000,
            },
        ),
        (
            other,
            LegGroupMeta {
                role: "hybrid".into(),
                multiplier_bps: 25_000,
            },
        ),
        (
            relay,
            LegGroupMeta {
                role: "relay".into(),
                multiplier_bps: 100,
            },
        ),
    ]);
    let pair = HopPositions {
        ids: vec![a, b],
        groups: std::collections::BTreeMap::new(),
        shared_egress_group: Some(exit),
    };
    let factors = |ids| {
        let membership = HashMap::from([(a, vec![relay, exit]), (b, ids)]);
        leg_factors_bps(route, 10_000, Some(&pair), &membership, &groups)
    };
    assert_eq!(factors(vec![exit]).ok(), Some(vec![10_000, 25_000]));
    for invalid in [vec![], vec![relay], vec![other], vec![exit, other]] {
        assert!(factors(invalid).is_err());
    }
}
