//! Batched group resolution and per-hop factors for the local ledger.
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

use super::super::{
    hops::{HopPositions, LegGroupMeta, leg_group_factor},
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
    for row in rows {
        // A paired route already names the sole locally billed group.
        // Never project another domain's multiplier into this ledger.
        if crate::services::route::peer::paired(row) {
            continue;
        }
        let hop_ids = HopPositions::for_row(row)?;
        hop_node_ids.extend(hop_ids.ids.iter().filter(|id| **id != Uuid::nil()));
        hop_ids_by_route.insert(row.id, hop_ids);
    }
    let mut leg_memberships_by_node: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    let mut leg_groups: HashMap<Uuid, LegGroupMeta> = HashMap::new();
    if !hop_node_ids.is_empty() {
        let memberships = node_group_member::Entity::find()
            .filter(node_group_member::Column::NodeId.is_in(in_ids(hop_node_ids.iter().copied())))
            .all(db)
            .await
            .map_err(ApiError::from)?;
        let mut leg_group_ids: HashSet<Uuid> = HashSet::new();
        for member in memberships {
            leg_group_ids.insert(member.group_id);
            leg_memberships_by_node
                .entry(member.node_id)
                .or_default()
                .push(member.group_id);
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
    if positions.weighted {
        // Only one of the two exits handles each flow. Resolve exactly
        // one shared group, even under additive multiplier mode. Reject
        // membership edits which would split the billing authority.
        let group = |node: &Uuid| {
            let mut groups = leg_memberships_by_node.get(node)?.iter().filter_map(|id| {
                let g = leg_groups.get(id)?;
                matches!(g.role.as_str(), "egress" | "hybrid").then_some((*id, g.multiplier_bps))
            });
            let first = groups.next()?;
            groups.next().is_none().then_some(first)
        };
        let [a, b] = &positions.ids[..] else {
            return Err(validation("invalid weighted exits".to_owned()));
        };
        if let Some((id, rate)) = group(a)
            && group(b) == Some((id, rate))
        {
            factors_bps.push(i64::from(rate));
            return Ok(factors_bps);
        }
        return Err(validation(format!(
            "route {route_id} requires one common egress group"
        )));
    }
    for (idx, hop_node_id) in positions.ids.iter().enumerate() {
        if *hop_node_id == Uuid::nil() {
            continue;
        }
        let factor = leg_group_factor(
            leg_memberships_by_node,
            leg_groups,
            *hop_node_id,
            positions.exit(idx),
        )
        .ok_or_else(|| {
            validation(format!(
                "route {route_id} hop node {hop_node_id}: no eligible leg group"
            ))
        })?;
        factors_bps.push(factor);
    }
    Ok(factors_bps)
}

#[test]
fn weighted_pair_bills_one_shared_group_and_rejects_ambiguous_groups() {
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
        weighted: true,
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
