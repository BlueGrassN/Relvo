//! Project an already authorized native path onto its signed recipient.
//! The full path is never inserted into the outbound snapshot. In particular,
//! relays cannot choose between destinations by editing an in-band hop list.
use relvo_proto::canonical::canonical_rule;
use relvo_proto::stage::{CAPABILITY, Stage};
use relvo_proto::v1::{RuleSpec, TunnelRole};
use sha2::{Digest, Sha256};

use crate::services::route::extension::PathStage;
use crate::{error::ApiError, hub::Hub};
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, ExprTrait, QueryFilter, sea_query::Expr,
};
use uuid::Uuid;

/// Receiver readiness covers the authorized route. Pacing a live ingress can
/// change independently, without withdrawing its sockets while receivers ACK.
/// The complete per-node snapshot, including all rates, is still signed.
fn activation_plan(
    spec: &mut RuleSpec,
    epoch: &str,
    ingress: &std::collections::BTreeSet<Uuid>,
) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"relvo/route-stage/v1\0");
    h.update((epoch.len() as u64).to_be_bytes());
    h.update(epoch.as_bytes());
    h.update((ingress.len() as u64).to_be_bytes());
    for node in ingress {
        h.update(node.as_bytes());
    }
    // Only the hot token-bucket settings are independent of receiver
    // admission. Keep max_conns, extensions and every security field intact.
    let pacing = spec.rate_limit.as_mut().map(|rate| {
        let values = (rate.byte_rates(), rate.burst_bytes);
        rate.set_byte_rates(0, 0);
        rate.burst_bytes = 0;
        values
    });
    h.update(canonical_rule(spec));
    if let (Some(rate), Some(((up, down), burst))) = (spec.rate_limit.as_mut(), pacing) {
        rate.set_byte_rates(up, down);
        rate.burst_bytes = burst;
    }
    let mut plan = [0; 16];
    plan.copy_from_slice(&h.finalize()[..16]);
    plan
}

/// Returns the withheld rule ID when any receiver has yet to apply this plan.
pub(super) fn project(
    spec: &mut RuleSpec,
    epoch: &str,
    live: Option<&Hub>,
    ingress: &std::collections::BTreeSet<Uuid>,
    stages: &[PathStage],
) -> Result<Option<Uuid>, &'static str> {
    for (hop, edge) in spec.hops.iter_mut().zip(stages) {
        hop.pro_extensions
            .insert(edge.name.to_owned(), edge.payload.clone());
    }
    Stage::validate_path(spec)?;
    let mut assignment = spec.tunnel_assignment.take().ok_or("missing recipient")?;
    let role = TunnelRole::try_from(assignment.role).map_err(|_| "missing role")?;
    let length = spec.hops.len();
    let start = match role {
        TunnelRole::Ingress => 0,
        TunnelRole::Egress | TunnelRole::Relay => assignment
            .hop_index
            .and_then(|i| usize::try_from(i).ok())
            .ok_or("missing local index")?,
        TunnelRole::Unspecified => return Err("invalid route role"),
    };
    let outgoing = match role {
        TunnelRole::Ingress => length,
        _ => length
            .checked_sub(start + 1)
            .ok_or("invalid receiver index")?,
    };
    let remaining = u8::try_from(outgoing).map_err(|_| "route exceeds wire budget")?;
    // Fingerprint the same pre-projection spec on every node. The local
    // snapshot version is only assigned *after* this projection.
    let plan = activation_plan(spec, epoch, ingress);
    let id = Uuid::parse_str(&spec.rule_id).map_err(|_| "invalid staged rule id")?;
    if role == TunnelRole::Ingress
        && let Some(hub) = live
    {
        for (i, hop) in spec.hops.iter().enumerate() {
            let remaining = u8::try_from(length - i - 1).map_err(|_| "invalid stage distance")?;
            let ready = |node| hub.prepared(node, id, Stage { plan, remaining });
            let any = if let Some(edge) = stages.get(i) {
                edge.members.iter().any(|h| ready(h.node_id))
            } else {
                ready(Uuid::parse_str(&hop.node_id).map_err(|_| "invalid staged node id")?)
            };
            if !any {
                return Ok(Some(id));
            }
        }
    }
    if role != TunnelRole::Ingress {
        assignment.hop_index = Some(0);
        if let Some(edge) = stages.get(start) {
            let member = edge
                .members
                .iter()
                .find(|h| h.node_id.to_string() == assignment.recipient_node_id)
                .ok_or("missing local receiver")?;
            spec.hops[start] = super::rule::hop_proto(member);
        }
    }
    if remaining > 0
        && let Some(hub) = live
    {
        let index = length - outgoing;
        if let Some(edge) = stages.get(index) {
            // Availability changes do not change the route fingerprint.
            // Only receivers that acknowledged this exact plan are usable.
            let next = Stage {
                plan,
                remaining: remaining - 1,
            };
            let raw = (edge.bind_ready)(&edge.payload, &|n| hub.prepared(n, id, next))?;
            spec.hops[index]
                .pro_extensions
                .insert(edge.name.to_owned(), raw);
        }
    }
    spec.tunnel_assignment = Some(assignment);
    spec.hops.drain(..start);
    spec.hops
        .truncate(if role == TunnelRole::Relay { 2 } else { 1 });
    for (i, hop) in spec.hops.iter_mut().enumerate() {
        hop.hop_index = u32::try_from(i).map_err(|_| "invalid local index")?;
    }
    let stage = Stage { plan, remaining };
    spec.pro_extensions
        .insert(CAPABILITY.to_owned(), stage.encode());
    Stage::for_recipient(spec, role)?;
    Ok(None)
}

pub(super) async fn record_waiting(
    db: &DatabaseTransaction,
    node: Uuid,
    ids: &[Uuid],
) -> Result<(), ApiError> {
    use crate::entity::route_node_status::{Column as C, Entity};
    const WAITING: &str = "waiting for downstream route acknowledgements";
    for batch in ids.chunks(256) {
        Entity::update_many()
            .col_expr(C::ActualListenPort, Expr::val(None::<i32>))
            .col_expr(C::State, Expr::val("pending"))
            .col_expr(C::LastError, Expr::val(WAITING))
            .col_expr(C::UpdatedAt, Expr::val(chrono::Utc::now()))
            .filter(C::NodeId.eq(node))
            .filter(C::RouteId.is_in(batch.iter().copied()))
            .filter(C::State.ne("pending").or(C::LastError.ne(WAITING)))
            .exec(db)
            .await?;
    }
    Ok(())
}

/// Project an independently authenticated boundary. A local receiver sees
/// only its own edge and never receives the preceding presentation.
pub(super) fn external(spec: &mut RuleSpec, binding: &crate::hub::seams::ExternalBinding) -> bool {
    if binding.continuation {
        let Some(a) = spec.tunnel_assignment.as_ref() else {
            return false;
        };
        let remaining = match TunnelRole::try_from(a.role) {
            Ok(TunnelRole::Ingress) => 2,
            Ok(TunnelRole::Relay) => 1,
            Ok(TunnelRole::Egress) if spec.hops.len() == 2 => {
                spec.hops.remove(0);
                spec.hops[0].hop_index = 0;
                0
            }
            _ => return false,
        };
        let mut plan = [0; 16];
        plan.copy_from_slice(&binding.commitment[..16]);
        spec.pro_extensions.insert(
            CAPABILITY.to_owned(),
            Stage { plan, remaining }.encode_directional(),
        );
        if remaining == 0 {
            return true;
        }
    }
    spec.pro_extensions.insert(
        relvo_proto::SIGNED_PEER_CAPABILITY.to_owned(),
        binding.commitment.to_vec(),
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_proto::v1::{GuardPolicy, HopSpec, RateLimitSpec, TargetSpec};

    #[test]
    fn preparation_retains_only_live_bucket_changes_and_full_signature_still_changes() {
        let member = Uuid::new_v4();
        let ingress = [member].into();
        let original = RuleSpec {
            rule_id: Uuid::new_v4().to_string(),
            hops: vec![HopSpec {
                node_id: Uuid::new_v4().to_string(),
                ..Default::default()
            }],
            targets: vec![TargetSpec {
                host: "target.test".into(),
                port: 443,
                ..Default::default()
            }],
            rate_limit: Some(RateLimitSpec::default()),
            guard: Some(GuardPolicy::default()),
            ..Default::default()
        };
        let mut next = original.clone();
        let plan = activation_plan(&mut next, "epoch", &ingress);
        let rate = next.rate_limit.as_mut().unwrap();
        rate.set_byte_rates(123, 456);
        rate.burst_bytes = 524_288;
        let signed = canonical_rule(&next);
        assert_ne!(signed, canonical_rule(&original));
        assert_eq!(activation_plan(&mut next, "epoch", &ingress), plan);
        assert_eq!(canonical_rule(&next), signed);
        assert_ne!(activation_plan(&mut next, "other", &ingress), plan);
        assert_ne!(
            activation_plan(&mut next, "epoch", &[Uuid::new_v4()].into()),
            plan
        );
        let reject = |mut changed: RuleSpec| {
            assert_ne!(activation_plan(&mut changed, "epoch", &ingress), plan);
        };
        let mut limit = next.clone();
        limit.rate_limit.as_mut().unwrap().max_conns = 2;
        reject(limit);
        let mut guard = next.clone();
        guard.guard.as_mut().unwrap().block_port_25 = true;
        reject(guard);
        let mut policy = next.clone();
        policy.hops[0]
            .pro_extensions
            .insert("group".into(), vec![0]);
        reject(policy);
        let mut destination = next.clone();
        destination.targets[0].port += 1;
        reject(destination);
        next.hops[0].node_id = Uuid::new_v4().to_string();
        reject(next);
    }
}
