//! Shared `RuleSpec` → core route conversions (engine compile, tunnel
//! policy generation, diag route decisions use one conversion).
//! Split from `compile.rs` for line caps; pure validation, no DNS.

use std::collections::HashMap;

use relvo_core::types::HopGrant;
use relvo_core::{ResolvedHop, RouteDecision, TargetEndpoint};
use relvo_proto::v1::{DnsPolicy, HopSpec, RuleSpec, TargetSpec};
use uuid::Uuid;

fn pinned_ok(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Build engine hops from a spec, sorted by `hop_index`. Pure validation:
/// no DNS, no dialing. Shared by engine compile, tunnel policy
/// generation, and diag route decisions (one conversion, three users).
pub fn build_hops(spec: &RuleSpec) -> Result<Vec<ResolvedHop>, String> {
    let mut hops: Vec<&HopSpec> = spec.hops.iter().collect();
    hops.sort_by_key(|hop| hop.hop_index);
    if hops.len() > 3 {
        return Err("route has more than 3 hops".to_owned());
    }
    if hops
        .windows(2)
        .any(|pair| pair[0].hop_index == pair[1].hop_index)
    {
        return Err("duplicate hop_index".to_owned());
    }
    let mut resolved = Vec::with_capacity(hops.len());
    for hop in hops {
        let node_id = if hop.node_id.trim().is_empty() {
            Uuid::nil()
        } else {
            Uuid::parse_str(hop.node_id.trim())
                .map_err(|_| format!("invalid hop node_id {}", hop.node_id))?
        };
        if hop.scheme.is_empty() || hop.scheme.trim() != hop.scheme {
            return Err("invalid hop scheme".to_owned());
        }
        let scheme = hop.scheme.clone();
        if hop.endpoint.trim().is_empty() {
            return Err("hop endpoint is empty".to_owned());
        }
        let pinned = if hop.pinned_spki_sha256.is_empty() {
            None
        } else if pinned_ok(&hop.pinned_spki_sha256) {
            Some(hop.pinned_spki_sha256.clone())
        } else {
            return Err("pinned_spki_sha256 must be 64 lowercase hex".to_owned());
        };
        // Federation grant: `grant_id` and `proof` must be present
        // together (a lone half can never form a valid RV frame
        // grant), proof bounds match the frame limits, and the id
        // must parse as a UUID. A valid pair is forwarded on the
        // hop — the receiving tunnel node verifies it fail-closed.
        let grant = match (&hop.grant_id, &hop.proof) {
            (Some(grant_id), Some(proof)) => {
                if proof.is_empty() || proof.len() > 256 {
                    return Err("hop proof must be 1..=256 bytes when present".to_owned());
                }
                let grant_id = Uuid::parse_str(grant_id.trim())
                    .map_err(|_| "invalid hop grant_id".to_owned())?;
                Some(HopGrant {
                    grant_id,
                    proof: proof.clone(),
                })
            }
            (None, None) => None,
            _ => {
                return Err("hop grant_id and proof must be present together".to_owned());
            }
        };
        if grant.is_some() && hop.hop_index > 0 {
            return Err("hop grant is only allowed on the first hop (hop_index 0)".to_owned());
        }
        resolved.push(ResolvedHop {
            hop_index: hop.hop_index,
            node_id,
            scheme,
            endpoint: hop.endpoint.trim().to_owned(),
            via_endpoint: nonempty(hop.via_endpoint.clone()),
            server_name: nonempty(hop.server_name.clone()),
            pinned_spki_sha256: pinned,
            tunnel_credential: (!hop.tunnel_credential.is_empty())
                .then(|| hop.tunnel_credential.clone().into()),
            grant,
            pro_extensions: hop
                .pro_extensions
                .iter()
                .map(|(key, value)| (key.clone(), value.clone().into()))
                .collect(),
        });
    }
    Ok(resolved)
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

/// Preserve `Unspecified` (core egress falls back to the egress
/// policy default); unknown values are rejected, never downgraded.
pub fn target_endpoint(target: &TargetSpec) -> Result<TargetEndpoint, String> {
    let dns_policy = DnsPolicy::try_from(target.dns_policy)
        .map_err(|_| "unknown dns_policy value".to_owned())?;
    Ok(TargetEndpoint {
        host: target.host.clone(),
        port: u16::try_from(target.port).unwrap_or(0),
        weight: target.weight,
        dns_policy,
        allow_private_lan: target.allow_private_lan,
    })
}

/// Synchronous route decision for diag resolvers (no DNS pre-check; the
/// diag scope validates target syntax itself).
pub fn build_route_decision(spec: &RuleSpec) -> Result<RouteDecision, String> {
    let rule_id = Uuid::parse_str(&spec.rule_id).map_err(|_| "invalid rule_id".to_owned())?;
    let [first] = spec.targets.as_slice() else {
        return Err("a diagnostic route requires exactly one target".to_owned());
    };
    Ok(RouteDecision {
        rule_id,
        hops: build_hops(spec)?,
        target: Some(target_endpoint(first)?),
        pro_extensions: HashMap::new(),
    })
}
