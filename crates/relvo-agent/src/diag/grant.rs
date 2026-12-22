//! Throughput grant issuance from the injected local route snapshot.
//!
//! A grant is an administrator authorization issued locally, per node, from
//! authenticated control-plane state — never derived from frame or request
//! fields beyond the exact-equality check against the snapshot hop. Dial
//! endpoints are likewise built only from snapshot hops; wire-carried
//! `via_endpoint`/`server_name`/`pinned_spki_sha256`/`tunnel_credential`
//! fields are never used and never logged.

use relvo_core::{CoreError, ResolvedHop, RouteDecision, TunnelEndpoint};
use relvo_diag::throughput::ThroughputGrant;
use relvo_proto::v1::DiagThroughputRequest;

fn denied(message: &str) -> CoreError {
    CoreError::PolicyDenied(message.to_owned())
}

/// Dial endpoint built solely from the trusted local route snapshot hop.
/// The hop's credential stays inside the endpoint for the dial; it is never
/// logged and never taken from the throughput request.
pub(crate) fn endpoint_for(hop: &ResolvedHop) -> TunnelEndpoint {
    TunnelEndpoint {
        scheme: hop.scheme.clone(),
        endpoint: hop.endpoint.clone(),
        via_endpoint: hop.via_endpoint.clone(),
        server_name: hop.server_name.clone(),
        pinned_spki_sha256: hop.pinned_spki_sha256.clone(),
        auth_credential: hop.tunnel_credential.clone(),
        pro_extensions: hop.pro_extensions.clone(),
    }
}

/// Issue the one-shot grant for throughput hop `hop_index`, failing closed
/// unless the request exactly matches the injected local snapshot hop at
/// that index (node id, endpoint, scheme). Grant authorization is an
/// administrator decision made here, locally; it is never derived from
/// frame or request fields beyond this equality check.
pub fn issue_throughput_grant<'a>(
    route: &'a RouteDecision,
    req: &'a DiagThroughputRequest,
    ingress: &str,
    hop_index: usize,
) -> Result<ThroughputGrant<'a>, CoreError> {
    let hop = route
        .hops
        .get(hop_index)
        .ok_or_else(|| denied("throughput hop is not in the local route snapshot"))?;
    if req.target_node_id != hop.node_id.to_string()
        || req.endpoint != hop.endpoint
        || req.scheme != hop.scheme
    {
        return Err(denied(
            "throughput request does not match the local route snapshot",
        ));
    }
    ThroughputGrant::new(&req.task_id, route, ingress, hop_index)
}

/// Position of the snapshot hop a throughput request targets, if any hop
/// matches its `target_node_id`/`endpoint`/`scheme` exactly.
pub(crate) fn matching_hop_index(
    route: &RouteDecision,
    req: &DiagThroughputRequest,
) -> Result<usize, CoreError> {
    route
        .hops
        .iter()
        .position(|hop| {
            req.target_node_id == hop.node_id.to_string()
                && req.endpoint == hop.endpoint
                && req.scheme == hop.scheme
        })
        .ok_or_else(|| denied("throughput target is not in the local route snapshot"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use relvo_proto::v1::DnsPolicy;
    use std::collections::HashMap;

    const FROM: &str = "00000000-0000-0000-0000-000000000001";
    const TO: &str = "00000000-0000-0000-0000-000000000002";
    const RULE: &str = "00000000-0000-0000-0000-000000000004";

    fn route() -> RouteDecision {
        RouteDecision {
            rule_id: RULE.parse().unwrap(),
            hops: vec![ResolvedHop {
                hop_index: 0,
                node_id: TO.parse().unwrap(),
                scheme: "fixture".into(),
                endpoint: "enrolled.invalid:443".into(),
                via_endpoint: None,
                server_name: None,
                pinned_spki_sha256: None,
                tunnel_credential: None,
                grant: None,
                pro_extensions: HashMap::new(),
            }],
            target: Some(relvo_core::TargetEndpoint {
                host: "service.invalid".into(),
                port: 8443,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: false,
            }),
            pro_extensions: HashMap::new(),
        }
    }

    fn request() -> DiagThroughputRequest {
        DiagThroughputRequest {
            task_id: "health-check-17".into(),
            target_node_id: TO.into(),
            endpoint: "enrolled.invalid:443".into(),
            scheme: "fixture".into(),
            duration_secs: 2,
            streams: 1,
            // Wire-carried dial/secret fields must never steer issuance.
            via_endpoint: "attacker.invalid:9999".into(),
            server_name: "attacker.invalid".into(),
            pinned_spki_sha256: "0".repeat(64),
            tunnel_credential: vec![0xAA; 8],
            ..Default::default()
        }
    }

    #[test]
    fn grant_issued_only_on_exact_snapshot_match() {
        let route = route();
        assert!(issue_throughput_grant(&route, &request(), FROM, 0).is_ok());
    }

    #[test]
    fn grant_denied_on_every_mismatch() {
        let route = route();
        let mut wrong_node = request();
        wrong_node.target_node_id = FROM.into();
        assert!(issue_throughput_grant(&route, &wrong_node, FROM, 0).is_err());
        let mut wrong_endpoint = request();
        wrong_endpoint.endpoint = "other.invalid:443".into();
        assert!(issue_throughput_grant(&route, &wrong_endpoint, FROM, 0).is_err());
        let mut wrong_scheme = request();
        wrong_scheme.scheme = "raw".into();
        assert!(issue_throughput_grant(&route, &wrong_scheme, FROM, 0).is_err());
        // Hop index outside the snapshot fails closed too.
        assert!(issue_throughput_grant(&route, &request(), FROM, 1).is_err());
        assert!(matching_hop_index(&route, &wrong_node).is_err());
    }
}
