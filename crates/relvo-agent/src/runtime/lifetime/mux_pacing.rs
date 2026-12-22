#![cfg(test)]
use super::{Snapshot, Uuid, force_cutoff, pacing_only};
use relvo_proto::v1::{CutoffMode, RuleSpec, TunnelAssignment};

#[test]
fn unstaged_udp_pacing_requires_the_same_local_assignment_and_authority() {
    use relvo_proto::v1::{
        HopSpec, Protocol, RateLimitSpec, RouteLifecycleState, TargetSpec, TunnelDirection,
        TunnelRole,
    };
    let id = Uuid::from_u128(12);
    let make = |rate| Snapshot {
        cluster_epoch: "one".into(),
        config_version: rate,
        snapshot_hash: [0; 32],
        issued_at_unix: 1,
        rules: [(
            id,
            RuleSpec {
                rule_id: id.to_string(),
                user_id: Uuid::from_u128(13).to_string(),
                listen_port_start: 9010,
                listen_port_end: 9010,
                lifecycle_state: RouteLifecycleState::Active.into(),
                protocol: Protocol::Udp.into(),
                cutoff_mode: CutoffMode::KeepExisting.into(),
                version: rate,
                rate_limit: Some(RateLimitSpec {
                    upload_bytes_per_sec: rate,
                    ..Default::default()
                }),
                tunnel_direction: TunnelDirection::Reverse.into(),
                tunnel_assignment: Some(TunnelAssignment {
                    role: TunnelRole::Ingress.into(),
                    recipient_node_id: Uuid::from_u128(14).to_string(),
                    ..Default::default()
                }),
                targets: vec![TargetSpec {
                    host: "origin.test".into(),
                    port: 8080,
                    ..Default::default()
                }],
                hops: vec![HopSpec {
                    node_id: Uuid::from_u128(15).to_string(),
                    scheme: "tls".into(),
                    endpoint: "listener.test:443".into(),
                    server_name: "listener.test".into(),
                    ..Default::default()
                }],
                pro_extensions: [(relvo_proto::SIGNED_UDP_MUX_CAPABILITY.into(), b"1".to_vec())]
                    .into(),
                ..Default::default()
            },
        )]
        .into(),
        egress: std::collections::BTreeMap::new(),
    };
    let old = make(1);
    let update = make(2);
    assert!(pacing_only(&old, &update, id));
    assert!(!force_cutoff(Some(&old), &update, id, false));
    let rejects = |change: fn(&mut RuleSpec)| {
        let mut changed = make(2);
        change(changed.rules.get_mut(&id).unwrap());
        assert!(force_cutoff(Some(&old), &changed, id, false));
        let mut prior = make(1);
        change(prior.rules.get_mut(&id).unwrap());
        (prior, changed)
    };
    rejects(|r| r.listen_port_start += 1);
    rejects(|r| r.targets[0].port += 1);
    rejects(|r| r.user_id = Uuid::from_u128(16).to_string());
    rejects(|r| r.hops[0].node_id = Uuid::from_u128(17).to_string());
    rejects(|r| r.hops[0].server_name = "different.test".into());
    rejects(|r| {
        r.tunnel_assignment.as_mut().unwrap().recipient_node_id = Uuid::from_u128(18).to_string();
    });
    rejects(|r| r.cutoff_mode = CutoffMode::ForceTerminate.into());
    rejects(|r| r.tunnel_direction = TunnelDirection::Forward.into());
    let (prior, changed) = rejects(|r| r.tunnel_assignment = None);
    assert!(!pacing_only(&prior, &changed, id));
    let (prior, changed) = rejects(|r| r.hops.clear());
    assert!(!pacing_only(&prior, &changed, id));
    let (prior, changed) = rejects(|r| {
        r.pro_extensions
            .insert(relvo_proto::SIGNED_GRANT_CAPABILITY.into(), vec![1]);
    });
    assert!(!pacing_only(&prior, &changed, id));
}
