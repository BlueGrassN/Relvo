use relvo_proto::v1::{
    HopSpec, NodeOrigin, PortMapMode, Protocol, RuleSpec, TargetSpec, TunnelAssignment, TunnelRole,
};
use relvo_proto::{SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY, validate_tunnel_assignment};

const IN: &str = "aabbccdd-0000-4000-8000-000000000001";
const OUT: &str = "aabbccdd-0000-4000-8000-000000000002";

fn edge() -> RuleSpec {
    RuleSpec {
        rule_id: "fabbccdd-0000-4000-8000-000000000003".into(),
        protocol: Protocol::Tcp.into(),
        listen_port_start: 3001,
        listen_port_end: 3001,
        port_map_mode: PortMapMode::PortToPort.into(),
        hops: vec![HopSpec {
            node_id: OUT.into(),
            scheme: "tls".into(),
            server_name: "aabbccdd000040008000000000000002.node.relvo.internal".into(),
            endpoint: "192.0.2.20:8443".into(),
            grant_id: Some("bbbbccdd-0000-4000-8000-000000000004".into()),
            proof: Some(vec![8; 64]),
            origin: NodeOrigin::Peer.into(),
            ..Default::default()
        }],
        targets: vec![TargetSpec {
            host: "192.0.2.21".into(),
            port: 443,
            ..Default::default()
        }],
        tunnel_assignment: Some(TunnelAssignment {
            recipient_node_id: IN.into(),
            role: TunnelRole::Ingress.into(),
            ..Default::default()
        }),
        pro_extensions: [
            (SIGNED_GRANT_CAPABILITY.to_owned(), vec![4; 10]),
            (SIGNED_PEER_CAPABILITY.to_owned(), vec![7; 32]),
        ]
        .into(),
        ..Default::default()
    }
}

#[test]
fn peer_link_accepts_only_both_approved_roles() {
    let mut rule = edge();
    assert_eq!(
        validate_tunnel_assignment(&rule, IN),
        Ok(TunnelRole::Ingress)
    );
    assert!(validate_tunnel_assignment(&rule, OUT).is_err());
    rule.tunnel_assignment = Some(TunnelAssignment {
        recipient_node_id: OUT.into(),
        role: TunnelRole::Egress.into(),
        hop_index: Some(0),
        predecessor_node_ids: vec![IN.into()],
    });
    assert_eq!(
        validate_tunnel_assignment(&rule, OUT),
        Ok(TunnelRole::Egress)
    );
    rule.tunnel_assignment
        .as_mut()
        .unwrap()
        .predecessor_node_ids
        .push("babbccdd-0000-4000-8000-000000000005".into());
    assert!(validate_tunnel_assignment(&rule, OUT).is_err());
}

#[test]
fn peer_link_cannot_be_downgraded_to_local_grant_or_mixed_roles() {
    for alter in [
        (|r: &mut RuleSpec| {
            r.pro_extensions.remove(SIGNED_PEER_CAPABILITY);
        }) as fn(&mut RuleSpec),
        |r| {
            r.pro_extensions.remove(SIGNED_GRANT_CAPABILITY);
        },
        |r| {
            r.pro_extensions
                .insert(SIGNED_PEER_CAPABILITY.into(), vec![7; 31]);
        },
        |r| {
            r.hops[0].origin = NodeOrigin::Local.into();
        },
        |r| {
            r.hops[0].scheme = "wss".into();
        },
        |r| {
            r.hops[0].via_endpoint = "192.0.2.22:443".into();
        },
        |r| {
            r.hops[0].proof = None;
        },
        |r| {
            r.protocol = Protocol::Udp.into();
        },
        |r| r.port_map_mode = PortMapMode::Unspecified.into(),
        |r| r.port_map_mode = PortMapMode::Range1To1.into(),
        |r| r.listen_port_end = 0,
        |r| {
            r.listen_port_end = 3002;
        },
        |r| {
            r.targets[0].allow_private_lan = true;
        },
        |r| {
            r.hops.push(r.hops[0].clone());
        },
        |r| {
            r.targets.push(r.targets[0].clone());
        },
    ] {
        let mut rule = edge();
        alter(&mut rule);
        assert!(validate_tunnel_assignment(&rule, IN).is_err());
    }
}
