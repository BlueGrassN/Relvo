use relvo_proto::v1::{
    HopSpec, NodeOrigin, Protocol, ResumeCheck, RuleSpec, TunnelAssignment, TunnelRole,
};
use relvo_proto::{MAX_TUNNEL_PREDECESSORS, Message, validate_tunnel_assignment as check};

const A: &str = "aabbccdd-0000-4000-8000-000000000001";
const B: &str = "aabbccdd-0000-4000-8000-000000000002";
const C: &str = "aabbccdd-0000-4000-8000-000000000003";
const D: &str = "aabbccdd-0000-4000-8000-000000000004";

fn route(local: &str, role: TunnelRole, index: Option<u32>, prev: &[&str]) -> RuleSpec {
    let mut spec = RuleSpec {
        tunnel_direction: relvo_proto::v1::TunnelDirection::Forward.into(),
        pro_extensions: [(
            relvo_proto::stage::CAPABILITY.into(),
            relvo_proto::stage::Stage {
                plan: [1; 16],
                remaining: match role {
                    TunnelRole::Ingress => 2,
                    TunnelRole::Relay => 1,
                    _ => 0,
                },
            }
            .encode(),
        )]
        .into(),
        protocol: Protocol::Tcp.into(),
        hops: vec![
            HopSpec {
                origin: NodeOrigin::Local.into(),
                node_id: C.into(),
                scheme: "tls".into(),
                ..Default::default()
            },
            HopSpec {
                origin: NodeOrigin::Local.into(),
                node_id: D.into(),
                hop_index: 1,
                scheme: "wss".into(),
                ..Default::default()
            },
        ],
        tunnel_assignment: Some(TunnelAssignment {
            recipient_node_id: local.into(),
            role: role as i32,
            hop_index: index,
            predecessor_node_ids: prev.iter().map(|s| (*s).into()).collect(),
        }),
        ..Default::default()
    };
    match role {
        TunnelRole::Ingress => spec.hops.truncate(1),
        TunnelRole::Egress => {
            spec.hops.remove(0);
            spec.hops[0].hop_index = 0;
        }
        _ => {}
    }
    spec
}

#[test]
fn absent_and_present_zero_are_distinct_on_wire_and_missing_resume_revision_is_invalid() {
    let old = ResumeCheck::decode(&b"\x10\x01"[..]).unwrap();
    assert_eq!(old.config_version, 1);
    assert_eq!(old.protocol_revision, 0);
    assert_eq!(old.encode_to_vec(), b"\x10\x01");
    let old = RuleSpec::decode(&b"\x0a\x01r"[..]).unwrap();
    assert_eq!(old.rule_id, "r");
    assert!(old.tunnel_assignment.is_none());
    assert_eq!(old.encode_to_vec(), b"\x0a\x01r");
    assert!(check(&old, A).is_err());
    let r = route(C, TunnelRole::Relay, Some(0), &[A, B]);
    let got = RuleSpec::decode(r.encode_to_vec().as_slice()).unwrap();
    assert_eq!(got.tunnel_assignment.unwrap().hop_index, Some(0));
}

#[test]
fn fixed_or_grouped_ingress_relay_and_egress_have_disjoint_roles() {
    for ingress in [A, B] {
        assert_eq!(
            check(&route(ingress, TunnelRole::Ingress, None, &[]), ingress),
            Ok(TunnelRole::Ingress)
        );
    }
    assert_eq!(
        check(&route(C, TunnelRole::Relay, Some(0), &[A]), C),
        Ok(TunnelRole::Relay)
    );
    assert_eq!(
        check(&route(C, TunnelRole::Relay, Some(0), &[A, B]), C),
        Ok(TunnelRole::Relay)
    );
    assert_eq!(
        check(&route(D, TunnelRole::Egress, Some(0), &[C]), D),
        Ok(TunnelRole::Egress)
    );
}

#[test]
fn malformed_roles_paths_and_peer_lists_fail_closed() {
    for (local, r) in [
        (B, route(A, TunnelRole::Ingress, None, &[])),
        (C, route(C, TunnelRole::Ingress, None, &[])),
        (A, route(A, TunnelRole::Ingress, Some(0), &[])),
        (A, route(A, TunnelRole::Ingress, None, &[B])),
        (C, route(C, TunnelRole::Relay, Some(0), &[])),
        (C, route(C, TunnelRole::Relay, None, &[A])),
        (C, route(C, TunnelRole::Egress, Some(0), &[A])),
        (D, route(D, TunnelRole::Relay, Some(1), &[C])),
        (C, route(C, TunnelRole::Relay, Some(0), &[A, A])),
        (C, route(C, TunnelRole::Relay, Some(0), &[B, A])),
        (C, route(C, TunnelRole::Relay, Some(0), &[D])),
        (D, route(D, TunnelRole::Egress, Some(1), &[A])),
        (C, route(C, TunnelRole::Unspecified, Some(0), &[A])),
        (
            C,
            route(
                C,
                TunnelRole::Relay,
                Some(0),
                &["00000000-0000-0000-0000-000000000000"],
            ),
        ),
        (
            C,
            route(C, TunnelRole::Relay, Some(0), &[&A.to_uppercase()]),
        ),
    ] {
        assert!(check(&r, local).is_err());
    }
    let valid = route(C, TunnelRole::Relay, Some(0), &[A, B]);
    let mut too_many = valid.clone();
    too_many
        .tunnel_assignment
        .as_mut()
        .unwrap()
        .predecessor_node_ids = (0..=MAX_TUNNEL_PREDECESSORS)
        .map(|n| format!("aabbccdd-0000-4000-8000-000001{n:06x}"))
        .collect();
    assert!(check(&too_many, C).is_err());
    for alter in [
        (|r: &mut RuleSpec| r.hops[1].node_id = C.into()) as fn(&mut RuleSpec),
        |r| r.hops[0].hop_index = 2,
        |r| r.hops[0].scheme = "raw".into(),
        |r| r.hops[0].scheme = "invalid".into(),
        |r| r.hops[0].scheme.clear(),
        |r| r.hops[1].origin = NodeOrigin::Peer as i32,
        |r| r.hops[0].grant_id = Some(A.into()),
        |r| r.hops.clear(),
        |r| r.tunnel_assignment.as_mut().unwrap().role = 999,
    ] {
        let mut r = valid.clone();
        alter(&mut r);
        assert!(check(&r, C).is_err());
    }
}

#[test]
fn signed_role_v1_negotiates_neither_udp_nor_the_udp_half_of_a_dual_rule() {
    for (local, role, index, peers) in [
        (A, TunnelRole::Ingress, None, &[][..]),
        (C, TunnelRole::Relay, Some(0), &[A][..]),
        (D, TunnelRole::Egress, Some(0), &[C][..]),
    ] {
        let mut signed = route(local, role, index, peers);
        assert_eq!(check(&signed, local), Ok(role));
        for protocol in [Protocol::Udp, Protocol::TcpUdp] {
            signed.protocol = protocol.into();
            assert_eq!(
                check(&signed, local),
                Err(relvo_proto::SIGNED_TUNNEL_UDP_UNAVAILABLE)
            );
        }
        for invalid in [i32::from(Protocol::Unspecified), 999] {
            signed.protocol = invalid;
            assert_eq!(check(&signed, local), Err("invalid signed tunnel protocol"));
        }
    }
}

#[test]
fn signed_grant_is_a_separate_one_hop_mtls_capability() {
    use relvo_proto::SIGNED_GRANT_CAPABILITY as KEY;
    for (local, role, index, prev) in [
        (A, TunnelRole::Ingress, None, &[][..]),
        (C, TunnelRole::Egress, Some(0), &[A, B][..]),
    ] {
        let mut spec = route(local, role, index, prev);
        spec.pro_extensions.clear();
        spec.hops[0].node_id = C.into();
        spec.hops[0].grant_id = Some(D.to_string());
        spec.hops[0].proof = Some(vec![1; 64]);
        assert!(check(&spec, local).is_err());
        spec.pro_extensions.insert(KEY.into(), vec![1; 8192]);
        assert_eq!(check(&spec, local), Ok(role));
        spec.hops[0].scheme = "wss".into();
        assert_eq!(check(&spec, local), Ok(role));
        for alter in [
            (|r: &mut RuleSpec| r.hops[0].proof = None) as fn(&mut RuleSpec),
            |r| r.hops[0].proof = Some(vec![1; 63]),
            |r| r.hops[0].proof = Some(vec![1; 65]),
            |r| r.hops[0].grant_id = Some(D.to_uppercase()),
            |r| r.hops[0].grant_id = Some(uuid::Uuid::nil().to_string()),
            |r| r.hops[0].grant_id = None,
            |r| r.hops[0].origin = NodeOrigin::Peer as i32,
            |r| r.hops[0].scheme = "raw".into(),
            |r| r.hops[0].tunnel_credential.push(1),
            |r| r.pro_extensions.get_mut(KEY).unwrap().push(1),
            |r| r.pro_extensions.get_mut(KEY).unwrap().clear(),
            |r| {
                r.hops.push(
                    route(C, TunnelRole::Relay, Some(0), &[A])
                        .hops
                        .pop()
                        .unwrap(),
                );
            },
        ] {
            let mut changed = spec.clone();
            alter(&mut changed);
            assert!(check(&changed, local).is_err());
        }
    }
}

#[test]
fn only_explicit_udp_assignments_can_use_native_sequential_mux() {
    use relvo_proto::SIGNED_UDP_MUX_CAPABILITY;
    for (recipient, role, index, previous) in [
        (A, TunnelRole::Ingress, None, &[][..]),
        (C, TunnelRole::Relay, Some(0), &[A][..]),
        (D, TunnelRole::Egress, Some(0), &[C][..]),
    ] {
        let mut spec = route(recipient, role, index, previous);
        spec.pro_extensions
            .insert(SIGNED_UDP_MUX_CAPABILITY.into(), b"1".to_vec());
        assert!(
            check(&spec, recipient).is_err(),
            "marker cannot expand TCP rights"
        );
        spec.protocol = Protocol::Udp.into();
        assert_eq!(check(&spec, recipient), Ok(role));
        for change in [
            (|s: &mut RuleSpec| s.protocol = Protocol::TcpUdp.into()) as fn(&mut RuleSpec),
            |s| s.hops[0].tunnel_credential = vec![1],
            |s| s.hops[0].grant_id = Some(A.into()),
            |s| s.inbound_proxy_proto = 2,
            |s| s.outbound_proxy_proto = 12,
            |s| {
                s.pro_extensions
                    .insert(SIGNED_UDP_MUX_CAPABILITY.into(), b"2".to_vec());
            },
        ] {
            let mut invalid = spec.clone();
            change(&mut invalid);
            assert!(check(&invalid, recipient).is_err());
        }
    }
}

#[test]
fn native_paths_require_a_signed_local_stage_even_for_one_hop() {
    let mut ingress = route(A, TunnelRole::Ingress, None, &[]);
    let key = relvo_proto::stage::CAPABILITY;
    for remaining in [1, 2, 3, 4, 8, 9, u8::MAX] {
        ingress.pro_extensions.insert(
            key.into(),
            relvo_proto::stage::Stage {
                plan: [1; 16],
                remaining,
            }
            .encode(),
        );
        assert_eq!(check(&ingress, A), Ok(TunnelRole::Ingress));
    }
    let mut complete = ingress.clone();
    complete.hops = route(C, TunnelRole::Relay, Some(0), &[A]).hops;
    assert!(relvo_proto::requires_route_stage(&complete));
    assert!(check(&complete, A).is_err());
    for mut invalid in [
        ingress,
        complete,
        route(C, TunnelRole::Relay, Some(0), &[A]),
        route(D, TunnelRole::Egress, Some(0), &[C]),
    ] {
        let local = invalid
            .tunnel_assignment
            .as_ref()
            .unwrap()
            .recipient_node_id
            .clone();
        invalid.pro_extensions.clear();
        assert!(check(&invalid, &local).is_err());
        invalid.pro_extensions.insert(key.into(), vec![0; 17]);
        assert!(check(&invalid, &local).is_err());
    }
}

#[test]
fn staged_selector_is_scoped_to_a_single_outgoing_edge() {
    let key = "relvo.test-policy.v2";
    assert!(relvo_proto::stage::is_policy(key));
    for other in [
        "relvo.test.v2",
        "relvo.-policy.v2",
        "relvo./-policy.v2",
        "relvo.test-policy.v1",
    ] {
        assert!(!relvo_proto::stage::is_policy(other));
    }
    for (node, role, local, prev) in [
        (A, TunnelRole::Ingress, None, vec![]),
        (C, TunnelRole::Relay, Some(0), vec![A, B]),
        (D, TunnelRole::Egress, Some(0), vec![C]),
    ] {
        let original = route(node, role, local, &prev);
        for index in 0..original.hops.len() {
            let mut spec = original.clone();
            spec.hops[index].pro_extensions.insert(key.into(), vec![1]);
            assert_eq!(
                check(&spec, node).is_ok(),
                role != TunnelRole::Egress && index + 1 == spec.hops.len()
            );
            spec.hops[index]
                .pro_extensions
                .insert("relvo.second-policy.v2".into(), vec![2]);
            assert!(check(&spec, node).is_err());
            spec.hops[index].pro_extensions = [(key.into(), Vec::new())].into();
            assert!(check(&spec, node).is_err());
            spec.hops[index].pro_extensions = [(key.into(), vec![0; 128 * 1024 + 1])].into();
            assert!(check(&spec, node).is_err());
        }
        let mut spec = original;
        spec.pro_extensions.insert(key.into(), vec![1]);
        assert!(check(&spec, node).is_err());
    }
}

#[test]
fn active_proxy_versions_are_transport_specific_and_signed_for_every_hop() {
    use relvo_proto::v1::{OutboundProxyProto as Out, ProxyProtoMode as In};
    for (recipient, role, index, previous) in [
        (A, TunnelRole::Ingress, None, &[][..]),
        (C, TunnelRole::Relay, Some(0), &[A][..]),
        (D, TunnelRole::Egress, Some(0), &[C][..]),
    ] {
        for mode in [Protocol::Tcp, Protocol::Udp] {
            let mut spec = route(recipient, role, index, previous);
            spec.protocol = mode.into();
            if mode == Protocol::Udp {
                spec.pro_extensions
                    .insert(relvo_proto::SIGNED_UDP_MUX_CAPABILITY.into(), b"1".to_vec());
            }
            spec.trusted_proxies = vec!["192.0.2.5/32".into()];
            for inbound in [In::Off, In::Auto, In::V1, In::V2] {
                for outbound in [Out::Off, Out::V1, Out::V2] {
                    spec.inbound_proxy_proto = inbound.into();
                    spec.outbound_proxy_proto = outbound.into();
                    let valid = mode == Protocol::Tcp || (inbound != In::V1 && outbound != Out::V1);
                    assert_eq!(check(&spec, recipient).is_ok(), valid);
                }
            }
            let mut missing_trust = spec.clone();
            missing_trust.trusted_proxies.clear();
            assert!(check(&missing_trust, recipient).is_err());
            for invalid in [2, 3, 4, 10, 11, 12, 13, 14, 255] {
                spec.inbound_proxy_proto = invalid;
                assert!(check(&spec, recipient).is_err());
            }
            spec.inbound_proxy_proto = In::V2.into();
            for invalid in [2, 3, 4, 5, 6, 7, 10, 11, 12, 255] {
                spec.outbound_proxy_proto = invalid;
                assert!(check(&spec, recipient).is_err());
            }
        }
    }
}
