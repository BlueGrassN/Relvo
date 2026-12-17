//! Contract compatibility and audience checks for measured, directed edges.
use relvo_proto::{
    Message, SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY,
    diag::{allows_edge, native_scheme, signing_input},
    v1::{
        ControlEnvelope, DiagOperation, DiagThroughputCommand, DiagThroughputPermit,
        DiagThroughputReady, HopSpec, Protocol, RouteLifecycleState, RuleSpec, TargetSpec,
        TunnelAssignment, TunnelRole, control_envelope::Payload,
    },
};

const ENTRY: &str = "00000000-0000-0000-0000-000000000001";
const RELAY: &str = "00000000-0000-0000-0000-000000000002";
const EXIT: &str = "00000000-0000-0000-0000-000000000003";
const RULE: &str = "00000000-0000-0000-0000-000000000004";

fn spec(node: &str) -> RuleSpec {
    let (role, hop_index, prev) = match node {
        ENTRY => (TunnelRole::Ingress, None, None),
        RELAY => (TunnelRole::Relay, Some(0), Some(ENTRY)),
        EXIT => (TunnelRole::Egress, Some(1), Some(RELAY)),
        _ => panic!("bad test node"),
    };
    RuleSpec {
        rule_id: RULE.into(),
        version: 4,
        protocol: Protocol::Tcp as i32,
        lifecycle_state: RouteLifecycleState::Active as i32,
        hops: [RELAY, EXIT]
            .iter()
            .zip(0u32..)
            .map(|(node, hop_index)| HopSpec {
                node_id: (*node).into(),
                hop_index,
                scheme: "tls".into(),
                endpoint: format!("hop{hop_index}.example:443"),
                ..Default::default()
            })
            .collect(),
        tunnel_assignment: Some(TunnelAssignment {
            recipient_node_id: node.into(),
            role: role as i32,
            hop_index,
            predecessor_node_ids: prev.into_iter().map(str::to_owned).collect(),
        }),
        targets: vec![TargetSpec::default()],
        ..Default::default()
    }
}

fn permit() -> DiagThroughputPermit {
    DiagThroughputPermit {
        operation: DiagOperation::Start as i32,
        source_node_id: RELAY.into(),
        target_node_id: EXIT.into(),
        ingress_node_id: RELAY.into(),
        rule_id: RULE.into(),
        rule_version: 4,
        hop_index: 1,
        scheme: "tls".into(),
        endpoint: "hop1.example:443".into(),
        ..Default::default()
    }
}

#[test]
fn adjacent_only_and_no_implicit_grant_or_peer_authority() {
    let mut p = permit();
    let relay = spec(RELAY);
    let exit = spec(EXIT);
    assert!(allows_edge(&relay, &p, RELAY));
    assert!(!allows_edge(&exit, &p, EXIT));
    let signature = signing_input(&p);
    p.operation = DiagOperation::Prepare as i32;
    assert_ne!(signature, signing_input(&p));
    assert!(allows_edge(&exit, &p, EXIT));
    for key in [SIGNED_GRANT_CAPABILITY, SIGNED_PEER_CAPABILITY] {
        let mut forbidden = exit.clone();
        forbidden.pro_extensions.insert(key.into(), vec![1; 32]);
        assert!(!allows_edge(&forbidden, &p, EXIT));
    }
    p.ingress_node_id = ENTRY.into();
    p.source_node_id = ENTRY.into();
    assert!(!allows_edge(&exit, &p, EXIT));
    p.operation = DiagOperation::Start as i32;
    assert!(!allows_edge(&spec(ENTRY), &p, ENTRY));
    p.target_node_id = RELAY.into();
    p.hop_index = 0;
    p.endpoint = "hop0.example:443".into();
    assert!(allows_edge(&spec(ENTRY), &p, ENTRY));
    p.operation = DiagOperation::Prepare as i32;
    assert!(allows_edge(&relay, &p, RELAY));
    p.rule_version += 1;
    assert!(!allows_edge(&relay, &p, RELAY));
}

#[test]
fn rejects_paused_or_ambiguous_routes_and_scheme_confusion() {
    let p = permit();
    let mut relay = spec(RELAY);
    relay.lifecycle_state = RouteLifecycleState::Paused as i32;
    assert!(!allows_edge(&relay, &p, RELAY));
    let mut relay = spec(RELAY);
    relay.hops[1].endpoint.push('x');
    assert!(!allows_edge(&relay, &p, RELAY));
    let mut relay = spec(RELAY);
    relay.targets.push(TargetSpec::default());
    assert!(!allows_edge(&relay, &p, RELAY));
    assert_eq!(native_scheme("wss"), Some("wss"));
    assert!(native_scheme("").is_none());
    assert!(native_scheme("raw").is_none());
    assert!(native_scheme("cdn_wss").is_none());
}

#[test]
fn signed_measurement_wire_tags() {
    for (payload, tag) in [
        (
            Payload::DiagThroughputCommand(DiagThroughputCommand::default()),
            37u8,
        ),
        (
            Payload::DiagThroughputReady(DiagThroughputReady::default()),
            38,
        ),
    ] {
        let envelope = ControlEnvelope {
            payload: Some(payload),
            ..Default::default()
        };
        let wire = envelope.encode_to_vec();
        let key = u16::from(tag) * 8 + 2;
        assert_eq!(
            wire,
            vec![
                u8::try_from(key & 0x7f).unwrap() | 0x80,
                u8::try_from(key >> 7).unwrap(),
                0
            ]
        );
        assert_eq!(ControlEnvelope::decode(&*wire).unwrap(), envelope);
    }
}
