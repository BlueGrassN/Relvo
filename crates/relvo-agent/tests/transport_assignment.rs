#![forbid(unsafe_code)]

use relvo_agent::config::{AgentConfig, ListenerCarrier, register_listener_schemes};
use relvo_agent::snapshot::canonical::{delta_snapshot_hash, full_snapshot_hash};
use relvo_agent::snapshot::verify::{
    SnapshotVerifyError, VerifyOptions, verify_delta, verify_full,
};
use relvo_crypto::ca::node_dns_name;
use relvo_crypto::ed25519::{SigningKey, generate_keypair, sign};
use relvo_proto::v1::{
    FullSnapshot, HopSpec, NodeOrigin, Protocol, RuleDeltaOp, RuleSpec, SignedDeltaBatch,
    TunnelAssignment, TunnelRole, rule_delta_op::Op,
};
use relvo_proto::{SIGNED_TUNNEL_ROLE_CAPABILITY, validate_tunnel_assignment};
use uuid::Uuid;

const INGRESS: Uuid = Uuid::from_u128(1);
const EGRESS: Uuid = Uuid::from_u128(2);

fn rule(scheme: &str) -> RuleSpec {
    RuleSpec {
        protocol: Protocol::Tcp.into(),
        hops: vec![HopSpec {
            node_id: EGRESS.to_string(),
            scheme: scheme.to_owned(),
            origin: NodeOrigin::Local.into(),
            endpoint: "relay.example:8443".into(),
            server_name: node_dns_name(*EGRESS.as_bytes()),
            pro_extensions: [(scheme.to_owned(), b"1".to_vec())].into(),
            ..Default::default()
        }],
        tunnel_assignment: Some(TunnelAssignment {
            recipient_node_id: INGRESS.to_string(),
            role: TunnelRole::Ingress.into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn extension_is_only_one_local_certificate_tcp_hop() {
    for scheme in ["fixture_udp", "fixture_tcp"] {
        let check = |rule: &RuleSpec| validate_tunnel_assignment(rule, &INGRESS.to_string());
        assert_eq!(check(&rule(scheme)), Ok(TunnelRole::Ingress));
        for alter in [
            (|r: &mut RuleSpec| r.hops[0].scheme.clear()) as fn(&mut RuleSpec),
            |r| r.hops[0].scheme = "other".into(),
            |r| r.hops[0].origin = NodeOrigin::Peer.into(),
            |r| r.hops[0].scheme = "raw".into(),
            |r| r.hops[0].scheme = "tls".into(),
            |r| r.hops[0].tunnel_credential = vec![7],
            |r| r.hops[0].via_endpoint = "via.invalid:443".into(),
            |r| r.hops[0].server_name.clear(),
            |r| r.hops[0].pro_extensions.clear(),
            |r| {
                r.hops[0]
                    .pro_extensions
                    .insert("pool_size".into(), b"3".to_vec());
            },
            |r| {
                r.hops.push(HopSpec {
                    hop_index: 1,
                    scheme: "tls".into(),
                    node_id: Uuid::from_u128(3).to_string(),
                    ..Default::default()
                });
            },
            |r| r.protocol = Protocol::TcpUdp.into(),
        ] {
            let mut altered = rule(scheme);
            alter(&mut altered);
            assert!(check(&altered).is_err());
        }
    }
}

fn signed(
    key: &SigningKey,
    spec: RuleSpec,
    required: Vec<String>,
) -> (FullSnapshot, SignedDeltaBatch) {
    let mut full = FullSnapshot {
        cluster_epoch: "epoch".into(),
        config_version: 1,
        issued_at_unix: 100,
        required_extensions: required.clone(),
        rules: vec![spec.clone()],
        ..Default::default()
    };
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch".into(),
        issued_at_unix: 100,
        required_extensions: required,
        ops: vec![RuleDeltaOp {
            op: Some(Op::Rule(spec)),
        }],
        ..Default::default()
    };
    full.snapshot_hash = full_snapshot_hash(&full).to_vec();
    full.panel_signature = sign(key, &full.snapshot_hash).to_vec();
    delta.snapshot_hash = delta_snapshot_hash(&delta).to_vec();
    delta.panel_signature = sign(key, &delta.snapshot_hash).to_vec();
    (full, delta)
}

#[test]
fn both_snapshot_kinds_require_the_assignment_marker_and_exact_registered_capability() {
    let key = generate_keypair().unwrap();
    let public = key.verifying_key();
    for scheme in ["fixture_udp", "fixture_tcp"] {
        let enabled = VerifyOptions {
            known_extensions: [scheme.to_owned()].into(),
            ..Default::default()
        };
        let required = vec![SIGNED_TUNNEL_ROLE_CAPABILITY.to_owned(), scheme.to_owned()];
        let (full, delta) = signed(&key, rule(scheme), required.clone());
        verify_full(&full, &public, &enabled, 100).unwrap();
        verify_delta(&delta, &public, &enabled, 100).unwrap();
        let legacy = VerifyOptions::default();
        for rejected in [
            verify_full(&full, &public, &legacy, 100),
            verify_delta(&delta, &public, &legacy, 100),
        ] {
            assert!(
                matches!(rejected, Err(SnapshotVerifyError::UnknownRequiredExtension(ref key)) if key == scheme)
            );
        }
        let mut no_assignment = rule(scheme);
        no_assignment.tunnel_assignment = None;
        let mut missing = rule(scheme);
        missing.hops[0].pro_extensions.clear();
        let mut wrong_version = rule(scheme);
        wrong_version.hops[0]
            .pro_extensions
            .insert(scheme.to_owned(), b"2".to_vec());
        for (spec, required) in [
            (rule(scheme), vec![SIGNED_TUNNEL_ROLE_CAPABILITY.into()]),
            (rule(scheme), vec![scheme.to_owned()]),
            (no_assignment, required.clone()),
            (missing, required.clone()),
            (wrong_version, required.clone()),
        ] {
            let (full, delta) = signed(&key, spec, required);
            assert!(verify_full(&full, &public, &enabled, 100).is_err());
            assert!(verify_delta(&delta, &public, &enabled, 100).is_err());
        }
    }
}

#[test]
fn signed_ingress_policy_requires_an_explicit_capability() {
    const KEY: &str = "relvo.test-policy.v1";
    let key = generate_keypair().unwrap();
    let public = key.verifying_key();
    let mut spec = rule("tls");
    spec.hops[0].pro_extensions = [(KEY.into(), vec![1, 2, 3])].into();
    let enabled = VerifyOptions {
        known_extensions: [KEY.to_owned()].into(),
        ..Default::default()
    };
    let required = vec![SIGNED_TUNNEL_ROLE_CAPABILITY.into(), KEY.into()];
    let (mut full, mut delta) = signed(&key, spec.clone(), required.clone());
    verify_full(&full, &public, &enabled, 100).unwrap();
    verify_delta(&delta, &public, &enabled, 100).unwrap();
    let legacy = VerifyOptions::default();
    for rejected in [
        verify_full(&full, &public, &legacy, 100),
        verify_delta(&delta, &public, &legacy, 100),
    ] {
        assert!(
            matches!(rejected, Err(SnapshotVerifyError::UnknownRequiredExtension(ref k)) if k == KEY)
        );
    }
    let mut missing = spec.clone();
    missing.tunnel_assignment = None;
    let mut chained = spec.clone();
    chained.hops.push(rule("tls").hops.remove(0));
    for (invalid, extensions) in [
        (spec.clone(), vec![SIGNED_TUNNEL_ROLE_CAPABILITY.into()]),
        (missing, required.clone()),
        (chained, required),
    ] {
        let (full, delta) = signed(&key, invalid, extensions);
        assert!(verify_full(&full, &public, &enabled, 100).is_err());
        assert!(verify_delta(&delta, &public, &enabled, 100).is_err());
    }
    spec.hops[0].pro_extensions.insert(KEY.into(), vec![4]);
    full.rules[0] = spec.clone();
    delta.ops[0].op = Some(Op::Rule(spec));
    assert!(verify_full(&full, &public, &enabled, 100).is_err());
    assert!(verify_delta(&delta, &public, &enabled, 100).is_err());
}

#[test]
fn operator_config_distinguishes_udp_carriers_from_tcp_listeners() {
    let listen =
        |scheme| format!("[[tunnel_listens]]\nscheme='{scheme}'\nlisten_addr='127.0.0.1:8443'\n");
    let config = |first, second| {
        AgentConfig::from_toml_str(&format!(
            "[identity]\nstate_dir='state'\n{}{}",
            listen(first),
            listen(second)
        ))
    };
    assert!(config("fixture_udp", "fixture_tcp").is_err());
    assert!(register_listener_schemes(&[("raw", ListenerCarrier::Tcp)]).is_err());
    register_listener_schemes(&[
        ("fixture_udp", ListenerCarrier::Udp),
        ("fixture_tcp", ListenerCarrier::Tcp),
    ])
    .unwrap();
    assert_eq!(
        config("fixture_udp", "fixture_tcp")
            .unwrap()
            .tunnel_listens
            .len(),
        2
    );
    for (first, second) in [
        ("fixture_udp", "fixture_udp"),
        ("tls", "fixture_tcp"),
        ("fixture_udp", "raw"),
        ("fixture_udp", "unknown"),
    ] {
        assert!(config(first, second).is_err());
    }
}

#[test]
fn native_plans_are_built_in_and_cannot_be_omitted_or_injected_at_hop_level() {
    use relvo_proto::stage::{CAPABILITY, Stage};
    let key = generate_keypair().unwrap();
    let public = key.verifying_key();
    let builtin = VerifyOptions::default();
    let mut native = rule("tls");
    native.tunnel_direction = relvo_proto::v1::TunnelDirection::Forward.into();
    native.hops[0].pro_extensions.clear();
    let stage = Stage {
        plan: [1; 16],
        remaining: 1,
    }
    .encode();
    let mut valid = native.clone();
    valid
        .pro_extensions
        .insert(CAPABILITY.into(), stage.clone());
    let required = vec![SIGNED_TUNNEL_ROLE_CAPABILITY.into(), CAPABILITY.into()];
    let (full, delta) = signed(&key, valid.clone(), required.clone());
    verify_full(&full, &public, &builtin, 100).unwrap();
    verify_delta(&delta, &public, &builtin, 100).unwrap();
    let mut injected = valid.clone();
    injected.hops[0]
        .pro_extensions
        .insert(CAPABILITY.into(), stage);
    for (invalid, extensions) in [
        (valid, vec![SIGNED_TUNNEL_ROLE_CAPABILITY.into()]),
        (native, required.clone()),
        (injected, required),
    ] {
        let (full, delta) = signed(&key, invalid, extensions);
        assert!(verify_full(&full, &public, &builtin, 100).is_err());
        assert!(verify_delta(&delta, &public, &builtin, 100).is_err());
    }
}
