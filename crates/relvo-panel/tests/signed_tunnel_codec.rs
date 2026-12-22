//! Interoperability of the Panel signer and the Agent verifier (not just a
//! same-codec round trip). Pinned hashes use an independent big-endian
//! encoder implementing §4.1.6, including present index zero.
use relvo_agent::snapshot::canonical as agent;
use relvo_agent::snapshot::verify::{
    SnapshotVerifyError, VerifyOptions, verify_delta, verify_full,
};
use relvo_crypto::ed25519;
use relvo_panel_core::hub::signer::{self as panel, Ed25519Signer};
use relvo_proto::v1::{
    FullSnapshot, HopSpec, RuleDeltaOp, RuleSpec, SignedDeltaBatch, TunnelAssignment, TunnelRole,
    rule_delta_op,
};
use relvo_proto::{Message, SIGNED_TUNNEL_ROLE_CAPABILITY};

const A: &str = "aabbccdd-0000-4000-8000-000000000001";
const B: &str = "aabbccdd-0000-4000-8000-000000000002";
const C: &str = "aabbccdd-0000-4000-8000-000000000003";
const RULE: &str = "aabbccdd-0000-4000-8000-000000000009";
fn fixture(assigned: bool) -> (FullSnapshot, SignedDeltaBatch) {
    let mut r = RuleSpec {
        rule_id: RULE.into(),
        version: 7,
        ..Default::default()
    };
    let mut required = vec![];
    if assigned {
        r.protocol = relvo_proto::v1::Protocol::Tcp.into();
        r.tunnel_direction = relvo_proto::v1::TunnelDirection::Forward.into();
        r.pro_extensions.insert(
            relvo_proto::stage::CAPABILITY.into(),
            relvo_proto::stage::Stage {
                plan: [7; 16],
                remaining: 0,
            }
            .encode(),
        );
        required.push(relvo_proto::stage::CAPABILITY.into());
        r.hops.push(HopSpec {
            origin: relvo_proto::v1::NodeOrigin::Local.into(),
            node_id: C.into(),
            scheme: "tls".into(),
            ..Default::default()
        });
        r.tunnel_assignment = Some(TunnelAssignment {
            recipient_node_id: C.into(),
            role: TunnelRole::Egress as i32,
            hop_index: Some(0),
            predecessor_node_ids: vec![A.into(), B.into()],
        });
        required.push(SIGNED_TUNNEL_ROLE_CAPABILITY.into());
    }
    let full = FullSnapshot {
        cluster_epoch: "test-epoch".into(),
        config_version: 7,
        rules: vec![r.clone()],
        required_extensions: required.clone(),
        ..Default::default()
    };
    let op = RuleDeltaOp {
        op: Some(rule_delta_op::Op::Rule(r)),
    };
    let delta = SignedDeltaBatch {
        cluster_epoch: "test-epoch".into(),
        base_version: 6,
        target_version: 7,
        ops: vec![op],
        required_extensions: required,
        ..Default::default()
    };
    (full, delta)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

#[test]
fn direct_and_assigned_full_delta_have_pinned_hashes_in_both_encoders() {
    let options = VerifyOptions::default();
    let key = ed25519::generate_keypair().unwrap();
    let pubkey = key.verifying_key();
    let signer = Ed25519Signer::new(key);
    for (roles, fh, dh) in [
        (
            false,
            "f456b5cac19b4e109840a3acafbf24cc59c409c8fb6336382df9e5a7533d5bce",
            "b60a5951084b899195f712ae1c5eee80f41e12041c88198a6a07da558a75cc8c",
        ),
        (
            true,
            "39b1e884f5570ae0d71450353171bcb48f8663227a46e26a067ec27e508aa315",
            "d59b5d99d9f8fe83b38db407f9cdc527f77795f48057a9f364346f64482ad4df",
        ),
    ] {
        let (mut full, mut delta) = fixture(roles);
        panel::sign_full(&signer, &mut full, 500);
        panel::sign_delta(&signer, &mut delta, 500);
        let f = FullSnapshot::decode(full.encode_to_vec().as_slice()).unwrap();
        let d = SignedDeltaBatch::decode(delta.encode_to_vec().as_slice()).unwrap();
        assert_eq!(hex(&f.snapshot_hash), fh);
        assert_eq!(hex(&d.snapshot_hash), dh);
        assert_eq!(hex(&agent::full_snapshot_hash(&f)), fh);
        assert_eq!(hex(&agent::delta_snapshot_hash(&d)), dh);
        assert!(verify_full(&f, &pubkey, &options, 500).is_ok());
        assert!(verify_delta(&d, &pubkey, &options, 500).is_ok());
    }
}

#[test]
fn presence_recipient_role_position_and_predecessors_are_all_signed() {
    let (mut full, mut delta) = fixture(true);
    let key = ed25519::generate_keypair().unwrap();
    let pubkey = key.verifying_key();
    let signer = Ed25519Signer::new(key);
    panel::sign_full(&signer, &mut full, 500);
    panel::sign_delta(&signer, &mut delta, 500);
    let options = VerifyOptions::default();
    for change in [
        (|a: &mut TunnelAssignment| a.recipient_node_id = B.into()) as fn(&mut TunnelAssignment),
        |a| a.role = TunnelRole::Relay as i32,
        |a| a.hop_index = None,
        |a| a.hop_index = Some(1),
        |a| a.predecessor_node_ids.reverse(),
        |a| a.predecessor_node_ids.truncate(1),
    ] {
        let mut f = full.clone();
        change(f.rules[0].tunnel_assignment.as_mut().unwrap());
        assert!(matches!(
            verify_full(&f, &pubkey, &options, 500),
            Err(SnapshotVerifyError::SnapshotHashMismatch)
        ));
        let mut d = delta.clone();
        let Some(rule_delta_op::Op::Rule(r)) = d.ops[0].op.as_mut() else {
            unreachable!()
        };
        change(r.tunnel_assignment.as_mut().unwrap());
        assert!(matches!(
            verify_delta(&d, &pubkey, &options, 500),
            Err(SnapshotVerifyError::SnapshotHashMismatch)
        ));
    }
    for i in [0, 16] {
        let mut changed = full.clone();
        changed.rules[0]
            .pro_extensions
            .get_mut(relvo_proto::stage::CAPABILITY)
            .unwrap()[i] ^= 1;
        assert!(matches!(
            verify_full(&changed, &pubkey, &options, 500),
            Err(SnapshotVerifyError::SnapshotHashMismatch)
        ));
    }
    full.rules[0].tunnel_assignment = None;
    assert!(matches!(
        verify_full(&full, &pubkey, &options, 500),
        Err(SnapshotVerifyError::MissingTransportCapability)
    ));
}

#[test]
fn valid_signature_without_critical_marker_is_insufficient_for_full_and_delta() {
    let (mut full, mut delta) = fixture(true);
    // Re-sign both envelopes to isolate the critical marker from signature validity.
    full.required_extensions.clear();
    delta.required_extensions.clear();
    let signing_key = ed25519::generate_keypair().unwrap();
    let panel_key = signing_key.verifying_key();
    let signer = Ed25519Signer::new(signing_key);
    panel::sign_full(&signer, &mut full, 5);
    panel::sign_delta(&signer, &mut delta, 5);
    let verify_options = VerifyOptions::default();
    assert!(matches!(
        verify_full(&full, &panel_key, &verify_options, 5),
        Err(SnapshotVerifyError::MissingTunnelCapability)
    ));
    assert!(matches!(
        verify_delta(&delta, &panel_key, &verify_options, 5),
        Err(SnapshotVerifyError::MissingTunnelCapability)
    ));
    full.required_extensions = vec![SIGNED_TUNNEL_ROLE_CAPABILITY.into()];
    panel::sign_full(&signer, &mut full, 5);
    assert!(matches!(
        verify_full(&full, &panel_key, &verify_options, 5),
        Err(SnapshotVerifyError::MissingTransportCapability)
    ));
    full.required_extensions = vec![
        "not-a-standard-capability".into(),
        relvo_proto::stage::CAPABILITY.into(),
        SIGNED_TUNNEL_ROLE_CAPABILITY.into(),
    ];
    panel::sign_full(&signer, &mut full, 5);
    assert!(matches!(
        verify_full(&full, &panel_key, &verify_options, 5),
        Err(SnapshotVerifyError::UnknownRequiredExtension(_))
    ));
}
