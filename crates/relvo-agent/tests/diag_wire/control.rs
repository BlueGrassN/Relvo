use super::*;
use relvo_crypto::ed25519::{generate_keypair, sign};

fn sample() -> (Snapshot, ControlEnvelope, DiagThroughputPermit) {
    let now = crate::conn::now_unix();
    let random = || Uuid::new_v4().to_string();
    let envelope = ControlEnvelope {
        msg_id: random(),
        correlation_id: random(),
        sent_at_unix: now,
        ..Default::default()
    };
    let snapshot = Snapshot {
        cluster_epoch: "epoch".into(),
        config_version: 2,
        snapshot_hash: [5; 32],
        issued_at_unix: now - 1,
        rules: std::collections::BTreeMap::new(),
        egress: std::collections::BTreeMap::new(),
    };
    let permit = DiagThroughputPermit {
        message_id: envelope.msg_id.clone(),
        correlation_id: envelope.correlation_id.clone(),
        cluster_epoch: snapshot.cluster_epoch.clone(),
        config_version: snapshot.config_version,
        snapshot_hash: snapshot.snapshot_hash.to_vec(),
        probe_id: random(),
        task_id: random(),
        source_node_id: random(),
        target_node_id: random(),
        rule_id: random(),
        issued_at_unix: now,
        expires_at_unix: now + HANDSHAKE_SECS + 1,
        duration_secs: 1,
        payload_bytes: relvo_proto::diag::DEFAULT_PAYLOAD_BYTES,
        streams: 2,
        protocol: "tcp".into(),
        operation: DiagOperation::Prepare as i32,
        session_id: Uuid::new_v4().as_bytes().to_vec(),
        ..Default::default()
    };
    (snapshot, envelope, permit)
}

#[test]
fn signed_identity_operation_and_generation_are_bound() {
    let key = generate_keypair().unwrap();
    let (snap, mut env, p) = sample();
    let command = DiagThroughputCommand {
        permit: Some(p.clone()),
        panel_signature: sign(&key, &signing_input(&p)).to_vec(),
    };
    let check = |env: &ControlEnvelope, p: &DiagThroughputPermit| {
        verify_command(&key.verifying_key(), &snap, env, &command, p)
    };
    assert!(check(&env, &p).is_ok());
    let mut altered = p.clone();
    altered.operation = DiagOperation::Start as i32;
    assert!(check(&env, &altered).is_err());
    altered = p.clone();
    altered.session_id[0] ^= 1;
    assert!(check(&env, &altered).is_err());
    altered = p.clone();
    altered.target_node_id = Uuid::new_v4().to_string();
    assert!(check(&env, &altered).is_err());
    env.correlation_id = Uuid::new_v4().to_string();
    assert!(check(&env, &p).is_err());
}

#[test]
fn mismatched_generation_expiry_and_excess_cost_fail_even_with_valid_signatures() {
    let key = generate_keypair().unwrap();
    let (snapshot, envelope, p) = sample();
    let check = |p: &DiagThroughputPermit| {
        let mut env = envelope.clone();
        env.sent_at_unix = p.issued_at_unix;
        let command = DiagThroughputCommand {
            permit: Some(p.clone()),
            panel_signature: sign(&key, &signing_input(p)).to_vec(),
        };
        verify_command(&key.verifying_key(), &snapshot, &env, &command, p)
    };
    assert!(check(&p).is_ok());
    let mut invalid = p.clone();
    invalid.config_version -= 1;
    assert!(check(&invalid).is_err());
    invalid = p.clone();
    invalid.snapshot_hash[0] ^= 1;
    assert!(check(&invalid).is_err());
    invalid = p.clone();
    invalid.cluster_epoch = "other".into();
    assert!(check(&invalid).is_err());
    invalid = p.clone();
    invalid.streams = 9;
    assert!(check(&invalid).is_err());
    invalid = p.clone();
    invalid.protocol = "udp".into();
    assert!(check(&invalid).is_err());
    invalid = p.clone();
    invalid.bandwidth_bps = 1;
    assert!(check(&invalid).is_err());
    invalid = p.clone();
    invalid.payload_bytes = relvo_proto::diag::MAX_PAYLOAD_BYTES + 1;
    assert!(check(&invalid).is_err());
    invalid = p.clone();
    invalid.expires_at_unix += 1;
    assert!(check(&invalid).is_err());
    invalid = p;
    invalid.issued_at_unix -= 60;
    invalid.expires_at_unix -= 60;
    assert!(check(&invalid).is_err());
}

#[test]
fn signed_listener_and_upload_limits_are_disjoint() {
    let (_, _, mut permit) = sample();
    assert!(valid_limits(&permit));
    permit.listener_ip = "198.18.0.1".into();
    assert!(!valid_limits(&permit));
    permit.operation = DiagOperation::Listener.into();
    assert!(!valid_limits(&permit));
    permit.payload_bytes = 0;
    permit.streams = 1;
    permit.duration_secs = 2;
    assert!(valid_limits(&permit));
    permit.next_node_id = Uuid::new_v4().to_string();
    assert!(!valid_limits(&permit));
}
