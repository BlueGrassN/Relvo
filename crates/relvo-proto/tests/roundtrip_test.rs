use std::collections::HashMap;

use relvo_proto::Message;
use relvo_proto::v1::{
    AuthResponse, ControlEnvelope, CrlUpdate, DiagThroughputRequest, EndpointsUpdate, HopSpec,
    LegRole, NodeOrigin, Protocol, QuotaBudgetHint, RingLogRequest, RouteLifecycleState,
    RuleDeltaOp, RuleSpec, SignedDeltaBatch, TrafficBatchReport, TrafficDeltaItem, UpgradeTask,
    control_envelope::Payload, rule_delta_op::Op,
};

#[test]
fn signed_delta_batch_with_pro_extensions_roundtrips() {
    let mut hop_ext = HashMap::new();
    hop_ext.insert("mux_lanes".to_owned(), vec![0x00, 0x08]);

    let mut rule_ext = HashMap::new();
    rule_ext.insert("sni_mode".to_owned(), b"strict".to_vec());

    let rule = RuleSpec {
        rule_id: "01941234-0000-7000-8000-000000000001".to_owned(),
        user_id: "01941234-0000-7000-8000-000000000099".to_owned(),
        version: 42,
        lifecycle_state: RouteLifecycleState::Active as i32,
        protocol: Protocol::TcpUdp as i32,
        listen_addr: "0.0.0.0".to_owned(),
        listen_port_start: 10000,
        listen_port_end: 10000,
        hops: vec![HopSpec {
            hop_index: 0,
            node_id: "node-a".to_owned(),
            scheme: "tls".to_owned(),
            endpoint: "203.0.113.10:8443".to_owned(),
            via_endpoint: "198.51.100.2:9000".to_owned(),
            pro_extensions: hop_ext,
            ..Default::default()
        }],
        pro_extensions: rule_ext,
        ..Default::default()
    };

    let envelope = ControlEnvelope {
        msg_id: "msg-1".to_owned(),
        sent_at_unix: 1_765_200_000,
        payload: Some(Payload::SignedDeltaBatch(SignedDeltaBatch {
            cluster_epoch: "epoch-1".to_owned(),
            base_version: 41,
            target_version: 42,
            advance_row_versions: true,
            ops: vec![RuleDeltaOp {
                op: Some(Op::Rule(rule)),
            }],
            snapshot_hash: vec![0xAB; 32],
            panel_signature: vec![0xCD; 64],
            issued_at_unix: 1_765_200_000,
            required_extensions: vec!["mux_lanes".to_owned()],
        })),
        ..Default::default()
    };

    let encoded = envelope.encode_to_vec();
    let decoded = ControlEnvelope::decode(encoded.as_slice()).expect("envelope decode");
    assert_eq!(envelope, decoded);
}

#[test]
fn delta_deletes_preserve_their_oneof_tag_on_the_wire_and_in_the_signature() {
    for id in ["r", ""] {
        for (op, field, key) in [
            (Op::DeleteRule(id.to_owned()), 5_u32, 0x2a),
            (Op::DeleteEgress(id.to_owned()), 6_u32, 0x32),
        ] {
            let operation = RuleDeltaOp { op: Some(op) };
            let length = u8::try_from(id.len()).unwrap();
            let mut wire = vec![key, length];
            wire.extend_from_slice(id.as_bytes());
            assert_eq!(operation.encode_to_vec(), wire);
            assert_eq!(RuleDeltaOp::decode(wire.as_slice()).unwrap(), operation);
            assert_eq!(operation.rule_id(), Some(id));

            let batch = SignedDeltaBatch {
                ops: vec![operation],
                ..Default::default()
            };
            // Batch tag, count, operation length, selected tag, string length.
            let len = u32::from(length);
            let mut expected: Vec<u8> = [4, 1, 8 + len, field, len]
                .into_iter()
                .flat_map(u32::to_be_bytes)
                .collect();
            expected.extend_from_slice(id.as_bytes());
            assert_eq!(relvo_proto::canonical::canonical_delta(&batch), expected);
        }
    }
    assert_eq!(RuleDeltaOp::default().rule_id(), None);
}

#[test]
fn traffic_batch_report_preserves_leg_role_and_dual_counters() {
    let report = TrafficBatchReport {
        node_id: "node-ingress-1".to_owned(),
        seq_id: 77,
        reported_at_unix: 1_765_200_120,
        items: vec![
            TrafficDeltaItem {
                rule_id: "rule-1".to_owned(),
                user_id: "user-1".to_owned(),
                leg_role: LegRole::Ingress as i32,
                raw_in: 1024,
                raw_out: 4096,
                wire_rx: 1120,
                wire_tx: 4300,
                diag_bytes: 64,
                period_hour_unix: 1_765_198_800,
            },
            TrafficDeltaItem {
                rule_id: "rule-1".to_owned(),
                user_id: "user-1".to_owned(),
                leg_role: LegRole::Relay as i32,
                raw_in: 0,
                raw_out: 0,
                wire_rx: 1200,
                wire_tx: 4400,
                diag_bytes: 0,
                period_hour_unix: 1_765_198_800,
            },
        ],
    };

    let bytes = report.encode_to_vec();
    let roundtrip = TrafficBatchReport::decode(bytes.as_slice()).expect("traffic decode");
    assert_eq!(report, roundtrip);
}

#[test]
fn hop_spec_federation_metadata_roundtrips() {
    for (origin, grant_id) in [
        (NodeOrigin::Local, None),
        (NodeOrigin::Peer, None),
        (
            NodeOrigin::Peer,
            Some("01941234-0000-7000-8000-000000000123"),
        ),
        (NodeOrigin::Peer, Some("")),
    ] {
        let hop = HopSpec {
            node_id: "node-a".to_owned(),
            scheme: "tls".into(),
            origin: origin as i32,
            grant_id: grant_id.map(str::to_owned),
            ..Default::default()
        };

        let encoded = hop.encode_to_vec();
        let decoded = HopSpec::decode(encoded.as_slice()).expect("hop decode");
        assert_eq!(decoded, hop);
    }
}

#[test]
fn control_messages_roundtrip() {
    let epoch = "cluster-a";
    let now = 1_800_000_000;
    let endpoints = EndpointsUpdate {
        agent_endpoints: vec!["wss://panel.example:443".to_owned()],
        panel_spki_pins: vec!["a".repeat(64)],
        epoch: 7,
        cluster_epoch: epoch.to_owned(),
        panel_signature: vec![1; 64],
        issued_at_unix: now,
    };
    let decoded =
        EndpointsUpdate::decode(endpoints.encode_to_vec().as_slice()).expect("endpoints decode");
    assert_eq!(decoded, endpoints);

    let hint = QuotaBudgetHint {
        user_id: "user-1".to_owned(),
        remaining_bytes: 5,
        budget_state: i32::from(relvo_proto::v1::QuotaBudgetState::SoftWarning),
        cutoff_mode: i32::from(relvo_proto::v1::CutoffMode::KeepExisting),
        version: 4,
        issued_at_unix: now,
    };
    let decoded =
        QuotaBudgetHint::decode(hint.encode_to_vec().as_slice()).expect("quota hint decode");
    assert_eq!(decoded, hint);

    let crl = CrlUpdate {
        crl_version: 3,
        revoked_serial_hex: vec!["00ff".to_owned()],
        cluster_epoch: epoch.to_owned(),
        panel_signature: vec![2; 64],
        issued_at_unix: now,
    };
    let decoded = CrlUpdate::decode(crl.encode_to_vec().as_slice()).expect("crl decode");
    assert_eq!(decoded, crl);

    let auth = AuthResponse {
        node_id: "node-a".to_owned(),
        cluster_epoch: epoch.to_owned(),
        nonce: vec![3; 32],
        client_unix: now,
        signature: vec![4; 64],
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    let decoded = AuthResponse::decode(auth.encode_to_vec().as_slice()).expect("auth decode");
    assert_eq!(decoded, auth);

    let task = UpgradeTask {
        task_id: "task-1".to_owned(),
        package_url: "https://panel.example/upd".to_owned(),
        target_version: "1.2.3".into(),
        target_os: "linux".into(),
        target_arch: "amd64".into(),
        sha256_hex: "a".repeat(64),
        ed25519_sig_b64: "A".repeat(86) + "==",
        requires_panel_token: true,
        issued_at_unix: now,
        expires_at_unix: now + 300,
        package_size_bytes: 12345,
    };
    let decoded = UpgradeTask::decode(task.encode_to_vec().as_slice()).expect("upgrade decode");
    assert_eq!(decoded, task);

    let req = DiagThroughputRequest {
        task_id: "task-1".to_owned(),
        target_node_id: "node-b".into(),
        endpoint: "203.0.113.10:443".to_owned(),
        scheme: "tls".into(),
        duration_secs: 10,
        streams: 2,
        via_endpoint: "203.0.113.11:443".into(),
        server_name: "node.example".into(),
        pinned_spki_sha256: "b".repeat(64),
        tunnel_credential: vec![5; 32],
        protocol: "tcp".into(),
        max_bytes: 65536,
        bandwidth_bps: 1_000_000,
        rule_id: String::new(),
    };
    let decoded =
        DiagThroughputRequest::decode(req.encode_to_vec().as_slice()).expect("diag decode");
    assert_eq!(decoded, req);
}

#[test]
fn ring_log_request_and_envelope_correlation_roundtrip() {
    let envelope = ControlEnvelope {
        msg_id: "msg-req".to_owned(),
        correlation_id: "corr-1".to_owned(),
        reply_to: "msg-orig".to_owned(),
        payload: Some(Payload::RingLogRequest(RingLogRequest {
            node_id: "node-a".to_owned(),
            max_entries: 128,
            since_unix: Some(1_765_200_000),
            ..Default::default()
        })),
        ..Default::default()
    };
    let decoded = ControlEnvelope::decode(envelope.encode_to_vec().as_slice())
        .expect("ring log envelope decode");
    assert_eq!(decoded, envelope);
}
