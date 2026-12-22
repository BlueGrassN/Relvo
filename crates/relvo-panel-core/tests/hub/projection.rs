//! The inexpensive equality check must agree with the canonical wire view.

use super::*;
use relvo_panel_core::hub::push::diff_ops;
use relvo_proto::v1::FullSnapshot;

fn view(version: u64, ids: &[&str]) -> NodeSnapshot {
    let rules = ids.iter().map(|id| sample_rule(id, version)).collect();
    let policies = ids
        .iter()
        .map(|id| EgressRulePolicy {
            rule_id: (*id).to_owned(),
            version,
            ..Default::default()
        })
        .collect();
    NodeSnapshot::new(EPOCH, version, rules, policies)
}

#[test]
fn hash_covers_the_exact_view_and_required_extensions() {
    let mut rule = sample_rule("r", 7);
    rule.guard = Some(GuardPolicy {
        pro_extensions: [("example.z".into(), vec![1]), ("example.a".into(), vec![2])].into(),
        ..Default::default()
    });
    let full = FullSnapshot {
        cluster_epoch: EPOCH.to_owned(),
        config_version: 7,
        rules: vec![rule],
        egress_policies: vec![EgressRulePolicy {
            rule_id: "r".to_owned(),
            version: 7,
            egress_bind_ip: Some("192.0.2.1".into()),
            ..Default::default()
        }],
        required_extensions: vec!["example.a".into(), "example.z".into()],
        ..Default::default()
    };
    let snap = NodeSnapshot::new(EPOCH, 7, full.rules.clone(), full.egress_policies.clone());
    assert_eq!(snap.full_hash, full_snapshot_hash(&full));
    assert_eq!(snap.rules, full.rules);
    assert_eq!(snap.egress_policies, full.egress_policies);
}

#[test]
fn unordered_edits_preserve_id_order_and_rule_before_egress() {
    let older = view(8, &["z", "c", "b", "d"]);
    let mut current = view(8, &["d", "c", "a", "b"]);
    current.rules[3].trusted_proxies.push("192.0.2.1/32".into());
    current.egress_policies[3].egress_bind_ip = Some(String::new());
    assert_eq!(diff_ops(&older, &older), []);
    let ops = diff_ops(&older, &current);
    let expected = [
        DeltaOp::Rule(current.rules[2].clone()),
        DeltaOp::EgressPolicy(current.egress_policies[2].clone()),
        DeltaOp::Rule(current.rules[3].clone()),
        DeltaOp::EgressPolicy(current.egress_policies[3].clone()),
        DeltaOp::DeleteRule("z".into()),
        DeltaOp::DeleteEgress("z".into()),
    ];
    let actual: Vec<_> = ops.into_iter().map(|v| v.op.unwrap()).collect();
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn advancing_the_view_preserves_opaque_edits_and_fences_a_different_epoch() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let ids = ["a", "b", "c", "d", "e", "f", "g"];
    let first = view(10, &ids);
    world.snapshots.set(agent.node_id, first);
    let Payload::FullSnapshot(full) = resume(&mut agent, EPOCH, 0, vec![], 1).await else {
        panic!("expected signed initial view");
    };
    verify_full_signed(&world, &full);
    let mut next = view(11, &ids);
    next.rules[2]
        .pro_extensions
        .insert("example.rule".into(), vec![7]);
    next.egress_policies[2]
        .pro_extensions
        .insert("example.exit".into(), vec![9]);
    let changed = next.rules[2].clone();
    let policy = next.egress_policies[2].clone();
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(EPOCH, 11, next.rules, next.egress_policies),
    );
    world.hub.push_snapshot_to(agent.node_id).await.unwrap();
    let Payload::SignedDeltaBatch(delta) = next_payload(&mut agent.out_rx).await else {
        panic!("expected a signed edit");
    };
    verify_delta_signed(&world, &delta);
    assert!(delta.advance_row_versions);
    assert_eq!(delta.ops.len(), 2);
    assert_eq!(delta.ops[0].op, Some(DeltaOp::Rule(changed)));
    assert_eq!(delta.ops[1].op, Some(DeltaOp::EgressPolicy(policy)));
    world.snapshots.set(agent.node_id, view(12, &ids));
    let Payload::FullSnapshot(replacement) =
        resume(&mut agent, "another-epoch", 11, delta.snapshot_hash, 1).await
    else {
        panic!("a matching delta receipt cannot cross epochs");
    };
    verify_full_signed(&world, &replacement);
    assert_eq!(replacement.config_version, 12);
}
