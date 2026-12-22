//! Signed tunnel roles, per-session UDP negotiation and persistent view generations.

use super::*;
use relvo_proto::SIGNED_TUNNEL_ROLE_CAPABILITY;
use relvo_proto::v1::{Protocol, TunnelAssignment, TunnelRole};

fn local_stage(rule: &mut RuleSpec, remaining: u8) {
    rule.tunnel_direction = relvo_proto::v1::TunnelDirection::Forward.into();
    for hop in &mut rule.hops {
        hop.origin = relvo_proto::v1::NodeOrigin::Local.into();
    }
    rule.pro_extensions.insert(
        relvo_proto::stage::CAPABILITY.into(),
        relvo_proto::stage::Stage {
            plan: [7; 16],
            remaining,
        }
        .encode(),
    );
}

fn check(version: u64, hash: Vec<u8>) -> ResumeCheck {
    ResumeCheck {
        cluster_epoch: EPOCH.into(),
        config_version: version,
        snapshot_hash: hash,
        crl_version: 1,
        protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
        refresh_crl: false,
    }
}

async fn signed_full(agent: &mut Agent, world: &World, crl: u64) -> relvo_proto::v1::FullSnapshot {
    let Payload::FullSnapshot(full) = resume(agent, EPOCH, 0, vec![], crl).await else {
        panic!("full required")
    };
    verify_full_signed(world, &full);
    full
}

#[tokio::test]
async fn signed_roles_cover_deltas_and_reconnect_requires_a_protocol_revision() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let mut tunnel = sample_rule("tunnel", 1);
    tunnel.protocol = Protocol::Tcp.into();
    tunnel.hops = vec![HopSpec {
        node_id: Uuid::new_v4().to_string(),
        scheme: "wss".into(),
        ..Default::default()
    }];
    tunnel.tunnel_assignment = Some(TunnelAssignment {
        recipient_node_id: agent.node_id.to_string(),
        role: TunnelRole::Ingress.into(),
        hop_index: None,
        predecessor_node_ids: vec![],
    });
    local_stage(&mut tunnel, 1);
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(
            EPOCH,
            1,
            vec![
                sample_rule("direct", 1),
                sample_rule("direct-two", 1),
                tunnel.clone(),
            ],
            vec![],
        ),
    );
    world.hub.notify_routes_changed(&[agent.node_id]).await;
    assert!(
        agent.out_rx.try_recv().is_err(),
        "no early config before negotiation"
    );
    let full = signed_full(&mut agent, &world, 1).await;
    assert_eq!(
        full.required_extensions,
        vec![
            SIGNED_TUNNEL_ROLE_CAPABILITY,
            relvo_proto::stage::CAPABILITY
        ]
    );
    assert_eq!(full.rules.len(), 3);
    tunnel.version = 2;
    tunnel.listen_port_end = 8090;
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(
            EPOCH,
            2,
            vec![
                sample_rule("direct", 1),
                sample_rule("direct-two", 1),
                tunnel,
            ],
            vec![],
        ),
    );
    world.hub.push_snapshot_to(agent.node_id).await.unwrap();
    let Payload::SignedDeltaBatch(delta) = next_payload(&mut agent.out_rx).await else {
        panic!("unchanged role allows delta")
    };
    verify_delta_signed(&world, &delta);
    assert_eq!(
        delta.required_extensions,
        vec![
            SIGNED_TUNNEL_ROLE_CAPABILITY,
            relvo_proto::stage::CAPABILITY
        ]
    );
    // The same enrolled node reconnects. Require a fresh revision check before pushing.
    for revision in (0..relvo_proto::CONTROL_PROTOCOL_REVISION)
        .chain([relvo_proto::CONTROL_PROTOCOL_REVISION + 1])
    {
        let (tx, mut rx, nonce, now) = raw_session(&world.hub).await;
        let auth = auth_response(&agent.key, agent.node_id, &nonce, now, now, EPOCH);
        tx.send(envelope(Payload::AuthResponse(auth), "", ""))
            .await
            .unwrap();
        assert!(matches!(next_payload(&mut rx).await, Payload::AuthResult(r) if r.accepted));
        world.hub.notify_routes_changed(&[agent.node_id]).await;
        assert!(rx.try_recv().is_err());
        let mut offer = check(2, delta.snapshot_hash.clone());
        offer.protocol_revision = revision;
        tx.send(envelope(Payload::ResumeCheck(offer), "", ""))
            .await
            .unwrap();
        // An unsupported revision closes this session without publishing any view.
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn negotiated_provider_withholds_tunneled_udp_but_retains_direct_udp() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let mut direct = sample_rule("direct-udp", 1);
    direct.protocol = Protocol::Udp.into();
    let mut egress_policies = Vec::new();
    let mut rules = vec![direct.clone()];
    for (name, protocol) in [
        ("udp-tunnel", Protocol::Udp),
        ("dual-tunnel", Protocol::TcpUdp),
    ] {
        let mut row = sample_rule(name, 1);
        row.protocol = protocol.into();
        let previous = Uuid::new_v4().to_string();
        row.hops = vec![HopSpec {
            node_id: agent.node_id.to_string(),
            scheme: "tls".to_owned(),
            ..Default::default()
        }];
        row.tunnel_assignment = Some(TunnelAssignment {
            recipient_node_id: agent.node_id.to_string(),
            role: TunnelRole::Egress.into(),
            hop_index: Some(0),
            predecessor_node_ids: vec![previous],
        });
        egress_policies.push(relvo_proto::v1::EgressRulePolicy {
            rule_id: row.rule_id.clone(),
            version: 1,
            ..Default::default()
        });
        rules.push(row);
    }
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(EPOCH, 1, rules, egress_policies),
    );
    let view = signed_full(&mut agent, &world, 1).await;
    assert_eq!(view.rules, vec![direct]);
    assert_eq!(
        view.egress_policies,
        [] as [relvo_proto::v1::EgressRulePolicy; 0],
        "withheld routes must not carry receiver authority",
    );
    assert_eq!(
        view.required_extensions,
        [] as [String; 0],
        "direct UDP requires no signed tunnel capability",
    );
}

#[tokio::test]
async fn freshly_negotiated_node_receives_authenticated_version_zero_crl_once() {
    let world = make_world(HubLimits::default());
    world.crl.version.store(0, Ordering::SeqCst);
    let mut node = connect(&world).await;
    // Fake CA signs version 0 on demand; verify the actual wire signature,
    // do not grant authority from an unsigned or fabricated empty list.
    let first = signed_full(&mut node, &world, 0).await;
    let Payload::CrlUpdate(update) = next_payload(&mut node.out_rx).await else {
        panic!("bootstrap CRL missing")
    };
    assert_eq!(update.crl_version, 0);
    relvo_panel_core::services::ca::crl::verify_crl_update(
        &world.panel_key.verifying_key(),
        &update,
        EPOCH,
    )
    .unwrap();
    assert!(matches!(
        resume(
            &mut node,
            EPOCH,
            first.config_version,
            first.snapshot_hash,
            0
        )
        .await,
        Payload::UpToDate(_)
    ));
    // Send a third check; the next envelope must be its 304, not a repeat CRL.
    assert!(matches!(
        resume(&mut node, EPOCH, 0, vec![], 0).await,
        Payload::FullSnapshot(_)
    ));
}

async fn add_to(db: &sea_orm::DatabaseConnection, group_id: Uuid, node_id: Uuid) {
    node_group_member::ActiveModel {
        group_id: Set(group_id),
        node_id: Set(node_id),
        weight: Set(1),
        priority: Set(0),
        is_backup: Set(false),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn group(db: &sea_orm::DatabaseConnection, id: Uuid, role: &str) {
    node_group::ActiveModel {
        id: Set(id),
        name: Set(role.to_owned()),
        role: Set(role.to_owned()),
        public_addrs: Set(None),
        billing_direction: Set("both_sum".into()),
        multiplier_mode: Set("ingress_only".into()),
        multiplier_bps: Set(10_000),
        overhead_factor_bps: Set(10_000),
        allow_private_targets: Set(false),
        source_policy: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "all generations share one persisted route and DB"
)]
async fn persisted_route_derives_roles_and_monotonic_views_across_group_rotation_and_restart() {
    use relvo_panel_core::services::node_group::NodeGroupService;
    let (db, path) = migrated_temp_db().await;
    let (ws, inng, a) = seed_ws_group_node(
        &db,
        &public_key_to_hex(&generate_keypair().unwrap().verifying_key()),
    )
    .await;
    let (b, relay, exit) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let (rg, eg) = (Uuid::new_v4(), Uuid::new_v4());
    group(&db, rg, "relay").await;
    group(&db, eg, "egress").await;
    for (node, name, group) in [(b, "ing2", inng), (relay, "relay", rg), (exit, "exit", eg)] {
        seed_node_row(
            &db,
            node,
            name,
            &public_key_to_hex(&generate_keypair().unwrap().verifying_key()),
        )
        .await;
        add_to(&db, group, node).await;
    }
    let req = serde_json::from_value(json!({
        "workspace_id":ws, "ingress_group_id":inng, "protocol":"tcp", "matcher_type":"port", "matcher_value":"18082",
        "hops":[{"hop_index":0, "node_id":relay, "scheme":"tls", "endpoint":"relay.example:9241"},
                {"hop_index":1, "node_id":exit, "scheme":"wss", "endpoint":"exit.example:9242"}],
        "targets":[{"host":"target.example","port":443}]
    })).unwrap();
    let id = RouteService::new(db.clone())
        .create(&req, None)
        .await
        .unwrap()
        .id;
    let dbsrc = DbSnapshotSource::new(db.clone(), EPOCH);
    let mut prevs = vec![a.to_string(), b.to_string()];
    prevs.sort();
    for (node, role, idx, prev, egress) in [
        (a, TunnelRole::Ingress, None, vec![], false),
        (b, TunnelRole::Ingress, None, vec![], false),
        (relay, TunnelRole::Relay, Some(0), prevs, false),
        (
            exit,
            TunnelRole::Egress,
            Some(0),
            vec![relay.to_string()],
            true,
        ),
    ] {
        let snap = dbsrc.project(node, EPOCH, false).await.unwrap().snapshot;
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].rule_id, id.to_string());
        let local = snap.rules[0].tunnel_assignment.as_ref().unwrap();
        assert_eq!(local.recipient_node_id, node.to_string());
        assert_eq!(
            (local.role, local.hop_index, &local.predecessor_node_ids),
            (i32::from(role), idx, &prev)
        );
        assert_eq!(!snap.egress_policies.is_empty(), egress);
    }
    let before = dbsrc.project(relay, EPOCH, false).await.unwrap().snapshot;
    NodeGroupService::new(db.clone())
        .remove_member(inng, b)
        .await
        .unwrap();
    let after = dbsrc.project(relay, EPOCH, false).await.unwrap().snapshot;
    assert!(after.config_version > before.config_version);
    let cap = relvo_proto::stage::CAPABILITY;
    assert_ne!(
        before.rules[0].pro_extensions[cap],
        after.rules[0].pro_extensions[cap]
    );
    assert_eq!(
        after.rules[0]
            .tunnel_assignment
            .as_ref()
            .unwrap()
            .predecessor_node_ids,
        vec![a.to_string()]
    );
    assert_eq!(
        dbsrc.project(b, EPOCH, false).await.unwrap().snapshot.rules,
        [] as [RuleSpec; 0],
        "departed ingress group member must no longer receive the rule"
    );
    // A diagnostic read omits the tunnel and leaves the session generation unchanged.
    let preview = dbsrc.preview(relay).await.unwrap();
    assert!(preview.rules.is_empty() && preview.egress_policies.is_empty());
    let restarted = DbSnapshotSource::new(db.clone(), EPOCH);
    let persisted = restarted
        .project(relay, EPOCH, false)
        .await
        .unwrap()
        .snapshot;
    assert_eq!(persisted, after);
    assert_eq!(persisted.rules[0].version, persisted.config_version);
    // The final node also belongs to another eligible-role group, but the
    // workspace grant explicitly allows only eg. Removing it from eg must
    // retract the whole authorized path, not silently switch to another tenant's group.
    let other = Uuid::new_v4();
    group(&db, other, "hybrid").await;
    add_to(&db, other, exit).await;
    let quota = relvo_panel_core::services::quota::QuotaService::new(db.clone());
    let policy = quota
        .create_policy(
            &serde_json::from_value(json!({
                "name":"tunnel-workspace-groups", "traffic_limit_bytes":0,
                "max_rules":0, "max_ports":0,
                "allowed_ingress_group_ids":[inng], "allowed_egress_group_ids":[eg]
            }))
            .unwrap(),
            None,
        )
        .await
        .unwrap();
    quota
        .create_grant(
            &serde_json::from_value(json!({
                "workspace_id":ws, "policy_id":policy.id, "total_bytes":1024
            }))
            .unwrap(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        restarted
            .project(a, EPOCH, false)
            .await
            .unwrap()
            .snapshot
            .rules
            .len(),
        1
    );
    NodeGroupService::new(db.clone())
        .remove_member(eg, exit)
        .await
        .unwrap();
    for node in [a, relay, exit] {
        let denied = restarted
            .project(node, EPOCH, false)
            .await
            .unwrap()
            .snapshot;
        assert!(denied.rules.is_empty() && denied.egress_policies.is_empty());
    }
    add_to(&db, eg, exit).await;
    assert_eq!(
        restarted
            .project(a, EPOCH, false)
            .await
            .unwrap()
            .snapshot
            .rules
            .len(),
        1
    );
    // Corrupt/unsupported persisted path fails closed, never becomes direct.
    let mut bad: route::ActiveModel = route::Entity::find_by_id(id)
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .into();
    bad.hops_json = Set(json!({"invalid":"shape"}));
    bad.update(&db).await.unwrap();
    let removed = restarted.project(a, EPOCH, false).await.unwrap().snapshot;
    assert!(removed.rules.is_empty() && removed.egress_policies.is_empty());
    db.close().await.unwrap();
    let _ = std::fs::remove_file(path);
}

#[path = "grants.rs"]
mod grants;

#[tokio::test]
async fn authenticated_udp_offer_is_never_inherited_by_replacement_session() {
    use relvo_proto::SIGNED_UDP_MUX_CAPABILITY;
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let mut direct = sample_rule("direct", 1);
    direct.protocol = Protocol::Udp.into();
    let mut udp = sample_rule("shared", 1);
    udp.protocol = Protocol::Udp.into();
    udp.pro_extensions
        .insert(SIGNED_UDP_MUX_CAPABILITY.into(), b"1".to_vec());
    udp.hops = vec![HopSpec {
        node_id: agent.node_id.to_string(),
        scheme: "tls".to_owned(),
        ..Default::default()
    }];
    udp.tunnel_assignment = Some(TunnelAssignment {
        recipient_node_id: agent.node_id.to_string(),
        role: TunnelRole::Egress.into(),
        hop_index: Some(0),
        predecessor_node_ids: vec![Uuid::new_v4().to_string()],
    });
    let mut tcp = udp.clone();
    tcp.rule_id = "tcp".into();
    tcp.protocol = Protocol::Tcp.into();
    tcp.pro_extensions.clear();
    local_stage(&mut tcp, 0);
    local_stage(&mut udp, 0);
    let policies = [&tcp, &udp]
        .into_iter()
        .map(|row| relvo_proto::v1::EgressRulePolicy {
            rule_id: row.rule_id.clone(),
            version: 1,
            ..Default::default()
        })
        .collect();
    world.snapshots.set(
        agent.node_id,
        NodeSnapshot::new(EPOCH, 1, vec![direct.clone(), tcp.clone(), udp], policies),
    );
    let mut offered = envelope(Payload::ResumeCheck(check(0, vec![])), "", "");
    offered
        .pro_extensions
        .insert(SIGNED_UDP_MUX_CAPABILITY.into(), b"1".to_vec());
    agent.in_tx.send(offered).await.unwrap();
    let Payload::FullSnapshot(full) = next_payload(&mut agent.out_rx).await else {
        panic!("missing negotiated snapshot")
    };
    verify_full_signed(&world, &full);
    assert_eq!(full.rules.len(), 3);
    assert_eq!(full.egress_policies.len(), 2);
    assert!(
        full.required_extensions
            .iter()
            .any(|key| key == SIGNED_UDP_MUX_CAPABILITY)
    );
    let (tx, mut rx, nonce, now) = raw_session(&world.hub).await;
    let auth = auth_response(&agent.key, agent.node_id, &nonce, now, now, EPOCH);
    tx.send(envelope(Payload::AuthResponse(auth), "", ""))
        .await
        .unwrap();
    assert!(matches!(next_payload(&mut rx).await,Payload::AuthResult(r) if r.accepted));
    tx.send(envelope(
        Payload::ResumeCheck(check(1, full.snapshot_hash)),
        "",
        "",
    ))
    .await
    .unwrap();
    let Payload::FullSnapshot(filtered) = next_payload(&mut rx).await else {
        panic!("missing filtered replacement")
    };
    verify_full_signed(&world, &filtered);
    assert_eq!(filtered.rules, vec![direct, tcp]);
    assert_eq!(filtered.egress_policies.len(), 1);
    assert_eq!(filtered.egress_policies[0].rule_id, "tcp");
    assert_eq!(
        filtered.required_extensions,
        vec![
            SIGNED_TUNNEL_ROLE_CAPABILITY,
            relvo_proto::stage::CAPABILITY
        ]
    );
}

#[tokio::test]
async fn withdrawing_udp_offer_invalidates_synced_status_and_persisted_generation() {
    let (db, path) = migrated_temp_db().await;
    let key = public_key_to_hex(&generate_keypair().unwrap().verifying_key());
    let (workspace, ingress, entry) = seed_ws_group_node(&db, &key).await;
    let exit = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    group(&db, group_id, "egress").await;
    seed_node_row(
        &db,
        exit,
        "exit",
        &public_key_to_hex(&generate_keypair().unwrap().verifying_key()),
    )
    .await;
    add_to(&db, group_id, exit).await;
    let request = serde_json::from_value(json!({
        "workspace_id": workspace,"ingress_group_id": ingress, "protocol": "udp",
        "matcher_type":"port","matcher_value":"18082",
        "hops":[{"hop_index":0, "node_id":exit,"scheme":"tls","endpoint":"exit.example:9421"}],
        "targets":[{"host":"target.example","port":53}]
    }))
    .unwrap();
    let id = RouteService::new(db.clone())
        .create(&request, None)
        .await
        .unwrap()
        .id;
    let source = DbSnapshotSource::new(db.clone(), EPOCH);
    for node in [entry, exit] {
        let current = source.project(node, EPOCH, true).await.unwrap().snapshot;
        assert_eq!(current.rules.len(), 1);
        assert_eq!(!current.egress_policies.is_empty(), node == exit);
        let mut status: route_node_status::ActiveModel =
            route_node_status::Entity::find_by_id((id, node))
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .into();
        status.state = Set("synced".into());
        status.update(&db).await.unwrap();
        let filtered = source.project(node, EPOCH, false).await.unwrap().snapshot;
        assert!(filtered.config_version > current.config_version);
        assert!(filtered.rules.is_empty() && filtered.egress_policies.is_empty());
        let status = route_node_status::Entity::find_by_id((id, node))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "failed");
        assert!(
            status
                .last_error
                .contains(relvo_proto::SIGNED_UDP_MUX_CAPABILITY)
        );
        let repeated = source.project(node, EPOCH, false).await.unwrap().snapshot;
        assert_eq!(repeated.config_version, filtered.config_version);
        assert_eq!(
            route_node_status::Entity::find_by_id((id, node))
                .one(&db)
                .await
                .unwrap(),
            Some(status),
            "another unsupported offer must leave the rejected route and timestamp intact"
        );
        let back = source.project(node, EPOCH, true).await.unwrap().snapshot;
        assert!(back.config_version > filtered.config_version);
        assert_eq!(back.rules.len(), 1);
    }
    db.close().await.unwrap();
    std::fs::remove_file(path).unwrap();
}

#[path = "quota_cutoff.rs"]
mod quota_cutoff;

#[tokio::test]
async fn node_wide_revision_bumps_checkpoint_on_resume_and_live_push() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let view = |version| {
        NodeSnapshot::new(
            EPOCH,
            version,
            vec![sample_rule("r1", version), sample_rule("r2", version)],
            vec![EgressRulePolicy {
                rule_id: "r1".to_owned(),
                version,
                ..Default::default()
            }],
        )
    };
    world.snapshots.set(agent.node_id, view(1));
    let first = signed_full(&mut agent, &world, 1).await;
    world.snapshots.set(agent.node_id, view(2));
    let Payload::FullSnapshot(second) = resume(&mut agent, EPOCH, 1, first.snapshot_hash, 1).await
    else {
        panic!("expected signed resume checkpoint")
    };
    verify_full_signed(&world, &second);
    assert_eq!(second.config_version, 2);
    world.snapshots.set(agent.node_id, view(3));
    world.hub.push_snapshot_to(agent.node_id).await.unwrap();
    let Payload::FullSnapshot(third) = next_payload(&mut agent.out_rx).await else {
        panic!("expected signed push checkpoint")
    };
    verify_full_signed(&world, &third);
    assert_eq!(third.config_version, 3);
    assert_eq!(third.rules.len(), 2);
    assert_eq!(third.egress_policies.len(), 1);
}

#[tokio::test]
async fn stamped_business_edits_send_one_signed_op_live_and_after_disconnect() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let view = |version, port| {
        let mut edited = sample_rule("edit", version);
        edited.targets[0].port = port;
        NodeSnapshot::new(
            EPOCH,
            version,
            vec![edited, sample_rule("untouched", version)],
            vec![EgressRulePolicy {
                rule_id: "untouched".into(),
                version,
                ..Default::default()
            }],
        )
    };
    world.snapshots.set(agent.node_id, view(125, 80));
    let first = signed_full(&mut agent, &world, 1).await;
    let mut hash = first.snapshot_hash;
    for (version, port) in [(126, 81), (127, 82)] {
        world.snapshots.set(agent.node_id, view(version, port));
        let payload = if version == 126 {
            world.hub.push_snapshot_to(agent.node_id).await.unwrap();
            next_payload(&mut agent.out_rx).await
        } else {
            resume(&mut agent, EPOCH, version - 1, hash, 1).await
        };
        let Payload::SignedDeltaBatch(update) = payload else {
            panic!("expected signed sparse edit")
        };
        verify_delta_signed(&world, &update);
        assert_eq!(update.base_version, version - 1);
        assert_eq!(update.target_version, version);
        assert!(update.advance_row_versions);
        assert_eq!(update.ops.len(), 1);
        assert!(
            matches!(&update.ops[0].op,Some(DeltaOp::Rule(r)) if r.rule_id=="edit" && r.version==version && r.targets[0].port==port)
        );
        hash = update.snapshot_hash;
        assert!(
            matches!(resume(&mut agent,EPOCH,version,hash.clone(),1).await,Payload::UpToDate(u) if u.config_version==version)
        );
    }
    // Bound the length of the signed log even on a stream of small edits.
    world.snapshots.set(agent.node_id, view(128, 83));
    world.hub.push_snapshot_to(agent.node_id).await.unwrap();
    let Payload::FullSnapshot(checkpoint) = next_payload(&mut agent.out_rx).await else {
        panic!("128 must start a fresh log")
    };
    verify_full_signed(&world, &checkpoint);
    assert_eq!(checkpoint.rules[1].version, 128);
    assert_eq!(checkpoint.egress_policies[0].version, 128);
}
