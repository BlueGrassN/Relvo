use super::*;
use relvo_proto::SIGNED_PEER_CAPABILITY as LINK;
use relvo_proto::v1::NodeOrigin;

fn dedicated(key: &SigningKey, dir: &Path) -> AgentRuntime {
    let mut cfg = RuntimeConfig::new(id(EXIT), key.verifying_key(), dir.to_owned());
    cfg.known_extensions
        .extend([KEY.to_owned(), LINK.to_owned()]);
    cfg.grant_factory = Some(factory(now() + 3600));
    cfg.tunnel_listens.push(ListenerConfig {
        scheme: "tls".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    });
    let mut node = assemble(cfg, TransportRegistry::new());
    node.install_tunnel_server_with_factory(Arc::new(|| {
        Some((TransportRegistry::new(), DnsResolver::new().unwrap()))
    }))
    .unwrap();
    node
}

fn peer_snapshot(key: &SigningKey) -> FullSnapshot {
    let mut spec = grant_rule(EXIT, 1, 3041);
    spec.pro_extensions.insert(LINK.into(), vec![9; 32]);
    spec.hops[0].origin = NodeOrigin::Peer.into();
    spec.hops[0].server_name = "exit.test".into();
    let mut f = snapshot(key, spec, true);
    f.required_extensions.push(LINK.into());
    resign(key, &mut f);
    f
}

fn resign(key: &SigningKey, f: &mut FullSnapshot) {
    f.snapshot_hash = full_snapshot_hash(f).to_vec();
    f.panel_signature = sign(key, &f.snapshot_hash).to_vec();
}

#[tokio::test]
async fn peer_links_require_an_explicit_capability_and_cannot_downgrade() {
    let key = generate_keypair().unwrap();
    let message = peer_snapshot(&key);
    let old_dir = Temp::new();
    let mut old = configured(&key, &old_dir.0, EXIT, Some(factory(now() + 3600)));
    assert!(old.apply_full_snapshot(&message, now()).await.is_err());
    assert!(old.current_snapshot().is_none());
    old.shutdown_and_flush().await.unwrap();
    let dir = Temp::new();
    let mut node = dedicated(&key, &dir.0);
    for mutate in [
        (|f: &mut FullSnapshot| f.required_extensions.retain(|x| x != LINK))
            as fn(&mut FullSnapshot),
        |f| f.required_extensions.retain(|x| x != KEY),
        |f| {
            f.rules[0].pro_extensions.remove(LINK);
        },
        |f| {
            f.rules[0].pro_extensions.remove(KEY);
        },
        |f| f.rules[0].hops[0].origin = NodeOrigin::Local.into(),
    ] {
        let mut changed = message.clone();
        mutate(&mut changed);
        resign(&key, &mut changed);
        assert!(node.apply_full_snapshot(&changed, now()).await.is_err());
    }
    assert!(node.current_snapshot().is_none());
    let applied = node.apply_full_snapshot(&message, now()).await.unwrap();
    assert_eq!(
        applied.statuses[0].sync_state,
        i32::from(SyncState::Applied)
    );
    assert_eq!(node.tunnel_policy().unwrap().egress_entry_count(), 1);
    let mut replaced = grant_rule(EXIT, 1, 3041);
    replaced.version += 1;
    let local = snapshot(&key, replaced, true);
    let rejected = node.apply_full_snapshot(&local, now()).await.unwrap();
    assert_eq!(
        rejected.statuses[0].sync_state,
        i32::from(SyncState::Failed)
    );
    assert_eq!(node.tunnel_policy().unwrap().egress_entry_count(), 0);
    node.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn dedicated_runtime_will_not_install_a_direct_listener() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut node = dedicated(&key, &dir.0);
    let mut direct = rule(EXIT, TunnelRole::Ingress, 0);
    direct.tunnel_assignment = None;
    direct.pro_extensions.clear();
    direct.hops.clear();
    let f = full(&key, direct, false);
    let report = node.apply_full_snapshot(&f, now()).await.unwrap();
    assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));
    assert_eq!(report.statuses[0].actual_listen_port, 0);
    node.shutdown_and_flush().await.unwrap();
}
