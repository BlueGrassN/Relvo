//! A missing selector rejects exactly the unsupported rule. A target list
//! never becomes a diagnostic command or permission to receive tunnel frames.

use super::*;
use relvo_core::tcp::DIRECT_TARGETS;
use relvo_proto::v1::{MatcherType, TunnelDirection};

fn candidate_rule(port: u16) -> RuleSpec {
    let target = |port| TargetSpec {
        host: "relay.example.org".into(),
        port,
        weight: 1,
        dns_policy: DnsPolicy::System.into(),
        ..Default::default()
    };
    RuleSpec {
        protocol: Protocol::Tcp.into(),
        matcher_type: MatcherType::Port.into(),
        tunnel_direction: TunnelDirection::Forward.into(),
        listen_addr: "127.0.0.1".into(),
        listen_port_start: port.into(),
        listen_port_end: port.into(),
        port_map_mode: PortMapMode::PortToPort.into(),
        targets: vec![target(443), target(8443)],
        ..minimal_rule(RULE_A, 1)
    }
}

#[tokio::test]
async fn no_selector_or_missing_capability_is_a_per_rule_failure() {
    for (factory, capability) in [(false, false), (true, false), (false, true)] {
        let dir = temp_dir("unsupported-direct");
        let (signing, verifying) = panel();
        let mut config =
            RuntimeConfig::new(Uuid::parse_str(LOCAL).unwrap(), verifying, dir.clone());
        if factory {
            config.selector_factory = Some(Arc::new(|decision| Arc::new(decision.clone())));
        }
        if capability {
            config.known_extensions.insert(DIRECT_TARGETS.into());
        }
        let mut harness = test_runtime_with_config(signing, config);
        let excluded = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = excluded.local_addr().unwrap().port();
        let mut one = candidate_rule(free_port().await);
        one.targets.truncate(1);
        one.rule_id = RULE_B.into();
        drop(excluded);
        let mut full = full_with_epoch("direct", 1, vec![candidate_rule(port), one]);
        sign_full(&mut full, &harness.signing);
        let report = harness
            .runtime
            .apply_full_snapshot(&full, now_unix())
            .await
            .unwrap();
        let status = |id: &str| {
            report
                .statuses
                .iter()
                .find(|s| s.rule_id == id)
                .unwrap()
                .sync_state
        };
        assert_eq!(status(RULE_A), i32::from(SyncState::Failed));
        assert_eq!(status(RULE_B), i32::from(SyncState::Applied));
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
        assert!(
            harness
                .runtime
                .route_decision(Uuid::parse_str(RULE_A).unwrap())
                .is_none()
        );
        // Shutdown flushes traffic only. Persisting this version makes a late snapshot write a no-op.
        harness.runtime.persist_report_sync(&report).unwrap();
        harness.runtime.shutdown_and_flush().await.unwrap();
        drop(harness);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn legacy_receivers_do_not_inherit_first_target_authority() {
    let dir = temp_dir("legacy-direct");
    let mut harness = test_runtime(dir.clone());
    let mut spec = candidate_rule(free_port().await);
    spec.hops.push(HopSpec {
        node_id: NODE_X.into(),
        scheme: "tls".into(),
        endpoint: "hop.example.org:443".into(),
        ..Default::default()
    });
    let mut full = full_with_epoch("direct", 1, vec![spec]);
    full.egress_policies.push(EgressRulePolicy {
        rule_id: RULE_A.into(),
        version: 1,
        lifecycle_state: RouteLifecycleState::Active.into(),
        ..Default::default()
    });
    sign_full(&mut full, &harness.signing);
    let report = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));
    let receiver = harness.runtime.tunnel_policy_for(&report.generation);
    assert_eq!(receiver.egress_entry_count(), 0);
    assert_eq!(receiver.relay_entry_count(), 0);
    harness.runtime.persist_report_sync(&report).unwrap();
    harness.runtime.shutdown_and_flush().await.unwrap();
    drop(harness);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn direct_bind_ip_changes_invalidate_the_cached_rule_and_preserve_global_default() {
    use relvo_agent::runtime::compile::{CompileParams, RuleCache, compile_snapshot};
    use relvo_agent::snapshot::state::apply_full;
    let mut cache = RuleCache::new();
    let (signing, verifying) = panel();
    let params = CompileParams {
        metrics_for: &|_| Arc::new(RuleMetrics::default()),
        direct_options: relvo_core::sockopt::SocketOptions {
            bind_ip: Some("192.0.2.10".parse().unwrap()),
            ..Default::default()
        },
    };
    let mut rule = candidate_rule(2021);
    rule.targets.truncate(1);
    rule.protocol = Protocol::TcpUdp.into();
    for (version, ip) in [
        (1, None),
        (2, Some("192.0.2.11")),
        (3, Some("192.0.2.12")),
        (4, None),
        (5, Some("invalid")),
    ] {
        let mut full = full_with_epoch("bind", version, vec![rule.clone()]);
        full.egress_policies.push(EgressRulePolicy {
            rule_id: RULE_A.into(),
            version,
            egress_bind_ip: ip.map(str::to_owned),
            ..Default::default()
        });
        sign_full(&mut full, &signing);
        let hash = verify_full(&full, &verifying, &VerifyOptions::default(), now_unix()).unwrap();
        let view = apply_full(None, &full, hash).unwrap();
        let compiled = compile_snapshot(&view.generation, &params, &mut cache);
        if ip == Some("invalid") {
            assert!(compiled.rules.is_empty());
            assert!(matches!(
                compiled.outcomes[0].status,
                relvo_agent::runtime::CompileStatus::Failed(_)
            ));
            assert!(cache.is_empty());
        } else {
            assert_eq!(compiled.rules[0].version, version);
            assert_eq!(
                compiled.rules[0].tcp.direct_options.bind_ip,
                Some(ip.unwrap_or("192.0.2.10").parse().unwrap())
            );
        }
    }
}
