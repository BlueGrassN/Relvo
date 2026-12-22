use super::*;
use relvo_proto::v1::{MatcherType, TunnelAssignment, TunnelRole};

fn named(port: u16, name: &str) -> RuleSpec {
    RuleSpec {
        matcher_type: MatcherType::TlsSni.into(),
        match_sni: name.into(),
        protocol: Protocol::Tcp.into(),
        listen_addr: "127.0.0.1".into(),
        listen_port_start: port.into(),
        listen_port_end: port.into(),
        port_map_mode: PortMapMode::PortToPort.into(),
        targets: vec![TargetSpec {
            host: "10.77.8.1".into(),
            allow_private_lan: true,
            port: 9,
            weight: 1,
            dns_policy: DnsPolicy::System.into(),
        }],
        ..minimal_rule(RULE_A, 1)
    }
}

#[tokio::test]
async fn signed_exact_names_share_one_tcp_port() {
    let (mut harness, _peer) = udp_metrics::tls_pair().await;
    let port = free_port().await;
    let a = named(port, "one.example");
    let mut b = named(port, "TWO.example");
    b.rule_id = RULE_B.into();
    let mut full = full_with_epoch("epoch", 1, vec![a, b]);
    sign_full(&mut full, &harness.signing);
    let report = harness
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert_eq!(report.statuses.len(), 2);
    for status in report.statuses {
        assert_eq!(
            status.sync_state,
            i32::from(SyncState::Applied),
            "{:?}",
            status.error
        );
        assert_eq!(status.actual_listen_port, u32::from(port));
    }
}

#[tokio::test]
async fn invalid_matchers_never_become_plain_port_listeners() {
    let port = free_port().await;
    let exact = named(port, "one.example");
    let mut port_match = exact.clone();
    port_match.matcher_type = MatcherType::Port.into();
    let mut udp = exact.clone();
    udp.protocol = Protocol::Udp.into();
    let mut tunnel = exact;
    tunnel.hops = vec![HopSpec {
        node_id: NODE_X.into(),
        scheme: "tls".into(),
        endpoint: "127.0.0.1:9".into(),
        ..Default::default()
    }];
    tunnel.tunnel_assignment = Some(TunnelAssignment {
        recipient_node_id: LOCAL.into(),
        role: TunnelRole::Ingress.into(),
        ..Default::default()
    });
    local_stage(&mut tunnel);
    for rule in [
        named(port, "*.example"),
        named(port, ""),
        port_match,
        udp,
        tunnel,
    ] {
        let (mut harness, _peer) = udp_metrics::tls_pair().await;
        let mut full = full_with_epoch("epoch", 1, vec![rule]);
        if !full.rules[0].hops.is_empty() {
            full.required_extensions = vec![
                relvo_proto::stage::CAPABILITY.into(),
                relvo_proto::SIGNED_TUNNEL_ROLE_CAPABILITY.into(),
            ];
        }
        sign_full(&mut full, &harness.signing);
        let report = harness
            .runtime
            .apply_full_snapshot(&full, now_unix())
            .await
            .unwrap();
        assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));
        let message = &report.statuses[0].error.as_ref().unwrap().message;
        let expected = if full.rules[0].hops.is_empty() {
            "SNI"
        } else {
            "matcher"
        };
        assert!(message.contains(expected), "{message}");
        assert!(TcpListener::bind(("127.0.0.1", port)).await.is_ok());
        assert!(
            tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .is_ok()
        );
    }
}

#[tokio::test]
async fn an_unavailable_guard_extension_cannot_downgrade_to_exact_matching() {
    let (mut harness, _peer) = udp_metrics::tls_pair().await;
    let port = free_port().await;
    let mut rule = named(port, "one.example");
    let key = "fixture.inspection.v1";
    let guard = rule.guard.get_or_insert_with(GuardPolicy::default);
    guard.pro_extensions.insert(key.into(), vec![1]);
    let mut full = full_with_epoch("epoch", 1, vec![rule]);
    for required in [vec![], vec![key.to_owned()]] {
        full.required_extensions = required;
        sign_full(&mut full, &harness.signing);
        assert!(
            harness
                .runtime
                .apply_full_snapshot(&full, now_unix())
                .await
                .is_err()
        );
        assert!(TcpListener::bind(("127.0.0.1", port)).await.is_ok());
    }
}
