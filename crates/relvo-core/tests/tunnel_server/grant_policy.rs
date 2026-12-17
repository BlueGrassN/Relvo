use relvo_core::tunnel_server::GrantBudget;
use relvo_transport::frame::DEFAULT_HOP_TTL;

struct MeteredGrant;

#[async_trait]
impl PeerGrantVerifier for MeteredGrant {
    async fn verify_grant(
        &self,
        grant_id: Uuid,
        proof: &[u8],
        rule_id: Uuid,
    ) -> Result<VerifiedPeerGrant, CoreError> {
        let mut verified = AcceptGrant.verify_grant(grant_id, proof, rule_id).await?;
        verified.max_speed_bps = Some(64);
        Ok(verified)
    }
}

fn budgeted_server(budget: Option<GrantBudget>) -> TunnelServerModule {
    let budgets = budget
        .into_iter()
        .map(|b| (Uuid::from_u128(99), Arc::new(b)))
        .collect();
    server(Policy {
        egress: Some(egress("127.0.0.1", 9)),
        ..Policy::default()
    })
    .with_grant_verifier(Some(Arc::new(MeteredGrant)))
    .with_grant_budgets(budgets)
}

#[tokio::test]
async fn authenticated_grants_require_a_live_budget_consistent_with_verifier() {
    let invalid = [
        None,
        Some(GrantBudget::new(0, 64, i64::MAX)),
        Some(GrantBudget::new(100, 0, i64::MAX)),
        Some(GrantBudget::new(100, 65, i64::MAX)),
        Some(GrantBudget::new(100, 64, 0)),
    ];
    for budget in invalid {
        let error = rejected(budgeted_server(budget), grant_frame()).await;
        assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("grant")));
    }
}

#[tokio::test]
async fn single_tcp_hop_with_standard_ttl_still_runs_the_egress_guard() {
    let server = budgeted_server(Some(GrantBudget::new(100, 64, i64::MAX)));
    let mut frame = grant_frame();
    frame.hop_ttl = DEFAULT_HOP_TTL;
    let error = rejected(server.clone(), frame.clone()).await;
    assert!(matches!(error, CoreError::BlockedTarget(_)), "{error:?}");

    for cmd in [
        FrameCmd::UdpStream,
        FrameCmd::DiagThroughput,
        FrameCmd::DiagEcho,
    ] {
        frame.cmd = cmd;
        let error = rejected(server.clone(), frame.clone()).await;
        assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("one-hop TCP")));
    }
    frame.cmd = FrameCmd::TcpConnect;
    frame.remaining_hops.push(NextHopSpec {
        next_node_id: Uuid::nil(),
        scheme_code: 1,
        endpoint: "relay.example.invalid:8443".to_string(),
        via_endpoint: None,
    });
    let error = rejected(server, frame).await;
    assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("one-hop TCP")));
}

#[tokio::test]
async fn an_empty_grant_map_does_not_interfere_with_ordinary_tcp_relays() {
    timeout(DEADLINE, async {
        let next = TcpListener::bind(LOOPBACK).await.unwrap();
        let hop = NextHopSpec {
            next_node_id: Uuid::nil(),
            scheme_code: 1,
            endpoint: next.local_addr().unwrap().to_string(),
            via_endpoint: None,
        };
        let server = server(Policy {
            relay: Some(approved_hop(&hop)),
            ..Default::default()
        })
        .with_grant_budgets(HashMap::default());
        let listener = server.listen(&listener_config()).await.unwrap();
        let mut client = TcpStream::connect(registered_addr(&listener))
            .await
            .unwrap();
        let task = server.accept(&listener).await.unwrap();
        let mut frame = header("example.invalid:443");
        frame.hop_ttl = DEFAULT_HOP_TTL;
        frame.remaining_hops.push(hop);
        write_header(&mut client, &frame).await.unwrap();
        client.write_all(b"ordinary").await.unwrap();
        client.shutdown().await.unwrap();
        let (mut downstream, _) = next.accept().await.unwrap();
        let forwarded = read_header(&mut downstream).await.unwrap();
        assert!(forwarded.grant.is_none());
        let mut payload = Vec::new();
        downstream.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"ordinary");
        downstream.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
