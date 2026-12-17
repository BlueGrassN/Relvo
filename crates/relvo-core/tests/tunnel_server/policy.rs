#[derive(Default)]
struct Policy {
    relay: Option<(Uuid, TunnelEndpoint)>,
    egress: Option<EgressPolicy>,
    echo: bool,
    peer_node_ids: Arc<std::sync::Mutex<Vec<Option<Uuid>>>>,
}

#[async_trait]
impl TunnelPolicy for Policy {
    fn relay(
        &self,
        _: SocketAddr,
        peer_node_id: Option<Uuid>,
        frame: &RvFrameHeader,
    ) -> Option<(Uuid, &TunnelEndpoint)> {
        self.peer_node_ids.lock().unwrap().push(peer_node_id);
        let (node, endpoint) = self.relay.as_ref()?;
        (frame.rule_id == RULE).then_some((*node, endpoint))
    }

    fn egress(
        &self,
        _: SocketAddr,
        peer_node_id: Option<Uuid>,
        _: &RvFrameHeader,
    ) -> Option<&EgressPolicy> {
        self.peer_node_ids.lock().unwrap().push(peer_node_id);
        self.egress.as_ref()
    }

    async fn diagnostic(
        &self,
        mut diag: relvo_core::tunnel_server::diagnostic::AcceptedDiag<'_>,
    ) -> Result<(), CoreError> {
        self.peer_node_ids.lock().unwrap().push(diag.peer_node_id());
        let peer = diag.peer();
        let frame = diag.header();
        if !self.echo
            || !peer.ip().is_loopback()
            || frame.rule_id != RULE
            || frame.cmd != FrameCmd::DiagEcho
            || frame.target != "loopback-scope"
        {
            return Err(CoreError::PolicyDenied(
                "unapproved diagnostic scope".into(),
            ));
        }
        assert_eq!(frame.hop_ttl, 0);
        let stream = diag.stream();
        let mut payload = [0; 4];
        stream.read_exact(&mut payload).await?;
        stream.write_all(&payload).await?;
        stream.shutdown().await?;
        Ok(())
    }
}

fn server(policy: Policy) -> TunnelServerModule {
    server_with_dns(policy, DnsResolver::new().unwrap())
}

fn server_with_dns(policy: Policy, dns: DnsResolver) -> TunnelServerModule {
    let mut transports = TransportRegistry::new();
    transports.register(Arc::new(RawTransportModule));
    TunnelServerModule::new(transports, dns, Arc::new(policy), None)
}

fn approved_hop(hop: &NextHopSpec) -> (Uuid, TunnelEndpoint) {
    let endpoint = TunnelEndpoint {
        scheme: "raw".into(),
        endpoint: hop.endpoint.clone(),
        via_endpoint: hop.via_endpoint.clone(),
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    };
    // Raw transports can never report an authenticated peer_node_id, so
    // the approved binding for a raw endpoint is nil (see
    // `relay_uses_approved_via_and_preserves_target_and_later_hop`).
    (Uuid::nil(), endpoint)
}

fn listener_config() -> ListenerConfig {
    ListenerConfig {
        scheme: "raw".into(),
        listen_addr: LOOPBACK.parse().unwrap(),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    }
}

fn registered_addr(listener: &TunnelListener) -> SocketAddr {
    match listener {
        TunnelListener::Transport(listener) => listener.local_addr().unwrap(),
        TunnelListener::Raw(_) => panic!("expected registered listener"),
    }
}

struct RejectingRaw;

#[async_trait]
impl TransportFactory for RejectingRaw {
    fn scheme(&self) -> &'static str {
        "raw"
    }

    async fn connect(&self, _: &TunnelEndpoint) -> Result<Arc<dyn TunnelSession>, TransportError> {
        Err(TransportError::Unsupported)
    }

    async fn listen(&self, _: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        Err(TransportError::InvalidEndpoint(
            "listener rejected by factory".into(),
        ))
    }
}

#[tokio::test]
async fn raw_listener_honors_registered_factory_rejection() {
    let mut transports = TransportRegistry::new();
    transports.register(Arc::new(RawTransportModule));
    transports.register(Arc::new(RejectingRaw));
    let server = TunnelServerModule::new(
        transports,
        DnsResolver::new().unwrap(),
        Arc::new(Policy::default()),
        None,
    );
    assert!(matches!(
        server.listen(&listener_config()).await,
        Err(CoreError::Transport(TransportError::InvalidEndpoint(reason)))
            if reason == "listener rejected by factory"
    ));
}

#[tokio::test]
async fn built_in_raw_listener_rejects_tls_options() {
    let server = server(Policy::default());
    let mut config = listener_config();
    config.tls_server_name = Some("tunnel.example.invalid".into());
    assert!(matches!(
        server.listen(&config).await,
        Err(CoreError::Transport(TransportError::InvalidEndpoint(reason)))
            if reason.contains("TLS server name")
    ));
}

fn header(target: impl Into<String>) -> RvFrameHeader {
    RvFrameHeader {
        flags: 0,
        hop_ttl: 1,
        rule_id: RULE,
        cmd: FrameCmd::TcpConnect,
        remaining_hops: Vec::new(),
        target: target.into(),
        grant: None,
    }
}

fn egress(host: &str, port: u16) -> EgressPolicy {
    EgressPolicy {
        rule: EgressRulePolicy {
            rule_id: RULE.to_string(),
            lifecycle_state: RouteLifecycleState::Active.into(),
            ..Default::default()
        },
        target: TargetEndpoint {
            host: host.into(),
            port,
            weight: 1,
            dns_policy: DnsPolicy::Unspecified,
            allow_private_lan: true,
        },
        egress_bind_ip: None,
        proxy: None,
    }
}

async fn rejected(server: TunnelServerModule, frame: RvFrameHeader) -> CoreError {
    timeout(DEADLINE, async move {
        let listener = server.listen(&listener_config()).await.unwrap();
        let addr = registered_addr(&listener);
        let handler = tokio::spawn(async move { server.accept(&listener).await });
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client, &frame).await.unwrap();
        handler.await.unwrap().unwrap().await.unwrap().unwrap_err()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn relay_uses_approved_via_and_preserves_target_and_later_hop() {
    timeout(DEADLINE, async {
        let next = TcpListener::bind(LOOPBACK).await.unwrap();
        let hop = NextHopSpec {
            next_node_id: Uuid::nil(),
            scheme_code: 1,
            endpoint: "relay.example.invalid:8000".into(),
            via_endpoint: Some(next.local_addr().unwrap().to_string()),
        };
        let later = NextHopSpec {
            next_node_id: Uuid::from_u128(18),
            scheme_code: 2,
            endpoint: "exit.example.invalid:8000".into(),
            via_endpoint: None,
        };
        let peer_node_ids = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server = server(Policy {
            relay: Some(approved_hop(&hop)),
            peer_node_ids: Arc::clone(&peer_node_ids),
            ..Default::default()
        });
        let listener = server.listen(&listener_config()).await.unwrap();
        let addr = registered_addr(&listener);
        let handler = tokio::spawn(async move { server.accept(&listener).await });
        let mut frame = header("MiXeD.Case.example.invalid.:443");
        frame.hop_ttl = 3;
        frame.remaining_hops = vec![hop, later.clone()];
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client, &frame).await.unwrap();
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();

        let (mut downstream, _) = next.accept().await.unwrap();
        frame.hop_ttl = 2;
        frame.remaining_hops = vec![later];
        assert_eq!(read_header(&mut downstream).await.unwrap(), frame);
        let mut request = Vec::new();
        downstream.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");
        downstream.write_all(b"response").await.unwrap();
        downstream.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        handler.await.unwrap().unwrap().await.unwrap().unwrap();
        // Raw transports verify no node identity; the None must be passed
        // through to policy instead of being dropped at the session layer.
        assert_eq!(&*peer_node_ids.lock().unwrap(), &[None]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn absent_egress_policy_fails_closed() {
    let error = rejected(server(Policy::default()), header("127.0.0.1:3000")).await;
    assert!(matches!(error, CoreError::RouteNotFound(RULE)));
}

#[tokio::test]
async fn active_egress_rule_cannot_connect_to_mapped_loopback() {
    let target = TcpListener::bind(LOOPBACK).await.unwrap();
    let port = target.local_addr().unwrap().port();
    let policy = Policy {
        egress: Some(egress("::ffff:127.0.0.1", port)),
        ..Default::default()
    };
    let error = rejected(server(policy), header(format!("[::ffff:127.0.0.1]:{port}"))).await;
    assert!(matches!(error, CoreError::BlockedTarget(_)));
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn active_udp_egress_rule_cannot_connect_to_loopback() {
    let target = UdpSocket::bind(LOOPBACK_V6).await.unwrap();
    let addr = target.local_addr().unwrap();
    let policy = Policy {
        egress: Some(egress("::1", addr.port())),
        ..Default::default()
    };
    let mut frame = header(addr.to_string());
    frame.cmd = FrameCmd::UdpStream;
    let error = rejected(server(policy), frame).await;
    assert!(matches!(error, CoreError::BlockedTarget(_)));
}

#[tokio::test]
async fn relay_rejects_exhausted_ttl_and_unapproved_via_before_connecting() {
    let next = TcpListener::bind(LOOPBACK).await.unwrap();
    let hop = NextHopSpec {
        next_node_id: Uuid::nil(),
        scheme_code: 1,
        endpoint: next.local_addr().unwrap().to_string(),
        via_endpoint: None,
    };
    let policy = || Policy {
        relay: Some(approved_hop(&hop)),
        ..Default::default()
    };
    let mut frame = header("unchanged.example.invalid.:443");
    frame.remaining_hops.push(hop.clone());
    let error = rejected(server(policy()), frame.clone()).await;
    assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("TTL")));

    frame.hop_ttl = 2;
    frame.remaining_hops[0].via_endpoint = Some(hop.endpoint.clone());
    let error = rejected(server(policy()), frame).await;
    assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("approved route")));
    assert!(
        timeout(Duration::from_millis(50), next.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn raw_relay_returning_non_nil_node_is_denied_before_dial() {
    // Nil raw relay succeeds: covered by
    // `relay_uses_approved_via_and_preserves_target_and_later_hop`
    // (`approved_hop` returns `Uuid::nil()` for raw). Here the approved
    // node matches the frame hop, so only the nil convention can deny it.
    let next = TcpListener::bind(LOOPBACK).await.unwrap();
    let hop = NextHopSpec {
        next_node_id: Uuid::from_u128(17),
        scheme_code: 1,
        endpoint: next.local_addr().unwrap().to_string(),
        via_endpoint: None,
    };
    let endpoint = TunnelEndpoint {
        scheme: "raw".into(),
        endpoint: hop.endpoint.clone(),
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        auth_credential: None,
        pro_extensions: HashMap::new(),
    };
    let policy = Policy {
        relay: Some((Uuid::from_u128(17), endpoint)),
        ..Default::default()
    };
    let mut frame = header("unchanged.example.invalid.:443");
    frame.hop_ttl = 2;
    frame.remaining_hops.push(hop);
    let error = rejected(server(policy), frame).await;
    assert!(
        matches!(&error, CoreError::PolicyDenied(reason) if reason.contains("nil convention")),
        "{error:?}"
    );
    assert!(
        timeout(Duration::from_millis(50), next.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn oversized_header_is_rejected_without_waiting_for_its_body() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = server(Policy::default());
        let handler =
            tokio::spawn(async move { server.accept(&TunnelListener::Raw(listener)).await });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut bytes = Vec::new();
        write_header(&mut bytes, &header("x")).await.unwrap();
        bytes.truncate(bytes.len() - 3);
        bytes.extend_from_slice(&513u16.to_be_bytes());
        client.write_all(&bytes).await.unwrap();
        let error = handler.await.unwrap().unwrap().await.unwrap().unwrap_err();
        assert!(matches!(
            error,
            CoreError::Transport(TransportError::Protocol(reason)) if reason.contains("513")
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn final_egress_resolves_domain_against_local_dns_then_blocks_loopback() {
    use hickory_resolver::TokioResolver;
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::rdata::{A, AAAA};
    use hickory_resolver::proto::rr::{RData, Record, RecordType};

    let target = TcpListener::bind(LOOPBACK).await.unwrap();
    let dns = UdpSocket::bind(LOOPBACK).await.unwrap();
    let addr = dns.local_addr().unwrap();
    let mut nameserver = NameServerConfig::udp(addr.ip());
    nameserver.connections[0].port = addr.port();
    let config = ResolverConfig::from_name_servers(vec![nameserver]);
    let resolver = DnsResolver::from_builder(TokioResolver::builder_with_config(
        config,
        TokioRuntimeProvider::default(),
    ))
    .unwrap();
    let resolver_fixture = tokio::spawn(async move {
        let mut buffer = [0; 512];
        for _ in 0..2 {
            let (length, peer) = dns.recv_from(&mut buffer).await.unwrap();
            let request = Message::from_vec(&buffer[..length]).unwrap();
            let query = &request.queries[0];
            assert!(
                query
                    .name()
                    .to_ascii()
                    .eq_ignore_ascii_case("target.example.com.")
            );
            let answer = match query.query_type() {
                RecordType::A => RData::A(A::new(127, 0, 0, 1)),
                RecordType::AAAA => RData::AAAA(AAAA(std::net::Ipv6Addr::LOCALHOST)),
                kind => panic!("unexpected DNS query type {kind}"),
            };
            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(query.name().clone(), 60, answer));
            dns.send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let host = "TaRgEt.example.com.";
    let port = target.local_addr().unwrap().port();
    let policy = Policy {
        egress: Some(egress(host, port)),
        ..Default::default()
    };
    let error = rejected(
        server_with_dns(policy, resolver),
        header(format!("{host}:{port}")),
    )
    .await;
    assert!(
        matches!(&error, CoreError::BlockedTarget(reason) if reason.contains("SSRF")),
        "{error:?}"
    );
    timeout(DEADLINE, resolver_fixture).await.unwrap().unwrap();
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn wrong_rule_inactive_rule_and_disallowed_ports_are_rejected() {
    let run = |policy, frame| {
        rejected(
            server(Policy {
                egress: Some(policy),
                ..Default::default()
            }),
            frame,
        )
    };
    let mut frame = header("127.0.0.1:25");
    frame.rule_id = Uuid::from_u128(43);
    let error = run(egress("127.0.0.1", 25), frame).await;
    assert!(
        matches!(error, CoreError::PolicyDenied(reason) if reason.contains("does not match rule"))
    );

    let mut inactive = egress("127.0.0.1", 25);
    inactive.rule.lifecycle_state = RouteLifecycleState::Unspecified.into();
    let error = run(inactive, header("127.0.0.1:25")).await;
    assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("inactive")));

    let error = run(egress("127.0.0.1", 25), header("127.0.0.1:25")).await;
    assert!(matches!(error, CoreError::BlockedTarget(reason) if reason.contains("25")));
    let error = run(egress("127.0.0.1", 0), header("127.0.0.1:0")).await;
    assert!(matches!(error, CoreError::BlockedTarget(reason) if reason.contains("port 0")));
    let error = run(egress("127.0.0.1", 25), header("127.0.0.1:1234")).await;
    assert!(
        matches!(error, CoreError::PolicyDenied(reason) if reason.contains("authorized egress route"))
    );
}

#[tokio::test]
async fn outbound_proxy_requires_metadata_and_compatible_command() {
    let run = |policy, frame| {
        rejected(
            server(Policy {
                egress: Some(policy),
                ..Default::default()
            }),
            frame,
        )
    };
    let mut frame = header("127.0.0.1:9000");
    let configured = |metadata| {
        let mut policy = egress("127.0.0.1", 9000);
        policy.rule.outbound_proxy_proto = OutboundProxyProto::TcpStream.into();
        policy.proxy = metadata;
        policy
    };
    let error = run(configured(None), frame.clone()).await;
    assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("metadata")));

    let approved = Some(ShouldSendPp);
    let error = run(configured(approved), frame.clone()).await;
    assert!(matches!(error, CoreError::BlockedTarget(_)), "{error:?}");

    frame.cmd = FrameCmd::UdpStream;
    let error = run(configured(approved), frame.clone()).await;
    assert!(
        matches!(error, CoreError::PolicyDenied(reason) if reason.contains("mode for command"))
    );

    for unsupported in [2, 3, 4, 13] {
        let mut policy = configured(approved);
        policy.rule.outbound_proxy_proto = unsupported;
        let error = run(policy, frame.clone()).await;
        assert!(
            matches!(error, CoreError::PolicyDenied(reason) if reason.contains("unsupported Proxy Protocol mode"))
        );
    }

    frame.flags = FLAG_PROXY_PROTO;
    let error = run(configured(approved), frame).await;
    assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("flags")));
}

struct AcceptGrant;

#[async_trait]
impl PeerGrantVerifier for AcceptGrant {
    async fn verify_grant(
        &self,
        grant_id: Uuid,
        _proof: &[u8],
        rule_id: Uuid,
    ) -> Result<VerifiedPeerGrant, CoreError> {
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap_or(i64::MAX);
        Ok(VerifiedPeerGrant {
            grant_id,
            issuer_panel_id: "test-panel".to_owned(),
            subject_rule_id: Some(rule_id),
            max_speed_bps: None,
            expires_at_unix: now + 3600,
        })
    }
}

struct RejectGrant;

#[async_trait]
impl PeerGrantVerifier for RejectGrant {
    async fn verify_grant(
        &self,
        _grant_id: Uuid,
        _proof: &[u8],
        _rule_id: Uuid,
    ) -> Result<VerifiedPeerGrant, CoreError> {
        Err(CoreError::InvalidGrant("bad proof".to_owned()))
    }
}

fn grant_frame() -> RvFrameHeader {
    let mut frame = header("127.0.0.1:9");
    frame.flags = FLAG_HAS_GRANT;
    frame.grant = Some(GrantAuth {
        grant_id: Uuid::from_u128(99),
        proof: vec![0xAA; 8],
    });
    frame
}

#[tokio::test]
async fn grant_requires_budget_even_with_verifier() {
    let server = server(Policy::default()).with_grant_verifier(Some(Arc::new(AcceptGrant)));
    let error = rejected(server, grant_frame()).await;
    assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("budget")));
}

#[tokio::test]
async fn grant_frame_denied_without_verifier_on_verifier_error_and_bad_flags() {
    let error = rejected(server(Policy::default()), grant_frame()).await;
    assert!(
        matches!(error, CoreError::PolicyDenied(ref r) if r.contains("no grant verifier")),
        "{error:?}"
    );
    let rejecting = server(Policy::default()).with_grant_verifier(Some(Arc::new(RejectGrant)));
    let error = rejected(rejecting, grant_frame()).await;
    assert!(matches!(error, CoreError::InvalidGrant(_)), "{error:?}");
    let mut frame = grant_frame();
    frame.flags = FLAG_HAS_GRANT | FLAG_PROXY_PROTO;
    let error = rejected(
        server(Policy::default()).with_grant_verifier(Some(Arc::new(AcceptGrant))),
        frame,
    )
    .await;
    assert!(
        matches!(error, CoreError::PolicyDenied(ref r) if r.contains("flags")),
        "{error:?}"
    );
}

#[tokio::test]
async fn outbound_proxy_header_written_at_egress_before_payload() {
    timeout(DEADLINE, async {
        // Loopback targets are SSRF-blocked by design even with
        // allow_private_lan, so dial the primary LAN address (found
        // via a UDP connect probe; no packets are sent) with the
        // listener bound on all interfaces.
        let target = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let probe = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        probe.connect("8.8.8.8:80").await.unwrap();
        let lan_ip = probe.local_addr().unwrap().ip();
        assert!(
            !lan_ip.is_loopback(),
            "requires a non-loopback local address"
        );
        let target_addr = SocketAddr::new(lan_ip, port);
        let mut egress = egress(&lan_ip.to_string(), port);
        egress.rule.outbound_proxy_proto = 10;
        egress.proxy = Some(ShouldSendPp);
        let server = server(Policy {
            egress: Some(egress),
            ..Default::default()
        });
        let listener = server.listen(&listener_config()).await.unwrap();
        let addr = registered_addr(&listener);
        let handler = tokio::spawn(async move { server.accept(&listener).await });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let source = client.local_addr().unwrap();
        write_header(&mut client, &header(target_addr.to_string()))
            .await
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let (mut downstream, _) = target.accept().await.unwrap();
        let expected = encode_ppv2(source, target_addr).unwrap();
        let mut prefix = vec![0u8; expected.len()];
        downstream.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, expected.as_ref());
        let mut payload = [0u8; 5];
        downstream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"hello");
        downstream.write_all(b"reply").await.unwrap();
        downstream.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"reply");
        handler.await.unwrap().unwrap().await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn raw_accept_dispatches_only_approved_diagnostic_scope() {
    let policy = || Policy {
        echo: true,
        ..Default::default()
    };
    let mut frame = header("loopback-scope");
    frame.cmd = FrameCmd::DiagEcho;
    timeout(DEADLINE, async {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = server(policy());
        let handler =
            tokio::spawn(async move { server.accept(&TunnelListener::Raw(listener)).await });
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client, &frame).await.unwrap();
        client.write_all(b"echo").await.unwrap();
        let mut payload = Vec::new();
        client.read_to_end(&mut payload).await.unwrap();
        assert_eq!(&payload, b"echo");
        handler.await.unwrap().unwrap().await.unwrap().unwrap();
    })
    .await
    .unwrap();

    frame.cmd = FrameCmd::DiagThroughput;
    let error = rejected(server(policy()), frame).await;
    assert!(matches!(error, CoreError::PolicyDenied(reason) if reason.contains("scope")));
}

#[tokio::test]
async fn accept_spawns_handle_so_second_connection_runs_while_first_is_open() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = server(Policy {
            echo: true,
            ..Default::default()
        });
        let tunnel = TunnelListener::Raw(listener);
        let mut frame = header("loopback-scope");
        frame.cmd = FrameCmd::DiagEcho;

        // First client connects (kernel backlog) and sends only the header,
        // so its diagnostic handle blocks waiting for the payload.
        let mut client1 = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client1, &frame).await.unwrap();
        let handle1 = server.accept(&tunnel).await.unwrap();
        assert!(!handle1.is_finished());

        // A second accept returns immediately with a fresh handle instead of
        // waiting for the first connection's lifecycle to end.
        let mut client2 = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client2, &frame).await.unwrap();
        let handle2 = server.accept(&tunnel).await.unwrap();
        client2.write_all(b"echo").await.unwrap();
        let mut payload2 = Vec::new();
        client2.read_to_end(&mut payload2).await.unwrap();
        assert_eq!(&payload2, b"echo");
        assert!(!handle1.is_finished());

        client1.write_all(b"data").await.unwrap();
        let mut payload1 = Vec::new();
        client1.read_to_end(&mut payload1).await.unwrap();
        assert_eq!(&payload1, b"data");
        handle1.await.unwrap().unwrap();
        handle2.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrency_limit_waits_for_a_permit_before_spawning() {
    timeout(DEADLINE, async {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = server(Policy {
            echo: true,
            ..Default::default()
        })
        .with_concurrency_limit(1);
        let tunnel = TunnelListener::Raw(listener);
        let mut frame = header("loopback-scope");
        frame.cmd = FrameCmd::DiagEcho;

        let mut client1 = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client1, &frame).await.unwrap();
        let handle1 = server.accept(&tunnel).await.unwrap();
        assert!(!handle1.is_finished());

        let server2 = server.clone();
        let accept2 = tokio::spawn(async move { server2.accept(&tunnel).await });
        let mut client2 = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client2, &frame).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !accept2.is_finished(),
            "second accept must wait for the concurrency permit"
        );

        client1.write_all(b"data").await.unwrap();
        let mut payload1 = Vec::new();
        client1.read_to_end(&mut payload1).await.unwrap();
        assert_eq!(&payload1, b"data");
        handle1.await.unwrap().unwrap();

        let handle2 = accept2.await.unwrap().unwrap();
        client2.write_all(b"echo").await.unwrap();
        let mut payload2 = Vec::new();
        client2.read_to_end(&mut payload2).await.unwrap();
        assert_eq!(&payload2, b"echo");
        handle2.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn configured_idle_timeout_closes_quiet_relay() {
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
        .with_idle_timeout(Some(Duration::from_millis(150)));
        let listener = server.listen(&listener_config()).await.unwrap();
        let addr = registered_addr(&listener);
        let handler = tokio::spawn(async move { server.accept(&listener).await });
        let mut frame = header("idle.example.invalid.:443");
        frame.hop_ttl = 2;
        frame.remaining_hops.push(hop);
        let mut client = TcpStream::connect(addr).await.unwrap();
        write_header(&mut client, &frame).await.unwrap();
        let (mut downstream, _) = next.accept().await.unwrap();
        let _ = read_header(&mut downstream).await.unwrap();

        // No payload flows in either direction, so the idle deadline must
        // close the relay instead of holding both sides open forever.
        let mut byte = [0; 1];
        assert_eq!(
            timeout(DEADLINE, downstream.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let error = handler.await.unwrap().unwrap().await.unwrap().unwrap_err();
        assert!(
            matches!(&error, CoreError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut),
            "{error:?}"
        );
        client.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn admitted_relay_survives_keep_then_closes_on_force_across_generation_boundaries() {
    use relvo_core::tunnel_server::admission::TunnelAdmissionControl;

    timeout(DEADLINE, async {
        let mut generations = TunnelAdmissionControl::default();
        let next = TcpListener::bind(LOOPBACK).await.unwrap();
        let hop = NextHopSpec {
            next_node_id: Uuid::nil(),
            scheme_code: 1,
            endpoint: next.local_addr().unwrap().to_string(),
            via_endpoint: None,
        };
        let metrics = Arc::new(relvo_core::metrics::RuleMetrics::default());
        let meters = metrics.clone();
        let relay = server(Policy {
            relay: Some(approved_hop(&hop)),
            ..Default::default()
        })
        .with_admission(generations.stamp())
        .with_metrics_for(Some(Arc::new(move |_| meters.clone())));
        let bound = relay.listen(&listener_config()).await.unwrap();
        let addr = registered_addr(&bound);
        let mut client = TcpStream::connect(addr).await.unwrap();
        let worker = relay.accept(&bound).await.unwrap();
        let mut frame = header("example.invalid:443");
        frame.remaining_hops.push(hop);
        frame.hop_ttl = 2;
        write_header(&mut client, &frame).await.unwrap();
        let (mut downstream, _) = next.accept().await.unwrap();
        read_header(&mut downstream).await.unwrap();

        // A second connection has been accepted but has not requested a route.
        let waiting = TcpStream::connect(addr).await.unwrap();
        let unadmitted = relay.accept(&bound).await.unwrap();
        generations.advance(|_| false);
        let denied = unadmitted.await.unwrap();
        assert!(matches!(denied, Err(CoreError::PolicyDenied(_))));
        drop(waiting);
        // A normal configuration refresh leaves an already admitted stream intact.
        downstream.write_all(b"ok").await.unwrap();
        let mut buf = [0_u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        // A later force cutoff still reaches the flow from two generations ago.
        generations.advance(|id| id == RULE);
        assert!(matches!(
            worker.await.unwrap(),
            Err(CoreError::PolicyDenied(_))
        ));
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        assert_eq!(downstream.read(&mut buf).await.unwrap(), 0);
        assert_eq!(metrics.wire_totals(), (2, 2)); // RV headers never enter the copy meter
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn policy_observes_bound_transport_and_never_frame_scheme() {
    struct AuditScheme(std::sync::Mutex<Vec<String>>);
    impl TunnelPolicy for AuditScheme {
        fn relay_on(
            &self,
            scheme: &str,
            _: SocketAddr,
            _: Option<Uuid>,
            _: &RvFrameHeader,
        ) -> Option<(Uuid, &TunnelEndpoint)> {
            self.0.lock().unwrap().push(scheme.into());
            None
        }
        fn egress_on(
            &self,
            scheme: &str,
            _: SocketAddr,
            _: Option<Uuid>,
            _: &RvFrameHeader,
        ) -> Option<&EgressPolicy> {
            self.0.lock().unwrap().push(scheme.into());
            None
        }
    }
    let observer = Arc::new(AuditScheme(std::sync::Mutex::new(Vec::new())));
    let mut transports = TransportRegistry::new();
    transports.register(Arc::new(RawTransportModule));
    let server = TunnelServerModule::new(
        transports,
        DnsResolver::new().unwrap(),
        observer.clone(),
        None,
    );
    let mut frame = header("example.invalid:443");
    let _egress = rejected(server.clone(), frame.clone()).await;
    frame.hop_ttl = 2;
    frame.remaining_hops.push(NextHopSpec {
        scheme_code: 3,
        next_node_id: Uuid::from_u128(11),
        endpoint: "example.invalid:443".into(),
        via_endpoint: None,
    });
    let _relay = rejected(server, frame).await;
    assert_eq!(observer.0.lock().unwrap().as_slice(), ["raw", "raw"]);
}
