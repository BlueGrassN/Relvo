#[tokio::test]
async fn trusted_proxy_preserves_coalesced_payload_and_both_half_closes() {
    let (receiver, route) = tunnel().await;
    let mut relay = hop("relay.invalid:8433".to_owned());
    relay.via_endpoint = Some("leased-line.invalid:9443".to_owned());
    let mut route = route;
    route.hops.push(relay.clone());
    let guard = Arc::new(GuardModule::new(
        SourceIpPolicy::parse(&["192.0.2.3"], &[]).unwrap(),
        NonZeroU32::new(1),
    ));
    let ingress = ingress(
        TcpConfig {
            proxy_mode: ProxyProtoMode::V1Only,
            trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
            ..TcpConfig::default()
        },
        route,
        guard.clone(),
    );
    let (mut client, _, task) = connect(ingress).await;
    client
        .write_all(b"PROXY TCP4 192.0.2.3 198.51.100.5 34567 443\r\nfirst")
        .await
        .unwrap();
    let (mut upstream, _) = timeout(WAIT, receiver.accept()).await.unwrap().unwrap();
    let frame = timeout(WAIT, read_header(&mut upstream))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.target, format!("{DOMAIN}:443"));
    assert_eq!(frame.remaining_hops.len(), 1);
    assert_eq!(frame.remaining_hops[0].next_node_id, relay.node_id);
    assert_eq!(frame.remaining_hops[0].scheme_code, 1);
    assert_eq!(frame.remaining_hops[0].endpoint, relay.endpoint);
    assert_eq!(frame.remaining_hops[0].via_endpoint, relay.via_endpoint);
    client.write_all(b" second").await.unwrap();
    client.shutdown().await.unwrap();
    let mut payload = Vec::new();
    timeout(WAIT, upstream.read_to_end(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"first second");
    assert_eq!(guard.active_connections(), 1);
    upstream.write_all(b"reply after EOF").await.unwrap();
    upstream.shutdown().await.unwrap();
    payload.clear();
    timeout(WAIT, client.read_to_end(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"reply after EOF");
    finish(task).await.unwrap();
    assert_eq!(guard.active_connections(), 0);
}

#[tokio::test]
async fn actual_socket_peer_controls_proxy_trust() {
    let (receiver, route) = tunnel().await;
    let guard = Arc::new(GuardModule::default());
    let config = TcpConfig {
        proxy_mode: ProxyProtoMode::AutoAccept,
        trusted_proxies: vec!["192.0.2.0/24".parse().unwrap()],
        ..TcpConfig::default()
    };
    let (mut client, _, task) = connect(ingress(config, route, guard.clone())).await;
    let _ = client
        .write_all(b"PROXY TCP4 192.0.2.3 198.51.100.5 34567 443\r\nfixture")
        .await;
    assert!(matches!(
        finish(task).await,
        Err(CoreError::PolicyDenied(_))
    ));
    assert_eq!(guard.active_connections(), 0);
    assert!(
        timeout(Duration::from_millis(50), receiver.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn delayed_first_packet_is_checked_after_the_server_greeting() {
    let (receiver, route) = tunnel().await;
    let mut config = TcpConfig::default();
    config.peek.block_plain_http = true;
    let (mut client, _, task) =
        connect(ingress(config, route, Arc::new(GuardModule::default()))).await;
    let mut upstream = accept_tunnel(&receiver).await;
    upstream.write_all(b"greeting").await.unwrap();
    let mut greeting = [0; 8];
    timeout(WAIT, client.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&greeting, b"greeting");
    sleep(Duration::from_millis(1600)).await;
    client.write_all(b"GE").await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), upstream.read_u8())
            .await
            .is_err()
    );
    client
        .write_all(b"T /fixture HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    assert!(matches!(
        finish(task).await,
        Err(CoreError::PolicyDenied(_))
    ));
    assert_eq!(
        timeout(WAIT, upstream.read_u8())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn require_tls_rejects_before_opening_the_tunnel() {
    let (receiver, route) = tunnel().await;
    let mut config = TcpConfig::default();
    config.peek.require_tls = true;
    let (mut client, _, task) =
        connect(ingress(config, route, Arc::new(GuardModule::default()))).await;
    client.write_all(b"fixture").await.unwrap();
    assert!(matches!(
        finish(task).await,
        Err(CoreError::PolicyDenied(_))
    ));
    assert!(
        timeout(Duration::from_millis(50), receiver.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn direct_egress_blocks_loopback_and_mapped_loopback_with_lan_enabled() {
    let destination = listener().await;
    let target: SocketAddr = destination.local_addr().unwrap();
    for host in ["127.0.0.1", "::ffff:127.0.0.1"] {
        let guard = Arc::new(GuardModule::default());
        let (_, _, task) = connect(ingress(
            TcpConfig::default(),
            route(host, target.port()),
            guard.clone(),
        ))
        .await;
        assert!(matches!(
            finish(task).await,
            Err(CoreError::BlockedTarget(_))
        ));
        assert_eq!(guard.active_connections(), 0);
    }
    assert!(
        timeout(Duration::from_millis(50), destination.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn direct_post_dns_guard_rejects_zero_port_before_dialing() {
    // Use a documentation literal and a mismatched source family so the fixture
    // cannot issue a network connect even if validation regresses.
    let route = route("192.0.2.1", 0);
    let target = route.target.clone().unwrap();
    let mut config = TcpConfig::default();
    config.direct_options.bind_ip = Some(std::net::Ipv6Addr::LOCALHOST.into());
    let guard = Arc::new(GuardModule::default());
    let module = ingress(config, route, guard.clone());
    // Resolution itself rejects port 0 through the shared SSRF helper, and
    // the per-candidate guard rejects it independently; dialing must
    // surface BlockedTarget without ever connecting.
    assert!(matches!(
        module
            .dns
            .resolve_and_validate(&target.host, target.port, target.dns_policy, true, true)
            .await,
        Err(error) if error.to_string().contains("destination port 0")
    ));
    let candidate = "192.0.2.1:0".parse().unwrap();
    assert_eq!(
        validate_resolved_endpoint(candidate, true),
        Err(GuardError::ZeroDestinationPort)
    );
    let (_client, _, task) = connect(module).await;
    assert!(matches!(
        finish(task).await,
        Err(CoreError::BlockedTarget(reason)) if reason == GuardError::ZeroDestinationPort.to_string()
    ));
    assert_eq!(guard.active_connections(), 0);
}

#[tokio::test]
async fn dns_is_used_only_for_direct_routes_and_answers_are_checked() {
    use hickory_resolver::TokioResolver;
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::rdata::{A, AAAA};
    use hickory_resolver::proto::rr::{RData, Record, RecordType};
    use tokio::net::UdpSocket;

    const DNS_NAME: &str = "MiXeD.Target.Example.com.";
    let dns_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = dns_socket.local_addr().unwrap();
    let mut nameserver = NameServerConfig::udp(addr.ip());
    nameserver.connections[0].port = addr.port();
    let config = ResolverConfig::from_name_servers(vec![nameserver]);
    let builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    let resolver = Arc::new(DnsResolver::from_builder(builder).unwrap());
    let with_dns = |route| {
        let mut module = Arc::into_inner(ingress(
            TcpConfig::default(),
            route,
            Arc::new(GuardModule::default()),
        ))
        .unwrap();
        module.dns = resolver.clone();
        Arc::new(module)
    };
    let (receiver, mut tunneled) = tunnel().await;
    tunneled.target.as_mut().unwrap().host = DNS_NAME.to_owned();
    let (_client, cancel, task) = connect(with_dns(tunneled)).await;
    let (mut upstream, _) = timeout(WAIT, receiver.accept()).await.unwrap().unwrap();
    let frame = timeout(WAIT, read_header(&mut upstream))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.target, format!("{DNS_NAME}:443"));
    let mut wire = [0; 1024];
    assert!(
        timeout(Duration::from_millis(50), dns_socket.recv_from(&mut wire))
            .await
            .is_err()
    );
    cancel.cancel();
    finish(task).await.unwrap();

    let destination = listener().await;
    let direct = route(DNS_NAME, destination.local_addr().unwrap().port());
    let (_client, _, task) = connect(with_dns(direct)).await;
    let reply = async {
        for _ in 0..2 {
            let (size, peer) = dns_socket.recv_from(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire[..size]).unwrap();
            let query = &request.queries[0];
            assert!(query.name().to_ascii().eq_ignore_ascii_case(DNS_NAME));
            let record = match query.query_type() {
                RecordType::A => RData::A(A::new(127, 0, 0, 1)),
                RecordType::AAAA => RData::AAAA(AAAA("::1".parse().unwrap())),
                other => panic!("unexpected fixture question {other}"),
            };
            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(query.name().clone(), 60, record));
            dns_socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    };
    timeout(WAIT, reply).await.unwrap();
    assert!(matches!(
        finish(task).await,
        Err(CoreError::BlockedTarget(_))
    ));
    assert!(
        timeout(Duration::from_millis(50), destination.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cancellation_during_first_packet_wait_releases_permit() {
    let (receiver, route) = tunnel().await;
    let guard = Arc::new(GuardModule::new(
        SourceIpPolicy::default(),
        NonZeroU32::new(1),
    ));
    let mut config = TcpConfig::default();
    config.peek.block_bt = true;
    let ingress = ingress(config, route, guard.clone());
    let (mut client, cancel, task) = connect(ingress.clone()).await;
    let mut upstream = accept_tunnel(&receiver).await;
    assert_eq!(guard.active_connections(), 1);
    let (_other, _, rejected) = connect(ingress).await;
    assert!(matches!(
        finish(rejected).await,
        Err(CoreError::PolicyDenied(_))
    ));
    cancel.cancel();
    finish(task).await.unwrap();
    assert_eq!(guard.active_connections(), 0);
    for socket in [&mut client, &mut upstream] {
        assert_eq!(
            timeout(WAIT, socket.read(&mut [0])).await.unwrap().unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn pre_dial_peek_holds_permit_and_admission_does_not_wait_for_payload() {
    const HEADER: &[u8] = b"PROXY TCP4 192.0.2.8 198.51.100.7 9876 443\r\n";
    let (receiver, route) = tunnel().await;
    let guard = Arc::new(GuardModule::new(
        SourceIpPolicy::parse(&[], &["192.0.2.9"]).unwrap(),
        NonZeroU32::new(1),
    ));
    for require_tls in [true, false] {
        let mut config = TcpConfig {
            proxy_mode: ProxyProtoMode::V1Only,
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            peek_for_sni: !require_tls,
            ..TcpConfig::default()
        };
        config.peek.require_tls = require_tls;
        let ingress = ingress(config, route.clone(), guard.clone());
        let admission_wait = Duration::from_secs(1);
        let (mut first, cancel, task) = connect(ingress.clone()).await;
        first.write_all(HEADER).await.unwrap();
        timeout(admission_wait, async {
            while guard.active_connections() == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the first connection must hold a permit even without a ClientHello");

        let (mut second, _, rejected) = connect(ingress.clone()).await;
        second.write_all(HEADER).await.unwrap();
        assert!(matches!(
            timeout(admission_wait, finish(rejected)).await.unwrap(),
            Err(CoreError::PolicyDenied(reason)) if reason == "connection limit reached"
        ));
        assert_eq!(guard.active_connections(), 1);
        cancel.cancel();
        finish(task).await.unwrap();
        assert_eq!(guard.active_connections(), 0);

        let (mut denied, _, rejected) = connect(ingress).await;
        denied
            .write_all(b"PROXY TCP4 192.0.2.9 198.51.100.7 9876 443\r\n")
            .await
            .unwrap();
        assert!(matches!(
            timeout(admission_wait, finish(rejected)).await.unwrap(),
            Err(CoreError::PolicyDenied(reason)) if reason.contains("192.0.2.9")
        ));
        assert_eq!(guard.active_connections(), 0);
    }
    assert!(
        timeout(Duration::from_millis(50), receiver.accept())
            .await
            .is_err()
    );
}

struct SniRoute(Route);

#[async_trait]
impl TargetSelector for SniRoute {
    async fn select_route(
        &self,
        rule: Uuid,
        ctx: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError> {
        assert_eq!(ctx.sni.as_deref(), Some("fixture.test"));
        assert_eq!(ctx.client_addr.to_string(), "192.0.2.8");
        self.0.select_route(rule, ctx).await
    }

    async fn report_outcome(&self, _: Uuid, _: &str, _: bool, _: Option<u32>) {}
}

#[tokio::test]
async fn pre_dial_tls_supplies_sni_to_route_selection_and_preserves_client_hello() {
    // A minimal ClientHello for fixture.test, used as opaque application bytes after inspection.
    let mut hello = b"\x16\x03\x01\x00\x44\x01\x00\x00\x40\x03\x03".to_vec();
    hello.extend([0; 32]);
    hello.extend(b"\0\0\x02\x13\x01\x01\0\0\x15\0\0\0\x11\0\x0f\0\0\x0cfixture.test");
    let guard = Arc::new(GuardModule::new(
        SourceIpPolicy::parse(&["192.0.2.8"], &[]).unwrap(),
        NonZeroU32::new(1),
    ));
    let (receiver, route) = tunnel().await;
    let mut config = TcpConfig {
        proxy_mode: ProxyProtoMode::V2Only,
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        ..TcpConfig::default()
    };
    config.peek.require_tls = true;
    config.peek.reject_empty_sni = true;
    let mut module = Arc::into_inner(ingress(config, route.clone(), guard.clone())).unwrap();
    module.selector = Arc::new(SniRoute(Route(route)));
    let (mut client, _, task) = connect(Arc::new(module)).await;
    let mut data = relvo_transport::proxy_proto::encode_ppv2(
        "192.0.2.8:9876".parse().unwrap(),
        "198.51.100.7:443".parse().unwrap(),
    )
    .unwrap()
    .to_vec();
    data.extend(&hello[..5]);
    client.write_all(&data).await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), receiver.accept())
            .await
            .is_err()
    );
    client.write_all(&hello[5..]).await.unwrap();
    client.shutdown().await.unwrap();
    let mut upstream = accept_tunnel(&receiver).await;
    let mut payload = Vec::new();
    timeout(WAIT, upstream.read_to_end(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, hello);
    assert_eq!(guard.active_connections(), 1);
    upstream.shutdown().await.unwrap();
    finish(task).await.unwrap();
    assert_eq!(guard.active_connections(), 0);
}

struct PanicOnce {
    route: Route,
    called: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl TargetSelector for PanicOnce {
    async fn select_route(
        &self,
        rule: Uuid,
        ctx: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError> {
        assert!(
            self.called.swap(true, std::sync::atomic::Ordering::Relaxed),
            "fixture task panic"
        );
        self.route.select_route(rule, ctx).await
    }

    async fn report_outcome(&self, _: Uuid, _: &str, _: bool, _: Option<u32>) {}
}

#[tokio::test]
async fn listener_survives_a_connection_panic_and_releases_permits_on_shutdown() {
    let (receiver, route) = tunnel().await;
    let guard = Arc::new(GuardModule::new(
        SourceIpPolicy::default(),
        NonZeroU32::new(1),
    ));
    let mut module =
        Arc::into_inner(ingress(TcpConfig::default(), route.clone(), guard.clone())).unwrap();
    module.selector = Arc::new(PanicOnce {
        route: Route(route),
        called: std::sync::atomic::AtomicBool::new(false),
    });
    let listen = listener().await;
    let address = listen.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let run = tokio::spawn(Arc::new(module).run(listen, cancel.clone()));
    let mut failed = TcpStream::connect(address).await.unwrap();
    assert_eq!(
        timeout(WAIT, failed.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
    let mut healthy = TcpStream::connect(address).await.unwrap();
    let mut upstream = accept_tunnel(&receiver).await;
    assert_eq!(guard.active_connections(), 1);
    cancel.cancel();
    timeout(WAIT, run).await.unwrap().unwrap().unwrap();
    assert_eq!(guard.active_connections(), 0);
    for socket in [&mut healthy, &mut upstream] {
        assert_eq!(
            timeout(WAIT, socket.read(&mut [0])).await.unwrap().unwrap(),
            0
        );
    }
}

#[path = "direct_targets.rs"]
mod direct_targets;
