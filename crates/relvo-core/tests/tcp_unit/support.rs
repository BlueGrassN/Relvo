const WAIT: Duration = Duration::from_secs(5);
const RULE_ID: Uuid = Uuid::from_u128(1);
const DOMAIN: &str = "MiXeD.Target.invalid.";

struct Route(RouteDecision);

#[async_trait]
impl TargetSelector for Route {
    async fn select_route(
        &self,
        rule: Uuid,
        ctx: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError> {
        assert_eq!(ctx.rule_id, Some(rule));
        Ok(self.0.clone())
    }

    async fn report_outcome(&self, _: Uuid, _: &str, _: bool, _: Option<u32>) {}
}

fn route(host: &str, port: u16) -> RouteDecision {
    RouteDecision {
        rule_id: RULE_ID,
        hops: Vec::new(),
        target: Some(TargetEndpoint {
            host: host.to_owned(),
            port,
            weight: 1,
            dns_policy: DnsPolicy::default(),
            allow_private_lan: true,
        }),
        pro_extensions: HashMap::new(),
    }
}

fn hop(endpoint: String) -> ResolvedHop {
    ResolvedHop {
        hop_index: 0,
        node_id: Uuid::nil(),
        scheme: "raw".to_owned(),
        endpoint,
        via_endpoint: None,
        server_name: None,
        pinned_spki_sha256: None,
        tunnel_credential: None,
        grant: None,
        pro_extensions: HashMap::new(),
    }
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn tunnel() -> (TcpListener, RouteDecision) {
    let receiver = listener().await;
    let mut route = route(DOMAIN, 443);
    let mut first = hop("unused-hop.invalid:443".to_owned());
    first.via_endpoint = Some(receiver.local_addr().unwrap().to_string());
    route.hops.push(first);
    (receiver, route)
}

fn ingress(
    config: TcpConfig,
    route: RouteDecision,
    guard: Arc<dyn TrafficInterceptor>,
) -> Arc<TcpModule> {
    let mut registry = TransportRegistry::new();
    registry.register(Arc::new(RawTransportModule));
    Arc::new(TcpModule {
        config: TcpConfig {
            rule_id: RULE_ID,
            ..config
        },
        interceptor: guard,
        selector: Arc::new(Route(route)),
        dns: Arc::new(DnsResolver::new().unwrap()),
        transports: Arc::new(registry),
        pipes: Arc::new(PipePool::new(8, 0)),
        matcher: None,
    })
}

async fn connect(
    ingress: Arc<TcpModule>,
) -> (
    TcpStream,
    CancellationToken,
    JoinHandle<Result<(), CoreError>>,
) {
    let listen = listener().await;
    let client = TcpStream::connect(listen.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listen.accept().await.unwrap();
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let task = tokio::spawn(async move { ingress.forward(server, &token).await });
    (client, cancel, task)
}

async fn accept_tunnel(receiver: &TcpListener) -> TcpStream {
    let (mut upstream, _) = timeout(WAIT, receiver.accept()).await.unwrap().unwrap();
    let frame = timeout(WAIT, read_header(&mut upstream))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.cmd, FrameCmd::TcpConnect);
    assert_eq!(frame.hop_ttl, DEFAULT_HOP_TTL);
    assert_eq!(frame.rule_id, RULE_ID);
    assert_eq!(frame.target, format!("{DOMAIN}:443"));
    assert_eq!(frame.flags, 0);
    upstream
}

async fn finish(task: JoinHandle<Result<(), CoreError>>) -> Result<(), CoreError> {
    timeout(WAIT, task).await.unwrap().unwrap()
}
