use super::*;
use relvo_transport::frame::MAX_TARGET_LEN;

fn utf8_field(bytes: usize) -> String {
    format!("{}界", "a".repeat(bytes - "界".len()))
}

#[tokio::test]
async fn authority_at_byte_limit_survives_oversized_replacements() {
    timeout(WAIT, async {
        let server = listener().await;
        let port = free().await;
        let mut rt = runtime();
        rt.routes
            .insert(ID, vec![hop(Uuid::nil(), server.local_addr().unwrap())]);
        let mut manager = RuleManager::new(rt);
        let host = utf8_field(MAX_TARGET_LEN - ":9".len());
        let candidate = |version| {
            let mut r = rule(ID, port, Protocol::Tcp);
            r.version = version;
            r.hops.push(Uuid::nil());
            r.target.host.clone_from(&host);
            r.target.port = 9;
            r
        };
        manager.apply(&[Arc::new(candidate(1))]).await.unwrap();

        let mut longer_host = candidate(2);
        longer_host.target.host.push('a');
        let mut mapped = candidate(2);
        let start = port.min(u16::MAX - 1);
        mapped.ports = start..=start + 1;
        mapped.mapping = PortMapMode::Range1To1; // :9 fits, :10 does not.
        let old_key = (local(port), Protocol::Tcp);
        for update in [longer_host, mapped] {
            let error = manager.apply(&[Arc::new(update)]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(manager.version(ID), Some(1));
            assert!(manager.listeners().copied().eq([old_key]));
        }

        let client = TcpStream::connect(local(port)).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let frame = read_header(&mut peer).await.unwrap();
        assert_eq!(frame.target.len(), MAX_TARGET_LEN);
        assert_eq!(frame.target, format!("{host}:9"));
        exchange(&mut (client, peer), 7).await;
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

/// This factory interprets its opaque endpoint locally.
struct LogicalFirst(SocketAddr);

#[async_trait::async_trait]
impl TransportFactory for LogicalFirst {
    fn scheme(&self) -> &'static str {
        "logical"
    }

    async fn connect(
        &self,
        endpoint: &TunnelEndpoint,
    ) -> Result<Arc<dyn TunnelSession>, TransportError> {
        assert!(endpoint.endpoint.len() > MAX_TARGET_LEN);
        let via = endpoint.via_endpoint.as_ref().unwrap();
        assert!(via.len() > MAX_TARGET_LEN);
        let mut dial = endpoint.clone();
        dial.scheme = "raw".into();
        dial.endpoint = self.0.to_string();
        dial.via_endpoint = None;
        RawTransportModule.connect(&dial).await
    }

    async fn listen(&self, _: &ListenerConfig) -> Result<BoxedSessionAcceptor, TransportError> {
        unreachable!("dial-only test factory")
    }
}

#[tokio::test]
async fn opaque_dial_address_is_local_and_does_not_use_rv_byte_bounds() {
    timeout(WAIT, async {
        let server = listener().await;
        let addr = server.local_addr().unwrap();
        let mut rt = runtime();
        Arc::get_mut(&mut rt.transports)
            .unwrap()
            .register(Arc::new(LogicalFirst(addr)));
        let mut first = hop(Uuid::nil(), addr);
        first.scheme = "logical".into();
        first.endpoint = utf8_field(MAX_TARGET_LEN + 1);
        first.via_endpoint = Some(first.endpoint.clone());
        rt.routes.insert(ID, vec![first]);
        let port = free().await;
        let mut r = rule(ID, port, Protocol::Tcp);
        r.hops = vec![Uuid::nil()];
        r.target.host = "2001:0DB8::1".into();
        let mut manager = RuleManager::new(rt);
        manager.apply(&[Arc::new(r)]).await.unwrap();
        let _client = TcpStream::connect(local(port)).await.unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let frame = read_header(&mut peer).await.unwrap();
        assert_eq!(frame.target, "[2001:0DB8::1]:443");
        assert!(frame.plan.is_none());
        manager.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_complete_routes_even_with_valid_downstream_addresses() {
    let port = free().await;
    let over = utf8_field(MAX_TARGET_LEN + 1);
    for (endpoint, via) in [
        ("exit.example.test:443", Some("127.0.0.1:443")),
        ("", None),
        (over.as_str(), None),
        ("x", Some(over.as_str())),
        ("x", Some("")),
    ] {
        let mut rt = runtime();
        let mut last = hop(Uuid::nil(), local(0));
        endpoint.clone_into(&mut last.endpoint);
        last.via_endpoint = via.map(str::to_owned);
        rt.routes.insert(ID, vec![hop(Uuid::nil(), local(0)), last]);
        let mut r = tunneled(port, 1);
        Arc::get_mut(&mut r).unwrap().hops.push(Uuid::nil());
        let mut manager = RuleManager::new(rt);
        let error = manager.apply(&[r]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(manager.version(ID).is_none());
        assert_eq!(manager.listeners().count(), 0);
    }
}
