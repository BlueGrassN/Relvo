use super::*;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tcp::pacing::RateBuckets;
use relvo_core::udp::UdpRouteConfig;

fn policy(
    backend: &UdpSocket,
    guard: Arc<GuardModule>,
    metrics: Arc<RuleMetrics>,
) -> UdpRouteConfig {
    UdpRouteConfig {
        target: ([198, 18, 0, 1], backend.local_addr().unwrap().port()).into(),
        guard,
        proxy: UdpProxyConfig::default(),
        allow_private_lan: true,
        egress_bind_ip: Some(Ipv4Addr::LOCALHOST.into()),
        peek: relvo_core::peek::PeekPolicy::default(),
        rate_buckets: None,
        metrics: Some(metrics),
        idle_override: None,
        version: 1,
    }
}

async fn exercise(listen_ip: Ipv4Addr) {
    let backend = socket().await;
    let metrics = Arc::new(RuleMetrics::default());
    let guard = Arc::new(GuardModule::default());
    let mut policy = policy(&backend, guard.clone(), metrics.clone());
    let config = UdpRelayConfig {
        target: policy.target,
        workers: NonZeroUsize::MIN,
        capacity: NonZeroUsize::new(2).unwrap(),
        idle: NonZeroU64::new(30).unwrap(),
        guard: guard.clone(),
        proxy: UdpProxyConfig::default(),
        allow_private_lan: true,
        egress_bind_ip: policy.egress_bind_ip,
        listener_options: SocketOptions::default(),
    };
    let (relay, listen) = UdpRelay::bind((listen_ip, 0).into(), config).unwrap();
    let handle = relay.reload_handle();
    handle.publish(policy.clone()).unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(relay.run(stop.clone()));
    // On the wildcard listener one physical peer alternates between two
    // local addresses. The concrete listener uses two distinct senders.
    let a = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let b = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let first = SocketAddr::from((Ipv4Addr::LOCALHOST, listen.port()));
    let peers = if listen_ip.is_unspecified() {
        [(&a, first), (&a, ([127, 0, 0, 2], listen.port()).into())]
    } else {
        [(&a, first), (&b, first)]
    };
    let (total, sources) = verify_order(&backend, peers).await;
    assert_eq!(guard.active_connections(), 2);
    assert_eq!(metrics.raw_in.load(), total);
    assert_eq!(metrics.wire_totals(), (total, total));
    for ((client, local), source) in peers.into_iter().zip(sources) {
        backend.send_to(b"reply", source.unwrap()).await.unwrap();
        client.set_nonblocking(true).unwrap();
        let view = UdpSocket::from_std(client.try_clone().unwrap()).unwrap();
        assert_eq!(receive(&view, b"reply").await, local);
    }
    assert_eq!(metrics.wire_totals(), (total + 10, total + 10));

    let switched = Arc::new(RuleMetrics::default());
    policy.metrics = Some(switched.clone());
    handle.publish(policy.clone()).unwrap();
    for sequence in 0..16 {
        a.send_to(&[sequence], first).unwrap();
    }
    for sequence in 0..16 {
        assert_eq!(Some(receive(&backend, &[sequence]).await), sources[0]);
    }
    assert_eq!(switched.wire_totals(), (16, 16));
    assert_eq!(switched.raw_in.load(), 16);
    assert_eq!(metrics.raw_in.load(), total);
    let buckets = Arc::new(RateBuckets::new(1, 0, 1));
    buckets.upload.acquire(buckets.upload.burst_bytes()).await;
    policy.rate_buckets = Some(buckets);
    handle.publish(policy).unwrap();
    for _ in 0..16 {
        a.send_to(b"paced", first).unwrap();
    }
    assert!(
        timeout(Duration::from_millis(100), backend.recv(&mut [0; 32]))
            .await
            .is_err()
    );
    stop.cancel();
    timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(metrics.raw_in.load(), total);
    assert_eq!(switched.raw_in.load(), 16);
    assert_eq!(switched.active_udp_sessions.load(), 0);
    assert_eq!(metrics.active_udp_sessions.load(), 0);
    assert_eq!(guard.active_connections(), 0);
    let _rebound = UdpSocket::bind(listen).await.unwrap();
}

#[tokio::test]
#[ignore = "requires the isolated w4-udp loopback namespace"]
async fn mixed_bursts_preserve_order_destinations_metering_and_paced_shutdown() {
    assert_namespace();
    timeout(Duration::from_secs(5), async {
        exercise(Ipv4Addr::LOCALHOST).await;
        exercise(Ipv4Addr::UNSPECIFIED).await;
    })
    .await
    .unwrap();
}

async fn verify_order(
    backend: &UdpSocket,
    peers: [(&std::net::UdpSocket, SocketAddr); 2],
) -> (u64, [Option<SocketAddr>; 2]) {
    let mut sources = [None; 2];
    let mut data = vec![0; 65535];
    let mut total = 0u64;
    // Synchronous sends queue the entire burst before this current-thread
    // runtime polls the relay again. Include first admissions and a full
    // scheduler turn, interleaved streams, size changes and zero payloads.
    for sizes in [vec![1200; 20], vec![4, 4, 1, 4, 0, 0, 4, 4, 3, 3]] {
        let mut expected = [Vec::new(), Vec::new()];
        for (sequence, size) in sizes.into_iter().enumerate() {
            for (id, (peer, address)) in peers.iter().enumerate() {
                let packet = vec![u8::try_from(2 * sequence + id).unwrap(); size];
                peer.send_to(&packet, address).unwrap();
                total += size as u64;
                expected[id].push(packet);
            }
        }
        let mut positions = [0usize; 2];
        let packets = expected.iter().map(Vec::len).sum::<usize>();
        for _ in 0..packets {
            let (len, source) = backend.recv_from(&mut data).await.unwrap();
            let id = if let Some(id) = sources.iter().position(|s| *s == Some(source)) {
                id
            } else {
                let id = usize::from(data[0]) % 2;
                assert!(sources[id].replace(source).is_none());
                id
            };
            assert_eq!(data[..len], expected[id][positions[id]]);
            positions[id] += 1;
        }
        assert_eq!(positions, expected.each_ref().map(Vec::len));
    }
    assert_ne!(sources[0], sources[1]);
    let largest = vec![0x5a; 65_507];
    let (a, first) = peers[0];
    a.send_to(&largest, first).unwrap();
    a.send_to(b"tail", first).unwrap();
    for payload in [&largest[..], b"tail"] {
        let (len, source) = backend.recv_from(&mut data).await.unwrap();
        assert_eq!(Some(source), sources[0]);
        assert_eq!(&data[..len], payload);
        total += len as u64;
    }
    (total, sources)
}
