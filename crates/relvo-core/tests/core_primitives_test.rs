use std::collections::HashMap;
use std::mem::{align_of, offset_of, size_of};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use relvo_core::ResolvedHop;
use relvo_core::dns::{
    DnsError, DnsPolicy, DnsResolver, is_cloud_metadata_ip, is_ssrf_forbidden_ip,
    validate_candidates,
};
use relvo_core::metrics::{CacheLineU64, RuleMetrics, TrafficDeltaSnapshot, UdpSessionCount};
use relvo_core::ratelimit::AtomicTokenBucket;
use tokio::time::{Instant, timeout};
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_metrics_alignment_and_delta_drain() {
    assert_eq!(align_of::<CacheLineU64>(), 64);
    assert_eq!(size_of::<CacheLineU64>(), 64);
    assert_eq!(align_of::<UdpSessionCount>(), 64);
    assert_eq!(size_of::<UdpSessionCount>(), 64);
    // The log and sampler have their own metadata. Check the actual hot
    // counters rather than using total struct size as a proxy for isolation.
    let offsets = [
        offset_of!(RuleMetrics, raw_in),
        offset_of!(RuleMetrics, raw_out),
        offset_of!(RuleMetrics, wire_rx),
        offset_of!(RuleMetrics, wire_tx),
        offset_of!(RuleMetrics, diag_bytes),
        offset_of!(RuleMetrics, active_conns),
        offset_of!(RuleMetrics, active_udp_sessions),
        offset_of!(RuleMetrics, total_conns),
    ];
    for (i, offset) in offsets.iter().enumerate() {
        assert_eq!(offset % 64, 0);
        assert!(!offsets[..i].contains(offset));
    }
    let metrics = Arc::new(RuleMetrics::default());
    let mut workers = Vec::new();
    for _ in 0..8 {
        let metrics = Arc::clone(&metrics);
        workers.push(tokio::spawn(async move {
            metrics.active_conns.add(1);
            metrics.total_conns.add(1);
            for _ in 0..1000 {
                metrics.raw_in.add(1);
                metrics.raw_out.add(2);
                metrics.wire_rx.add(3);
                metrics.wire_tx.add(4);
                metrics.diag_bytes.add(5);
                metrics.add_forwarded(6);
            }
            metrics.active_conns.sub(1);
        }));
    }
    for worker in workers {
        worker.await.unwrap();
    }
    metrics.active_conns.add(1);
    metrics.active_udp_sessions.add(2);
    assert_eq!(metrics.wire_totals(), (72_000, 80_000));
    assert_eq!(
        metrics.drain_delta(),
        TrafficDeltaSnapshot {
            raw_in: 8_000,
            raw_out: 16_000,
            wire_rx: 72_000,
            wire_tx: 80_000,
            diag_bytes: 40_000,
            active_conns: 1,
            total_conns: 8,
        }
    );
    assert_eq!(
        metrics.drain_delta(),
        TrafficDeltaSnapshot {
            active_conns: 1,
            total_conns: 8,
            ..TrafficDeltaSnapshot::default()
        }
    );
    assert_eq!(metrics.wire_totals(), (0, 0));
    assert_eq!(metrics.active_udp_sessions.load(), 2);
}

const BURST: usize = 256 * 1024;

#[tokio::test]
async fn test_rate_limiter_pacing_and_dynamic_reconfig() {
    let rate = 4 * BURST as u64;
    let quick = Duration::from_millis(150);
    let deadline = Duration::from_secs(3);
    let bucket = AtomicTokenBucket::new(rate, 1);
    assert_eq!(bucket.burst_bytes(), BURST);
    assert_eq!(
        AtomicTokenBucket::new(1, usize::MAX).burst_bytes(),
        BURST * 4
    );
    timeout(quick, bucket.acquire(BURST)).await.unwrap();

    let start = Instant::now();
    timeout(deadline, bucket.acquire(2 * BURST)).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(470));

    let bucket = AtomicTokenBucket::new(1, BURST);
    bucket.acquire(BURST).await;
    let pending = bucket.acquire(BURST);
    tokio::pin!(pending);
    let probe = Duration::from_millis(40);
    assert!(timeout(probe, &mut pending).await.is_err());
    bucket.set_rate_bps(rate);
    timeout(deadline, pending).await.unwrap();
    bucket.set_rate_bps(0);
    timeout(quick, bucket.acquire(usize::MAX)).await.unwrap();
}

#[tokio::test]
async fn test_fast_to_one_byte_per_second_preserves_depleted_balance() {
    let bucket = AtomicTokenBucket::new(BURST as u64, BURST);
    bucket.acquire(BURST).await;
    bucket.set_rate_bps(1);
    let probe = Duration::from_millis(100);
    assert!(timeout(probe, bucket.acquire(BURST / 2)).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_concurrent_acquires_cannot_spend_old_rate_after_reconfigure() {
    let bucket = Arc::new(AtomicTokenBucket::new(BURST as u64, BURST));
    let start = Arc::new(tokio::sync::Barrier::new(5));
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let bucket = Arc::clone(&bucket);
        let start = Arc::clone(&start);
        workers.spawn(async move {
            bucket.acquire(BURST / 4).await;
            start.wait().await;
            bucket.acquire(BURST / 2).await;
        });
    }
    let setter = Arc::clone(&bucket);
    let deadline = Duration::from_secs(2);
    timeout(deadline, start.wait()).await.unwrap();
    let transition = tokio::task::spawn_blocking(move || setter.set_rate_bps(1));
    timeout(deadline, transition).await.unwrap().unwrap();
    let probe = Duration::from_millis(100);
    assert!(timeout(probe, workers.join_next()).await.is_err());

    let disable = tokio::task::spawn_blocking(move || bucket.set_rate_bps(0));
    timeout(deadline, disable).await.unwrap().unwrap();
    let finished = timeout(deadline, workers.join_all()).await.unwrap();
    assert_eq!(finished.len(), 4);
}

#[tokio::test]
async fn test_ssrf_ipv4_ipv6_mapped_and_port_25() {
    let resolver = DnsResolver::new().unwrap();
    for host in [
        "0.0.0.9",
        "127.0.0.1",
        "::ffff:127.0.0.1",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
        "240.0.0.1",
        "192.0.0.1",
        "192.88.99.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "100.100.100.200",
        "168.63.129.16",
        "64:ff9b::1",
        "64:ff9b:1::1",
        "::ffff:0:102:304",
        "::102:304",
        "2002::1",
        "2001::1",
        "fec0::1",
        "100::1",
        "2001:10::1",
        "2001:20::1",
        "2001:2::1",
        "2001:db8::1",
        "3fff::1",
        "fd00:ec2::253",
        "fd00:ec2::254",
        "fd20:ce::254",
        "::",
        "::1",
        "fe80::1",
        "ff02::1",
        "localhost",
        "LOCALHOST.",
    ] {
        for lan_allowed in [false, true] {
            assert!(
                matches!(
                    resolver
                        .resolve_and_validate(host, 443, DnsPolicy::System, lan_allowed, true)
                        .await,
                    Err(DnsError::AllAddressesBlockedBySsrf)
                ),
                "{host}, LAN enabled = {lan_allowed}"
            );
        }
    }
    ssrf_lan_and_port_cases(&resolver).await;
}

async fn ssrf_lan_and_port_cases(resolver: &DnsResolver) {
    for host in [
        "10.0.0.1",
        "100.64.0.1",
        "172.31.0.1",
        "192.168.1.1",
        "fc00::1",
        // 198.18.0.0/15 benchmarking: blocked only when LAN is disallowed.
        "198.18.0.1",
        "198.19.255.254",
    ] {
        assert!(matches!(
            resolver
                .resolve_and_validate(host, 443, DnsPolicy::System, false, true)
                .await,
            Err(DnsError::AllAddressesBlockedBySsrf)
        ));
        assert!(
            resolver
                .resolve_and_validate(host, 443, DnsPolicy::System, true, true)
                .await
                .is_ok()
        );
    }
    assert!(matches!(
        resolver
            .resolve_and_validate("93.184.216.34", 25, DnsPolicy::System, false, true)
            .await,
        Err(DnsError::Port25Blocked)
    ));
    for (port, block_port_25) in [(443, true), (25, false)] {
        assert_eq!(
            resolver
                .resolve_and_validate(
                    "93.184.216.34",
                    port,
                    DnsPolicy::System,
                    false,
                    block_port_25
                )
                .await
                .unwrap(),
            [SocketAddr::new("93.184.216.34".parse().unwrap(), port)]
        );
    }
    // Port 0 is rejected by the DNS entry point itself (both spellings),
    // regardless of the port-25 flag, and cloud metadata is filtered there
    // even when private LAN targets are allowed.
    for block_port_25 in [false, true] {
        assert!(matches!(
            resolver
                .resolve_and_validate("93.184.216.34", 0, DnsPolicy::System, false, block_port_25)
                .await,
            Err(DnsError::ZeroDestinationPort)
        ));
        assert!(matches!(
            resolver
                .resolve_and_validate_endpoint(
                    "93.184.216.34",
                    0,
                    DnsPolicy::System,
                    true,
                    block_port_25
                )
                .await,
            Err(DnsError::ZeroDestinationPort)
        ));
        assert!(matches!(
            validate_candidates(
                &["93.184.216.34".parse().unwrap()],
                0,
                DnsPolicy::System,
                false,
                block_port_25
            ),
            Err(DnsError::ZeroDestinationPort)
        ));
    }
    assert!(matches!(
        resolver
            .resolve_and_validate_endpoint("100.100.100.200", 443, DnsPolicy::System, true, true)
            .await,
        Err(DnsError::AllAddressesBlockedBySsrf)
    ));
    assert!(matches!(
        resolver
            .resolve_and_validate("bad_host!", 443, DnsPolicy::System, false, true)
            .await,
        Err(DnsError::InvalidTargetHost)
    ));
}
#[test]
fn test_ssrf_shared_helper_boundaries_and_cloud_metadata() {
    for raw in [
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::253",
        "fd20:ce::254",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(is_cloud_metadata_ip(&ip), "{raw}");
        assert!(is_ssrf_forbidden_ip(&ip, true), "{raw}");
    }
    // 198.18.0.0/15: only blocked with LAN disallowed.
    let bench: IpAddr = "198.18.0.1".parse().unwrap();
    assert!(is_ssrf_forbidden_ip(&bench, false));
    assert!(!is_ssrf_forbidden_ip(&bench, true));
    // Addresses just outside the special ranges remain allowed.
    for raw in [
        "192.0.3.1",
        "198.20.0.1",
        "2001:4860::8888",
        "2001:db9::1",
        "3fff:1000::1",
        "64:ff9b:2::1",
    ] {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(!is_ssrf_forbidden_ip(&ip, false), "{raw}");
    }
}

#[test]
fn test_resolved_hop_debug_redacts_tunnel_credential() {
    let hop = ResolvedHop {
        hop_index: 3,
        node_id: Uuid::from_u128(7),
        scheme: "tls".into(),
        endpoint: "relay.example.com:443".into(),
        via_endpoint: None,
        server_name: Some("relay.example.com".into()),
        pinned_spki_sha256: None,
        tunnel_credential: Some(Bytes::from_static(b"super-secret-token")),
        grant: None,
        pro_extensions: HashMap::default(),
    };
    let rendered = format!("{hop:?}");
    assert!(rendered.contains("[REDACTED]"), "{rendered}");
    assert!(!rendered.contains("super-secret-token"), "{rendered}");
    assert!(!rendered.contains("115"), "{rendered}");
    assert!(rendered.contains("hop_index: 3"), "{rendered}");
    assert!(rendered.contains("tls"), "{rendered}");
    let mut plain = hop.clone();
    plain.tunnel_credential = None;
    assert!(format!("{plain:?}").contains("tunnel_credential: None"));
}

#[test]
fn test_dns_policy_orders_and_filters_public_candidates() {
    let ips: Vec<IpAddr> = [
        "2606:4700::1111",
        "127.0.0.1",
        "93.184.216.34",
        "2001:4860::8888",
        "8.8.8.8",
    ]
    .map(|ip| ip.parse().unwrap())
    .to_vec();
    for (policy, expected) in [
        (DnsPolicy::System, vec![0, 2, 3, 4]),
        (DnsPolicy::Unspecified, vec![0, 2, 3, 4]),
        (DnsPolicy::AutoIpv4First, vec![2, 4, 0, 3]),
        (DnsPolicy::AutoIpv6First, vec![0, 3, 2, 4]),
        (DnsPolicy::Ipv4Only, vec![2, 4]),
        (DnsPolicy::Ipv6Only, vec![0, 3]),
    ] {
        let expected: Vec<_> = expected
            .into_iter()
            .map(|i| SocketAddr::new(ips[i], 443))
            .collect();
        assert_eq!(
            validate_candidates(&ips, 443, policy, false, true).unwrap(),
            expected
        );
    }
    assert!(matches!(
        validate_candidates(&ips[2..3], 443, DnsPolicy::Ipv6Only, false, true),
        Err(DnsError::NoAddressesForPolicy)
    ));
}

#[tokio::test]
async fn test_dns_cache_expires_and_revalidates_each_request() {
    use hickory_resolver::TokioResolver;
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::op::Message;
    use hickory_resolver::proto::rr::rdata::{A, AAAA};
    use hickory_resolver::proto::rr::{RData, Record, RecordType};
    use tokio::net::UdpSocket;

    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut nameserver = NameServerConfig::udp(server_addr.ip());
    nameserver.connections[0].port = server_addr.port();
    let config = ResolverConfig::from_name_servers(vec![nameserver]);
    let mut builder = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
    builder.options_mut().cache_size = 0;
    let resolver = DnsResolver::from_builder(builder).unwrap();

    let server = tokio::spawn(async move {
        let mut buffer = [0; 512];
        let mut first_a = true;
        loop {
            let (len, peer) = server.recv_from(&mut buffer).await.unwrap();
            let request = Message::from_vec(&buffer[..len]).unwrap();
            let query = &request.queries[0];
            let (record, ttl) = match query.query_type() {
                RecordType::A if first_a => {
                    first_a = false;
                    (RData::A(A::new(10, 0, 0, 1)), 2)
                }
                RecordType::A => (RData::A(A::new(93, 184, 216, 34)), 2),
                RecordType::AAAA => (RData::AAAA(AAAA("2606:4700::1111".parse().unwrap())), 60),
                other => panic!("unexpected DNS question {other}"),
            };
            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.metadata.recursion_available = true;
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(query.name().clone(), ttl, record));
            server
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });

    let lookup = |lan| {
        resolver.resolve_and_validate("relay.example.com.", 443, DnsPolicy::Ipv4Only, lan, true)
    };
    assert_eq!(
        timeout(Duration::from_secs(3), lookup(true))
            .await
            .unwrap()
            .unwrap(),
        ["10.0.0.1:443".parse::<SocketAddr>().unwrap()]
    );
    // Cache key normalization: the uppercase, dot-less spelling hits the same
    // cached entry (the mock would otherwise now answer 93.184.216.34).
    assert_eq!(
        timeout(
            Duration::from_secs(3),
            resolver.resolve_and_validate(
                "RELAY.EXAMPLE.COM",
                443,
                DnsPolicy::Ipv4Only,
                true,
                true
            )
        )
        .await
        .unwrap()
        .unwrap(),
        ["10.0.0.1:443".parse::<SocketAddr>().unwrap()]
    );
    assert!(matches!(
        timeout(Duration::from_secs(3), lookup(false))
            .await
            .unwrap(),
        Err(DnsError::AllAddressesBlockedBySsrf)
    ));
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        timeout(Duration::from_secs(3), lookup(false))
            .await
            .unwrap()
            .unwrap(),
        ["93.184.216.34:443".parse::<SocketAddr>().unwrap()]
    );
    server.abort();
}

#[tokio::test]
async fn test_huge_finite_acquire_yields_to_another_ready_future() {
    let bucket = AtomicTokenBucket::new(u64::MAX, BURST);
    let debit = bucket.acquire(bucket.burst_bytes() * 8192);
    tokio::pin!(debit);

    tokio::select! {
        biased;
        () = &mut debit => panic!("large finite acquire monopolized one poll"),
        () = std::future::ready(()) => {}
    }

    timeout(Duration::from_secs(2), debit).await.unwrap();
}
