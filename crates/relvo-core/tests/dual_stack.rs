//! E2E-04. Run with `bash scripts/test-loopback-netns.sh w4-dual`.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use relvo_core::TargetEndpoint;
use relvo_core::dns::DnsResolver;
use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::GuardModule;
use relvo_core::tcp::TcpConfig;
use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode, Protocol};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::time::timeout;
use uuid::Uuid;

const LOOP4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LOOP6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const ANY4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const ANY6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

fn require_namespace() {
    let expected = std::env::var_os("RELVO_TEST_NETNS").expect("run the w4-dual launcher");
    let actual = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_eq!(actual.as_os_str(), expected);
    assert_eq!(std::fs::read_link("/proc/1/ns/net").unwrap(), actual);
    let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
    let names = devices
        .lines()
        .skip(2)
        .map(|s| s.split_once(':').unwrap().0.trim());
    assert!(names.eq(["lo"]), "expected loopback-only namespace");
}

fn rule(id: u128, listen: SocketAddr, host: &str, target_port: u16) -> Arc<Rule> {
    Arc::new(Rule {
        version: 1,
        listen_ip: listen.ip(),
        ports: listen.port()..=listen.port(),
        mapping: PortMapMode::PortToPort,
        protocol: Protocol::Tcp,
        cutoff: CutoffMode::KeepExisting,
        hops: vec![],
        target: TargetEndpoint {
            host: host.into(),
            port: target_port,
            weight: 1,
            dns_policy: DnsPolicy::System,
            // Fake-public netns targets: the launcher DNATs 198.18.0.1 and
            // 2606:4700:4700::1111 to loopback, and SSRF treats
            // 198.18.0.0/15 as LAN space, so this fixture must opt in via
            // allow_private_lan. The v6 fixture is a real global unicast
            // prefix, not 2001:db8::/32 documentation space, which SSRF
            // blocks unconditionally.
            allow_private_lan: true,
        },
        guard: Arc::new(GuardModule::default()),
        tcp: TcpConfig {
            rule_id: Uuid::from_u128(id),
            ..Default::default()
        },
        udp_proxy: relvo_core::udp::UdpProxyConfig::default(),
        udp_idle_override: None,
    })
}

async fn publish(manager: &mut RuleManager, target4: u16, target6: u16) -> u16 {
    let mut attempt = 1;
    loop {
        // Hold an ephemeral v6 listener through the first publication. The
        // v4 socket is staged first, so failure must release that socket too.
        let reservation = TcpListener::bind((LOOP6, 0)).await.unwrap();
        let port = reservation.local_addr().unwrap().port();
        let conflict = (attempt == 1).then_some(reservation);
        let v4 = SocketAddr::new(ANY4, port);
        let v6 = SocketAddr::new(ANY6, port);
        let rules = [
            rule(1, v4, "2606:4700:4700::1111", target6),
            rule(2, v6, "198.18.0.1", target4),
        ];
        match manager.apply(&rules).await {
            Ok(()) => {
                assert!(conflict.is_none(), "wildcard ignored the occupied v6 port");
                assert_eq!(manager.listeners().count(), 2);
                for addr in [v4, v6] {
                    assert!(manager.listeners().any(|key| *key == (addr, Protocol::Tcp)));
                }
                return port;
            }
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempt < 8 => {
                assert_eq!(manager.listeners().count(), 0);
                let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
                let staged = format!("00000000:{port:04X}");
                assert!(
                    !table
                        .lines()
                        .any(|row| row.split_whitespace().nth(1) == Some(staged.as_str()))
                );
                drop(conflict);
                attempt += 1;
            }
            Err(e) => panic!("RuleManager::apply({v4}, {v6}) on attempt {attempt}: {e}"),
        }
    }
}

fn wildcard_listener_inode(table: &str, port: u16, zeros: &str) -> u64 {
    // /proc prints the local address unambiguously, unlike the family-dependent `*` in ss.
    let sockets = std::fs::read_to_string(table).unwrap();
    let expected = format!("{zeros}:{port:04X}");
    let mut matches = sockets.lines().skip(1).filter_map(|row| {
        let fields: Vec<_> = row.split_whitespace().collect();
        (fields[3] == "0A" && fields[1] == expected).then(|| fields[9].parse::<u64>().unwrap())
    });
    let inode = matches
        .next()
        .unwrap_or_else(|| panic!("missing LISTEN {expected} in {table}"));
    assert_ne!(inode, 0);
    assert_eq!(matches.next(), None, "duplicate LISTEN {expected}");
    inode
}

async fn assert_kernel_listeners(port: u16) {
    let v4 = wildcard_listener_inode("/proc/net/tcp", port, "00000000");
    let v6 = wildcard_listener_inode("/proc/net/tcp6", port, "00000000000000000000000000000000");
    assert_ne!(v4, v6);
    let inode_field = format!("ino:{v6}");
    // Match IPV6_V6ONLY on the very same wildcard listener inode.
    let output = Command::new("ss")
        .args(["-H", "-6", "-ltn", "-e", &format!("sport = :{port}")])
        .kill_on_drop(true)
        .output()
        .await
        .expect("query IPv6 TCP listeners with iproute2 ss");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let detail = String::from_utf8(output.stdout).unwrap();
    assert!(
        detail.lines().any(|line| {
            line.split_whitespace().any(|s| s == inode_field)
                && line.split_whitespace().any(|s| s == "v6only:1")
        }),
        "expected IPV6_V6ONLY on [::]:{port}: {detail}"
    );
}

async fn exchange(ingress: SocketAddr, target: TcpListener, payload: &[u8]) {
    let target_addr = target.local_addr().unwrap();
    let client = async {
        let mut socket = TcpStream::connect(ingress).await.unwrap();
        socket.write_all(payload).await.unwrap();
        socket.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        socket
            .take(payload.len() as u64 + 1)
            .read_to_end(&mut echoed)
            .await
            .unwrap();
        assert_eq!(echoed, payload, "echo at {ingress}");
    };
    let server = async {
        let (mut socket, peer) = target.accept().await.unwrap();
        assert_eq!(peer.ip(), target_addr.ip());
        let mut received = Vec::new();
        (&mut socket)
            .take(payload.len() as u64 + 1)
            .read_to_end(&mut received)
            .await
            .unwrap();
        assert_eq!(received, payload, "request at {target_addr}");
        socket.write_all(&received).await.unwrap();
        socket.shutdown().await.unwrap();
    };
    tokio::join!(client, server);
}

#[tokio::test]
#[ignore = "requires the w4-dual loopback namespace"]
async fn same_port_wildcards_echo_across_address_families() {
    require_namespace();
    timeout(Duration::from_secs(15), async {
        let target4 = TcpListener::bind((LOOP4, 0)).await.unwrap();
        let target6 = TcpListener::bind((LOOP6, 0)).await.unwrap();
        let mut manager = RuleManager::new(Runtime {
            local_node: Uuid::from_u128(3),
            routes: HashMap::new(),
            transports: Arc::new(TransportRegistry::new()),
            dns: Arc::new(DnsResolver::new().unwrap()),
            pipes: Arc::new(PipePool::new(4, 0)),
            udp_workers: NonZeroUsize::MIN,
            udp_capacity: NonZeroUsize::MIN,
            udp_idle_secs: NonZeroU64::MIN,
        });
        let port = publish(
            &mut manager,
            target4.local_addr().unwrap().port(),
            target6.local_addr().unwrap().port(),
        )
        .await;
        assert_kernel_listeners(port).await;
        let forward: Vec<_> = (0..=u8::MAX).cycle().take(8192).collect();
        let reverse: Vec<_> = (0..=u8::MAX).rev().cycle().take(8193).collect();
        tokio::join!(
            exchange(SocketAddr::new(LOOP4, port), target6, &forward),
            exchange(SocketAddr::new(LOOP6, port), target4, &reverse),
        );
        manager.shutdown().await;
    })
    .await
    .expect("dual-stack publish, socket inspection, echo or shutdown timed out");
}
