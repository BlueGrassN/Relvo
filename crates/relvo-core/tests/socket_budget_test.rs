#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::num::{NonZeroU64, NonZeroUsize};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use relvo_core::TargetEndpoint;
use relvo_core::dns::DnsResolver;
use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::GuardModule;
use relvo_core::tcp::TcpConfig;
use relvo_core::udp::UdpProxyConfig;
use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode, Protocol};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use socket2::SockRef;
use tokio::net::UdpSocket as AsyncUdp;
use uuid::Uuid;

const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const WORKERS: usize = 2;
type Buffers = (usize, usize);

fn control(socket: &SockRef<'_>, hint: Option<usize>) -> Buffers {
    if let Some(bytes) = hint {
        socket.set_recv_buffer_size(bytes).unwrap();
        socket.set_send_buffer_size(bytes).unwrap();
    }
    (
        socket.recv_buffer_size().unwrap(),
        socket.send_buffer_size().unwrap(),
    )
}

fn controls(hint: Option<usize>) -> [Buffers; 2] {
    let tcp = TcpListener::bind(LOCAL).unwrap();
    let udp = UdpSocket::bind(LOCAL).unwrap();
    [
        control(&SockRef::from(&tcp), hint),
        control(&SockRef::from(&udp), hint),
    ]
}

fn distinct_hint() -> usize {
    let defaults = controls(None);
    [4096, 16_384, 65_536, 262_144]
        .into_iter()
        .find(|&bytes| {
            controls(Some(bytes))
                .into_iter()
                .zip(defaults)
                .all(|(hint, default)| hint.0 != default.0 && hint.1 != default.1)
        })
        .expect("need a hint with distinguishable kernel receive and send buffers")
}

// ss obtains each live socket's rb/tb limits via Linux socket diagnostics.
fn kernel_buffers(protocol: &str, addr: SocketAddr) -> Vec<Buffers> {
    let output = Command::new("ss")
        .args(["-4HOnam", protocol, "src", &addr.to_string()])
        .output()
        .expect("Linux socket-budget tests require iproute2 ss");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let (_, memory) = line.split_once("skmem:(").expect(line);
            let size = |prefix| {
                memory
                    .split(',')
                    .find_map(|s| s.strip_prefix(prefix))
                    .expect(line)
                    .parse()
                    .unwrap()
            };
            (size("rb"), size("tb"))
        })
        .collect()
}

async fn start(hint: Option<usize>, target_port: u16) -> (RuleManager, SocketAddr) {
    let rt = Runtime {
        local_node: Uuid::from_u128(1),
        routes: HashMap::new(),
        transports: Arc::new(TransportRegistry::new()),
        dns: Arc::new(DnsResolver::new().unwrap()),
        pipes: Arc::new(PipePool::new(1, 0)),
        udp_workers: NonZeroUsize::new(WORKERS).unwrap(),
        udp_capacity: NonZeroUsize::new(8).unwrap(),
        udp_idle_secs: NonZeroU64::new(30).unwrap(),
    };
    let mut manager = match hint {
        Some(_) => RuleManager::new_with_socket_buffer(rt, hint),
        None => RuleManager::new(rt),
    };
    let mut retries = 0;
    loop {
        match apply_on_ephemeral_port(&mut manager, target_port).await {
            Ok(addr) => return (manager, addr),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && retries < 8 => retries += 1,
            Err(error) => panic!("starting test listeners after {retries} retries: {error}"),
        }
    }
}

async fn apply_on_ephemeral_port(
    manager: &mut RuleManager,
    target_port: u16,
) -> io::Result<SocketAddr> {
    let tcp = TcpListener::bind(LOCAL)?;
    let addr = tcp.local_addr()?;
    let udp = UdpSocket::bind(addr)?;
    let rule = Rule {
        version: 1,
        listen_ip: addr.ip(),
        ports: addr.port()..=addr.port(),
        mapping: PortMapMode::PortToPort,
        protocol: Protocol::TcpUdp,
        cutoff: CutoffMode::KeepExisting,
        hops: vec![],
        target: TargetEndpoint {
            host: "198.18.0.1".into(),
            port: target_port,
            dns_policy: DnsPolicy::System,
            weight: 1,
            // Fake-public netns target (DNAT to 127.0.0.1 by the launcher);
            // SSRF treats 198.18.0.0/15 as LAN space, so opt in here.
            allow_private_lan: true,
        },
        guard: Arc::new(GuardModule::default()),
        tcp: TcpConfig {
            rule_id: Uuid::from_u128(2),
            direct_options: relvo_core::sockopt::SocketOptions {
                bind_ip: Some(addr.ip()),
                ..Default::default()
            },
            ..Default::default()
        },
        udp_proxy: UdpProxyConfig::default(),
        udp_idle_override: None,
    };
    // Another process can claim the port between releasing these probes and applying the rule.
    drop((tcp, udp));
    manager.apply(&[Arc::new(rule)]).await?;
    Ok(addr)
}

#[tokio::test]
async fn manager_sets_both_buffers_on_tcp_and_every_udp_listener() {
    for hint in [None, Some(distinct_hint())] {
        let (manager, addr) = start(hint, 443).await;
        let [tcp, udp] = controls(hint);
        assert_eq!(kernel_buffers("-t", addr), [tcp]);
        assert_eq!(kernel_buffers("-u", addr), [udp; WORKERS]);
        manager.shutdown().await;
    }
}

#[cfg(target_pointer_width = "64")]
#[tokio::test]
async fn oversized_manager_hint_saturates_before_setting_listener_buffers() {
    // Narrowing 2^32 directly to a socket option's signed int would request zero bytes.
    let (manager, addr) = start(Some(1_usize << 32), 443).await;
    let [tcp, udp] = controls(Some(i32::MAX as usize));
    assert_eq!(kernel_buffers("-t", addr), [tcp]);
    assert_eq!(kernel_buffers("-u", addr), [udp; WORKERS]);
    manager.shutdown().await;
}

async fn receive(socket: &AsyncUdp, expected: &[u8]) -> SocketAddr {
    let mut packet = [0; 32];
    let (size, from) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&packet[..size], expected);
    from
}

#[tokio::test]
#[ignore = "requires loopback-only netns with UDP DNAT from 198.18.0.1 to 127.0.0.1"]
async fn new_udp_upstreams_have_the_manager_buffer_after_forwarding() {
    assert_eq!(
        std::fs::read_link("/proc/self/ns/net").unwrap().as_os_str(),
        std::env::var_os("RELVO_TEST_NETNS").expect("isolated namespace required")
    );
    let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
    let names: Vec<_> = devices
        .lines()
        .skip(2)
        .map(|line| line.split_once(':').unwrap().0.trim())
        .collect();
    assert_eq!(names, ["lo"]);
    let target = AsyncUdp::bind(LOCAL).await.unwrap();
    for hint in [None, Some(distinct_hint())] {
        let (manager, addr) = start(hint, target.local_addr().unwrap().port()).await;
        let peers = [
            AsyncUdp::bind(LOCAL).await.unwrap(),
            AsyncUdp::bind(LOCAL).await.unwrap(),
        ];
        let expected = controls(hint)[1];
        for peer in &peers {
            peer.send_to(b"ping", addr).await.unwrap();
            let upstream = receive(&target, b"ping").await;
            assert_eq!(kernel_buffers("-u", upstream), [expected]);
            target.send_to(b"pong", upstream).await.unwrap();
            assert_eq!(receive(peer, b"pong").await, addr);
        }
        manager.shutdown().await;
    }
}
