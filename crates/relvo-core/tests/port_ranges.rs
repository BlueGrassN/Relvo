#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use relvo_core::TargetEndpoint;
use relvo_core::dns::DnsResolver;
use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::GuardModule;
use relvo_core::sockopt::SocketOptions;
use relvo_core::tcp::TcpConfig;
use relvo_core::udp::UdpProxyConfig;
use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode, Protocol};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use uuid::Uuid;

const ID: Uuid = Uuid::from_u128(1);
const DEADLINE: Duration = Duration::from_secs(10);

fn assert_namespace() {
    let expected = std::env::var_os("RELVO_TEST_NETNS").expect("run the w4-udp launcher");
    let actual = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_eq!(actual.as_os_str(), expected.as_os_str());
    let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
    let names = devices
        .lines()
        .skip(2)
        .map(|row| row.split_once(':').unwrap().0.trim());
    assert!(names.eq(["lo"]), "expected only the loopback interface");
}

fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn manager() -> RuleManager {
    RuleManager::new(Runtime {
        local_node: Uuid::from_u128(2),
        routes: HashMap::new(),
        transports: Arc::new(TransportRegistry::new()),
        dns: Arc::new(DnsResolver::new().unwrap()),
        pipes: Arc::new(PipePool::new(4, 0)),
        udp_workers: NonZeroUsize::MIN,
        udp_capacity: NonZeroUsize::new(8).unwrap(),
        udp_idle_secs: NonZeroU64::new(30).unwrap(),
    })
}

fn rule(ports: RangeInclusive<u16>, mapping: PortMapMode, target: u16) -> Arc<Rule> {
    Arc::new(Rule {
        version: 1,
        listen_ip: Ipv4Addr::LOCALHOST.into(),
        ports,
        mapping,
        protocol: Protocol::TcpUdp,
        cutoff: CutoffMode::KeepExisting,
        hops: vec![],
        target: TargetEndpoint {
            host: "198.18.0.1".into(),
            port: target,
            weight: 1,
            dns_policy: DnsPolicy::System,
            // Fake-public netns target (DNAT to 127.0.0.1 by the launcher);
            // SSRF treats 198.18.0.0/15 as LAN space, so opt in here. The
            // 257-port rejection is checked before target validation.
            allow_private_lan: true,
        },
        guard: Arc::new(GuardModule::default()),
        tcp: TcpConfig {
            rule_id: ID,
            direct_options: SocketOptions {
                bind_ip: Some(Ipv4Addr::LOCALHOST.into()),
                ..Default::default()
            },
            ..Default::default()
        },
        udp_proxy: UdpProxyConfig::default(),
        udp_idle_override: None,
    })
}

// Let the kernel choose the first port, then bind the whole range to detect conflicts.
async fn allocate<T>(
    width: u16,
    mut bind: impl AsyncFnMut(RangeInclusive<u16>) -> io::Result<T>,
) -> io::Result<T> {
    let offset = width.checked_sub(1).unwrap();
    for _ in 0..32 {
        let anchor = TcpListener::bind(local(0)).await?.local_addr()?.port();
        let start = anchor.min(u16::MAX - offset);
        match bind(start..=start + offset).await {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
            outcome => return outcome,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "32 occupied ranges",
    ))
}

struct Backend {
    tcp: TcpListener,
    udp: UdpSocket,
}

async fn backends(width: u16) -> io::Result<Vec<Backend>> {
    allocate(width, async |ports| {
        let mut sockets = Vec::new();
        for port in ports {
            sockets.push(Backend {
                tcp: TcpListener::bind(local(port)).await?,
                udp: UdpSocket::bind(local(port)).await?,
            });
        }
        Ok(sockets)
    })
    .await
}

async fn open_tcp(listen: SocketAddr, backend: &TcpListener) -> io::Result<(TcpStream, TcpStream)> {
    let mut client = TcpStream::connect(listen).await?;
    let request = format!("TCP open for {listen}");
    client.write_all(request.as_bytes()).await?;
    let (mut peer, _) = backend.accept().await?;
    let mut data = vec![0; request.len()];
    peer.read_exact(&mut data).await?;
    assert_eq!(data, request.as_bytes());
    let reply = format!("TCP ready from {} for {listen}", backend.local_addr()?);
    peer.write_all(reply.as_bytes()).await?;
    data.resize(reply.len(), 0);
    client.read_exact(&mut data).await?;
    assert_eq!(data, reply.as_bytes());
    Ok((client, peer))
}

async fn finish_tcp(
    listen: SocketAddr,
    mut client: TcpStream,
    mut peer: TcpStream,
) -> io::Result<()> {
    let request = format!("TCP request for {listen}");
    let reply = format!("TCP reply from {} for {listen}", peer.local_addr()?);
    client.write_all(request.as_bytes()).await?;
    client.shutdown().await?;

    let mut data = Vec::new();
    peer.read_to_end(&mut data).await?;
    assert_eq!(data, request.as_bytes());
    peer.write_all(reply.as_bytes()).await?;
    peer.shutdown().await?;
    data.clear();
    client.read_to_end(&mut data).await?;
    assert_eq!(data, reply.as_bytes());
    Ok(())
}

async fn verify_udp(
    ports: RangeInclusive<u16>,
    targets: [usize; 3],
    backends: &[Backend],
) -> io::Result<()> {
    let client = UdpSocket::bind(local(0)).await?;
    let mut pending = HashMap::new();
    for (port, target) in ports.zip(targets) {
        let listen = local(port);
        let request = format!("UDP request for {listen}").into_bytes();
        client.send_to(&request, listen).await?;
        pending.insert(request, (listen, target));
    }

    // The shared backend can see the requests in any order. Identify each by its full payload.
    let mut sources = BTreeMap::new();
    let mut data = [0; 256];
    for target in targets {
        let (len, source) = backends[target].udp.recv_from(&mut data).await?;
        let (listen, expected) = pending
            .remove(&data[..len])
            .expect("unknown or repeated UDP request");
        assert_eq!(target, expected, "wrong backend for {listen}");
        sources.insert(listen, (target, source));
    }
    assert_eq!(sources.values().collect::<BTreeSet<_>>().len(), 3);

    // All three are outstanding on one client. Send the last ingress its reply first.
    for (listen, (target, source)) in sources.into_iter().rev() {
        let backend = &backends[target].udp;
        let reply = format!("UDP reply from {} for {listen}", backend.local_addr()?);
        backend.send_to(reply.as_bytes(), source).await?;
        let (len, sender) = client.recv_from(&mut data).await?;
        assert_eq!(sender, listen, "wrong ingress for {reply}");
        assert_eq!(&data[..len], reply.as_bytes());
    }
    Ok(())
}

async fn verify_mapping(mode: PortMapMode, targets: [usize; 3]) -> io::Result<()> {
    assert_namespace();
    timeout(DEADLINE, async {
        let count = u16::try_from(1 + targets.iter().max().unwrap()).unwrap();
        let backends = backends(count).await?;
        let base = backends[0].tcp.local_addr()?.port();
        let mut manager = manager();
        let ports = allocate(3, async |ports: RangeInclusive<u16>| {
            manager.apply(&[rule(ports.clone(), mode, base)]).await?;
            Ok(ports)
        })
        .await?;
        assert_eq!(manager.version(ID), Some(1));
        let keys: BTreeSet<_> = ports
            .clone()
            .flat_map(|p| [(local(p), Protocol::Tcp), (local(p), Protocol::Udp)])
            .collect();
        assert_eq!(manager.listeners().copied().collect::<BTreeSet<_>>(), keys);
        let mut streams = Vec::new();
        for (port, index) in ports.clone().zip(targets) {
            let listen = local(port);
            let (client, peer) = open_tcp(listen, &backends[index].tcp).await?;
            streams.push((listen, client, peer));
        }
        verify_udp(ports, targets, &backends).await?;
        for (listen, client, peer) in streams {
            finish_tcp(listen, client, peer).await?;
        }
        manager.shutdown().await;
        Ok(())
    })
    .await
    .expect("timed out forwarding on a mapped TCP/UDP port")
}

#[tokio::test]
#[ignore = "requires the isolated w4-udp loopback namespace"]
async fn one_to_one_dispatches_both_protocols_to_consecutive_backends() -> io::Result<()> {
    verify_mapping(PortMapMode::Range1To1, [0, 1, 2]).await
}

#[tokio::test]
#[ignore = "requires the isolated w4-udp loopback namespace"]
async fn many_to_one_dispatches_both_protocols_to_one_backend() -> io::Result<()> {
    verify_mapping(PortMapMode::PortToPort, [0, 0, 0]).await
}

fn range_listeners(ports: &RangeInclusive<u16>) -> io::Result<BTreeSet<(&'static str, String)>> {
    let mut listeners = BTreeSet::new();
    // TCP_LISTEN and unconnected UDP sockets only. Established flows and TIME_WAIT are irrelevant.
    for (table, state) in [("tcp", "0A"), ("udp", "07"), ("tcp6", "0A"), ("udp6", "07")] {
        let contents = match std::fs::read_to_string(format!("/proc/net/{table}")) {
            Err(err) if table.ends_with('6') && err.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        for row in contents.lines().skip(1) {
            let mut fields = row.split_whitespace();
            let endpoint = fields.nth(1).expect("local endpoint in kernel socket row");
            if fields.nth(1).expect("socket state") == state {
                let (_, port) = endpoint.rsplit_once(':').expect("hex address:port");
                if ports.contains(&u16::from_str_radix(port, 16).unwrap()) {
                    listeners.insert((table, endpoint.to_owned()));
                }
            }
        }
    }
    Ok(listeners)
}

#[tokio::test]
#[ignore = "requires the isolated w4-udp loopback namespace"]
async fn rejects_257_ports_before_binding_publishing_or_dialing() -> io::Result<()> {
    assert_namespace();
    timeout(DEADLINE, async {
        let backend = backends(1).await?.pop().unwrap();
        let target = backend.tcp.local_addr()?.port();
        // A bind before width validation would conflict immediately on either protocol.
        let (ports, _occupied) = allocate(257, async |ports: RangeInclusive<u16>| {
            let addr = local(*ports.start());
            let tcp = TcpListener::bind(addr).await?;
            let udp = UdpSocket::bind(addr).await?;
            Ok((ports, Backend { tcp, udp }))
        })
        .await?;
        let port = *ports.start();
        let mut manager = manager();
        let proposed = rule(ports.clone(), PortMapMode::PortToPort, target);
        let before = range_listeners(&ports)?;
        let ip = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
        for table in ["tcp", "udp"] {
            assert!(before.contains(&(table, format!("{ip:08X}:{port:04X}"))));
        }
        let error = manager.apply(&[proposed]).await.unwrap_err();
        assert_eq!(range_listeners(&ports)?, before, "range listeners changed");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(manager.version(ID), None);
        assert_eq!(manager.listeners().count(), 0);
        let mut buf = [0; 8];
        let traffic = async {
            tokio::select! {
                result = backend.tcp.accept() => panic!("unsolicited TCP dial: {result:?}"),
                result = backend.udp.recv_from(&mut buf) => panic!("unsolicited UDP packet: {result:?}"),
            }
        };
        assert!(timeout(Duration::from_millis(200), traffic).await.is_err());
        manager.shutdown().await;
        Ok(())
    })
    .await
    .expect("timed out checking rejected range")
}
