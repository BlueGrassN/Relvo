use std::collections::HashMap;
use std::net::Ipv4Addr;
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
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use uuid::Uuid;

const ID: Uuid = Uuid::from_u128(1);
const WAIT: Duration = Duration::from_secs(5);

async fn echo_until_close(mut stream: TcpStream) {
    let mut buffer = [0u8; 1024];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                if stream.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
async fn rst_fixture() -> (RuleManager, u16) {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = echo.accept().await {
            tokio::spawn(echo_until_close(stream));
        }
    });
    let listen_port = free_port().await;
    let rule = Arc::new(Rule {
        version: 1,
        listen_ip: Ipv4Addr::LOCALHOST.into(),
        ports: listen_port..=listen_port,
        mapping: PortMapMode::PortToPort,
        protocol: Protocol::Tcp,
        cutoff: CutoffMode::KeepExisting,
        hops: Vec::new(),
        target: TargetEndpoint {
            host: "198.18.0.1".to_string(),
            port: echo_port,
            weight: 1,
            dns_policy: DnsPolicy::System,
            allow_private_lan: true,
        },
        guard: Arc::new(GuardModule::default()),
        tcp: TcpConfig {
            rule_id: ID,
            ..TcpConfig::default()
        },
        udp_proxy: relvo_core::udp::UdpProxyConfig::default(),
        udp_idle_override: None,
    });
    let rt = Runtime {
        local_node: Uuid::from_u128(3),
        routes: HashMap::new(),
        transports: Arc::new(TransportRegistry::new()),
        dns: Arc::new(DnsResolver::new().unwrap()),
        pipes: Arc::new(PipePool::new(8, 0)),
        udp_workers: NonZeroUsize::MIN,
        udp_capacity: NonZeroUsize::new(8).unwrap(),
        udp_idle_secs: NonZeroU64::new(30).unwrap(),
    };
    let mut manager = RuleManager::new(rt);
    manager.apply(std::slice::from_ref(&rule)).await.unwrap();
    assert_eq!(manager.version(ID), Some(1));
    (manager, listen_port)
}

/// Regression for P0-01: the dispatcher used to sleep 100 ms on *any*
/// `accept()` error, throttling a RST flood to ~10 conn/s. After a burst of
/// connections reset before accept, a normal client must still be served
/// promptly. (The precise transient/backoff/fatal split is covered by the
/// classifier unit tests in `dispatcher.rs`.)
#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn rst_flood_does_not_stall_the_dispatcher_accept_loop() {
    timeout(WAIT, async {
        let (manager, listen_port) = rst_fixture().await;

        // Flood: connect, leave unread bytes, drop so the peer sees a RST
        // around accept time, then prove a normal exchange still completes.
        for _ in 0..32 {
            if let Ok(mut stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, listen_port)).await {
                let _ = stream.write_all(b"rst").await;
                drop(stream);
            }
        }

        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, listen_port))
            .await
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut received = [0u8; 5];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"hello");
        drop(client);

        manager.shutdown().await;
    })
    .await
    .unwrap_or_else(|_| panic!("dispatcher stalled after RST flood: {WAIT:?}"));
}

/// E2E-03: 200 concurrent peers abort with `SO_LINGER(0)` (immediate RST,
/// no FIN) around accept time. The process and dispatcher must survive —
/// the survivor echo below can only complete if neither died (a `SIGPIPE`
/// death would terminate the test binary). The "one handler panic does
/// not kill siblings" half is covered by
/// `tcp_unit/policy.rs: listener_survives_a_connection_panic_and_releases_permits_on_shutdown`
/// and `engine_test.rs: child_panic_releases_guard_and_listener_accepts_another_client`.
#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn concurrent_linger_zero_rst_flood_preserves_survivor_exchange() {
    timeout(Duration::from_secs(10), async {
        let (manager, listen_port) = rst_fixture().await;
        let mut flood = Vec::with_capacity(200);
        for _ in 0..200 {
            flood.push(tokio::spawn(async move {
                if let Ok(mut stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, listen_port)).await
                {
                    // Linger 0: close() sends RST immediately instead of FIN.
                    let _ = SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                    let _ = stream.write_all(b"rst-flood").await;
                    drop(stream);
                }
            }));
        }
        for task in flood {
            let _ = task.await;
        }
        // Survivor: a normal client still completes a full echo round-trip.
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, listen_port))
            .await
            .unwrap();
        client.write_all(b"survivor").await.unwrap();
        let mut received = [0u8; 8];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"survivor");
        drop(client);
        assert_eq!(manager.version(ID), Some(1));
        manager.shutdown().await;
    })
    .await
    .unwrap_or_else(|_| panic!("dispatcher stalled after linger-0 RST flood"));
}
