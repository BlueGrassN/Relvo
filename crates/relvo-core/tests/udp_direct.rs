#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use relvo_core::guard::GuardModule;
use relvo_core::sockopt::{SocketOptions, bind_udp};
use relvo_core::udp::{UdpProxyConfig, UdpRelay, UdpRelayConfig};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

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

async fn socket() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

fn bind_relay(
    backend: &UdpSocket,
    workers: usize,
    idle: u64,
) -> (UdpRelay, SocketAddr, Arc<GuardModule>) {
    let guard = Arc::new(GuardModule::default());
    let config = UdpRelayConfig {
        target: ([198, 18, 0, 1], backend.local_addr().unwrap().port()).into(),
        workers: NonZeroUsize::new(workers).unwrap(),
        capacity: NonZeroUsize::new(128).unwrap(),
        idle: NonZeroU64::new(idle).unwrap(),
        guard: guard.clone(),
        proxy: UdpProxyConfig::default(),
        allow_private_lan: true,
        egress_bind_ip: Some(Ipv4Addr::LOCALHOST.into()),
        listener_options: SocketOptions::default(),
    };
    let (relay, listen) = UdpRelay::bind((Ipv4Addr::LOCALHOST, 0).into(), config).unwrap();
    (relay, listen, guard)
}

// Read the kernel receive backlog while the two workers have not yet been started.
fn receive_queues(listen: SocketAddr) -> Vec<u64> {
    let ip = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let key = format!("{ip:08X}:{:04X}", listen.port());
    std::fs::read_to_string("/proc/net/udp")
        .unwrap()
        .lines()
        .skip(1)
        .filter_map(|row| {
            let mut fields = row.split_whitespace();
            if fields.nth(1).unwrap() != key {
                return None;
            }
            // After the local endpoint come the remote endpoint, state and tx_queue:rx_queue.
            let (_, rx) = fields.nth(2).unwrap().split_once(':').unwrap();
            Some(u64::from_str_radix(rx, 16).unwrap())
        })
        .collect()
}

async fn receive(socket: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut buffer = [0; 32];
    let (len, source) = socket.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..len], expected);
    source
}

#[tokio::test]
#[ignore = "requires the isolated w4-udp loopback namespace"]
async fn both_reuseport_queues_forward_full_cone_sessions() {
    assert_namespace();
    timeout(Duration::from_secs(10), async {
        let backend = socket().await;
        let alternate = socket().await;
        assert_ne!(
            alternate.local_addr().unwrap(),
            backend.local_addr().unwrap()
        );
        let (relay, listen, _) = bind_relay(&backend, 2, 30);

        // Joining without SO_REUSEADDR requires SO_REUSEPORT on the existing members too.
        let join = SocketOptions {
            reuse_port: true,
            ..Default::default()
        };
        drop(bind_udp(listen, &join).expect("join the kernel reuseport group"));
        assert_eq!(receive_queues(listen), [0, 0]);
        let mut clients = Vec::new();
        let mut occupied = 0;
        for id in 0..64u8 {
            let client = socket().await;
            client.send_to(&[id], listen).await.unwrap();
            clients.push(client);
            occupied = receive_queues(listen)
                .into_iter()
                .filter(|&rx| rx > 0)
                .count();
            if occupied == 2 {
                break;
            }
        }
        assert_eq!(occupied, 2, "both kernel queues must hold a datagram");

        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        let mut sources = vec![None; clients.len()];
        for _ in &clients {
            let mut packet = [0; 32];
            let (len, source) = backend.recv_from(&mut packet).await.unwrap();
            assert_eq!(len, 1);
            let id = packet[0];
            assert!(sources[usize::from(id)].replace(source).is_none());
            backend.send_to(&[id, 1], source).await.unwrap();
        }
        for (id, (client, source)) in clients.iter().zip(sources).enumerate() {
            let id = u8::try_from(id).unwrap();
            let source = source.unwrap();
            assert_eq!(receive(client, &[id, 1]).await, listen);
            // The direct upstream is connect()ed: a forged reply from an
            // alternate source is dropped by the kernel and never forwarded.
            alternate.send_to(&[id, 2], source).await.unwrap();
            assert!(
                timeout(Duration::from_millis(150), client.recv(&mut [0; 32]))
                    .await
                    .is_err()
            );
            backend.send_to(&[id, 2], source).await.unwrap();
            assert_eq!(receive(client, &[id, 2]).await, listen);
            client.send_to(&[id, 3], listen).await.unwrap();
            assert_eq!(receive(&backend, &[id, 3]).await, source);
        }
        stop.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .expect("both queues must drain and every client must receive both replies");
}

#[tokio::test]
#[ignore = "requires the isolated w4-udp loopback namespace"]
async fn two_second_idle_expiry_releases_the_refreshed_association() {
    assert_namespace();
    timeout(Duration::from_secs(15), async {
        let backend = socket().await;
        let client = socket().await;
        let (relay, listen, guard) = bind_relay(&backend, 1, 2);
        let stop = CancellationToken::new();
        let task = tokio::spawn(relay.run(stop.clone()));
        client.send_to(b"open", listen).await.unwrap();
        let source = receive(&backend, b"open").await;
        assert_eq!(guard.active_connections(), 1);

        let silent = socket().await;
        silent.send_to(b"control", listen).await.unwrap();
        let silent_source = receive(&backend, b"control").await;
        assert_ne!(source, silent_source);
        assert_eq!(guard.active_connections(), 2);

        // Both clients stay silent. Refresh only the first association, via its replies.
        for sequence in 0..10u8 {
            let packet = [b'R', sequence];
            backend.send_to(&packet, source).await.unwrap();
            assert_eq!(receive(&client, &packet).await, listen);
            assert!((1..=2).contains(&guard.active_connections()));
            if sequence < 9 {
                sleep(Duration::from_millis(500)).await;
            }
        }
        let _control_port = UdpSocket::bind(silent_source)
            .await
            .expect("silent association should have released its endpoint");
        assert_eq!(guard.active_connections(), 1);
        let last_reply = Instant::now();
        backend.send_to(b"still active", source).await.unwrap();
        assert_eq!(receive(&client, b"still active").await, listen);
        assert_eq!(guard.active_connections(), 1);

        // Two full idle seconds must pass. Allow for whole-second timestamps and the next sweep.
        timeout(Duration::from_millis(4500), async {
            while guard.active_connections() != 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("idle association should expire on the coarse clock sweep");
        assert!(
            last_reply.elapsed() >= Duration::from_secs(2),
            "expired too early after the final reply"
        );

        // Keep the released endpoint bound while reopening from the very same client.
        let _released = UdpSocket::bind(source)
            .await
            .expect("expired upstream socket was closed");
        client.send_to(b"reopen", listen).await.unwrap();
        let new_source = receive(&backend, b"reopen").await;
        assert_ne!(source, new_source);
        backend.send_to(b"new session", new_source).await.unwrap();
        assert_eq!(receive(&client, b"new session").await, listen);
        assert_eq!(guard.active_connections(), 1);
        stop.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .expect("timed out waiting for UDP traffic or idle collection");
}

#[path = "udp/bursts.rs"]
mod bursts;
