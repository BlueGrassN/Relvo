//! E2E-06 uses the same isolated, authenticated chain and egress DNS trap as
//! E2E-08. Each hop and via endpoint accept exactly one transport connection.
use super::{BIND, Chain, Dns, Duration, FrameCmd, UdpSocket, WAIT, drain_hops, fixture, timeout};
use std::collections::HashSet;

const CLIENTS: usize = 8;

async fn connected_clients(ingress: std::net::SocketAddr) -> Vec<UdpSocket> {
    let mut clients = Vec::new();
    for _ in 0..=CLIENTS {
        let client = UdpSocket::bind(BIND).await.unwrap();
        client.connect(ingress).await.unwrap();
        clients.push(client);
    }
    clients
}

async fn request_round(clients: &[UdpSocket], round: u8) {
    for (id, c) in clients[..CLIENTS].iter().enumerate() {
        c.send(&[0, u8::try_from(id).unwrap(), round, 255])
            .await
            .unwrap();
    }
}

async fn exercise(segments: u8) {
    let answer = fixture();
    let dns = Dns::bind().await;
    let origin = UdpSocket::bind(BIND).await.unwrap();
    let port = origin.local_addr().unwrap().port();
    dns.observe(answer, async {
        let mut chain = Chain::start(&dns, segments, FrameCmd::UdpMux, port, false).await;
        let exchange = async {
            let clients = connected_clients(chain.ingress).await;
            let mut previous = vec![None; CLIENTS];
            let other = UdpSocket::bind(BIND).await.unwrap();
            let mut buf = [0; 512];
            for round in 0..3u8 {
                // All 8 requests outstanding before the first response.
                request_round(&clients, round).await;
                let mut peers = HashSet::new();
                for _ in 0..CLIENTS {
                    let (len, peer) = origin.recv_from(&mut buf).await.unwrap();
                    let id = buf[1] as usize;
                    assert_eq!(&buf[..len], &[0, u8::try_from(id).unwrap(), round, 255]);
                    assert!(peers.insert(peer), "shared upstream socket");
                    if let Some(old) = previous[id].replace(peer) {
                        assert_eq!(old, peer);
                    }
                }
                drain_hops(&chain.meters, 4 * CLIENTS, 0);
                assert_eq!(chain.meters[0].active_udp_sessions.load(), CLIENTS as u64);
                for id in (0..CLIENTS).rev() {
                    let peer = previous[id].unwrap();
                    other.send_to(b"wrong source", peer).await.unwrap();
                    origin
                        .send_to(&[round, 0x5a, u8::try_from(id).unwrap()], peer)
                        .await
                        .unwrap();
                }
                for (id, c) in clients[..CLIENTS].iter().enumerate() {
                    let len = c.recv(&mut buf).await.unwrap();
                    assert_eq!(&buf[..len], &[round, 0x5a, u8::try_from(id).unwrap()]);
                }
                drain_hops(&chain.meters, 0, 3 * CLIENTS);
            }
            // The configured cap rejects #9 without displacing any live peer.
            clients[CLIENTS].send(b"over quota").await.unwrap();
            assert!(
                timeout(Duration::from_millis(120), origin.recv_from(&mut buf))
                    .await
                    .is_err()
            );
            assert_eq!(chain.meters[0].total_conns.load(), CLIENTS as u64);
            while chain.meters[0].active_udp_sessions.load() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Reuse a client address only after all old ids were closed. No
            // second hop can accept, so recovery also proves stream reuse.
            clients[0].send(b"new").await.unwrap();
            let (len, new_peer) = origin.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"new");
            for retired in previous.into_iter().flatten() {
                assert_ne!(new_peer, retired);
                origin.send_to(b"late", retired).await.unwrap();
            }
            origin.send_to(b"fresh", new_peer).await.unwrap();
            let len = clients[0].recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"fresh");
            drain_hops(&chain.meters, 3, 5);
            if segments == 3 {
                super::route::replace_target(&mut chain.manager, chain.ingress, &chain.meters[0])
                    .await;
                timeout(Duration::from_millis(500), async {
                    while chain.meters[0].active_udp_sessions.load() != 0 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("publication kept the retired path active until idle");
                origin.send_to(b"obsolete", new_peer).await.unwrap();
                assert!(
                    timeout(Duration::from_millis(80), clients[0].recv(&mut buf))
                        .await
                        .is_err()
                );
            } else {
                // Removing a KeepExisting listener preserves its established
                // association without admitting new client addresses.
                chain.manager.apply(&[]).await.unwrap();
                clients[1].send(b"blocked").await.unwrap();
                clients[0].send(b"drain").await.unwrap();
                let (len, peer) = origin.recv_from(&mut buf).await.unwrap();
                assert_eq!(peer, new_peer);
                assert_eq!(&buf[..len], b"drain");
                origin.send_to(b"yes", peer).await.unwrap();
                let len = clients[0].recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"yes");
                drain_hops(&chain.meters, 5, 3);
            }
            chain.manager.shutdown().await;
        };
        tokio::join!(exchange, chain.tasks.join_all());
        for meter in &chain.meters {
            assert!(meter.active_udp_sessions.is_drained());
        }
        drain_hops(&chain.meters, 0, 0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated mtls-chain loopback namespace"]
async fn shared_udp_one_hop() {
    timeout(WAIT, exercise(1)).await.unwrap();
}

#[tokio::test]
#[ignore = "requires isolated mtls-chain loopback namespace"]
async fn shared_udp_tls_wss_tls() {
    timeout(WAIT, exercise(3)).await.unwrap();
}
