//! Use the DIRECT namespace's DNAT alias for each network-facing relay
//! socket. Its peer address remains the alias, even on the inbound side.
use super::*;
use socket2::Socket;

const LIMIT: usize = 128 * 1024;

async fn pair(listener: &TcpListener, network: bool) -> (TcpStream, TcpStream) {
    let host = if network {
        FIXTURE
    } else {
        Ipv4Addr::LOCALHOST
    };
    let relay = TcpStream::connect((host, listener.local_addr().unwrap().port()))
        .await
        .unwrap();
    assert_eq!(relay.peer_addr().unwrap().ip(), host);
    let (peer, _) = listener.accept().await.unwrap();
    (relay, peer)
}

fn observe(stream: &TcpStream) -> Socket {
    let socket = SockRef::from(stream).try_clone().unwrap();
    socket.set_recv_buffer_size(LIMIT).unwrap();
    socket
}

#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn queue_hints_follow_the_destination_and_preserve_explicit_options() {
    timeout(WAIT, async {
        for (left, right, explicit) in [
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (true, true, false),
            (false, true, true),
        ] {
            let mut fixture = Fixture::new().await;
            let (a, mut client) = pair(&fixture.ingress, left).await;
            let (b, mut target) = pair(&fixture.destination, right).await;
            let sockets = [observe(&a), observe(&b)];
            let before = sockets.each_ref().map(|s| s.recv_buffer_size().unwrap());
            if explicit {
                let cfg = &mut Arc::get_mut(&mut fixture.module).unwrap().config;
                cfg.direct_options.recv_buffer_size = Some(LIMIT);
                cfg.direct_options.send_buffer_size = Some(LIMIT);
            }
            let relay = tokio::spawn(async move {
                fixture
                    .module
                    .relay_direct(a, b, Bytes::new())
                    .await
                    .unwrap()
            });
            deliver(&mut client, &mut target, b"forward").await;
            deliver(&mut target, &mut client, b"reverse").await;
            for (i, network, other_network) in [(0, left, right), (1, right, left)] {
                let expected = if !explicit && !network && other_network {
                    before[i].min(LIMIT)
                } else {
                    before[i]
                };
                assert_eq!(sockets[i].recv_buffer_size().unwrap(), expected);
                let lowat = sockets[i].tcp_notsent_lowat().unwrap();
                assert_eq!(lowat as usize, if !explicit && network { LIMIT } else { 0 });
            }
            drop(sockets);
            let stats = Flow {
                client,
                target,
                relay,
            }
            .finish()
            .await;
            assert_eq!((stats.a_to_b, stats.b_to_a), (7, 7));
            assert!(!stats.fallback_used);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn a_blocked_network_write_does_not_delay_a_reverse_reply_or_fin() {
    timeout(WAIT, async {
        let fixture = Fixture::new().await;
        let (a, mut client) = pair(&fixture.ingress, true).await;
        let (b, mut target) = pair(&fixture.destination, true).await;
        let view = SockRef::from(&b).try_clone().unwrap();
        view.set_tcp_notsent_lowat(4096).unwrap();
        let module = fixture.module.clone();
        let relay =
            tokio::spawn(async move { module.relay_direct(a, b, Bytes::new()).await.unwrap() });
        let data = payload(7, 131_072);
        let (mut rx, mut tx) = client.split();
        let upload = async {
            tx.write_all(&data).await.unwrap();
            tx.shutdown().await.unwrap();
        };
        let reply = async {
            wait_for_leases(&fixture.module.pipes, 1).await;
            assert_eq!(view.tcp_notsent_lowat().unwrap(), 4096);
            drop(view);
            target.write_all(b"reply").await.unwrap();
            target.shutdown().await.unwrap();
            let mut reply = Vec::new();
            rx.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
            receive_record(&mut target, &data).await;
            assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
        };
        tokio::join!(upload, reply);
        let stats = relay.await.unwrap();
        assert_eq!((stats.a_to_b, stats.b_to_a), (data.len() as u64, 5));
        assert!(!stats.fallback_used);
        assert_eq!(fixture.module.pipes.in_use(), 0);
    })
    .await
    .unwrap();
}
