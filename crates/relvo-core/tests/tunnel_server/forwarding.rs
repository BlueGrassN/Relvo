#[tokio::test]
async fn udp_stream_cannot_request_a_relay() {
    // Shared UDP uses UdpMux. Plain UDP streams are single-hop.
    let mut frame = staged_header("udp.example.invalid.:6000");
    frame.cmd = FrameCmd::UdpStream;
    let mut wire = Vec::new();
    assert!(write_header(&mut wire, &frame).await.is_err());
    assert_eq!(wire, b"");
}

async fn check_relay_peer(
    peer: &dyn relvo_transport::SessionAcceptor,
    assigned: bool,
    target: &str,
) {
    let accepted = peer.accept_session().await;
    if !assigned {
        // Two-phase accept: accept_session returns the lazy session at once;
        // the rejected handshake surfaces when the stream is opened.
        let session = accepted.unwrap();
        let opened = session.open_stream().await;
        let desc = match &opened {
            Ok(_) => "Ok(stream)".to_string(),
            Err(error) => format!("Err({error:?})"),
        };
        assert!(
            matches!(opened, Err(TransportError::Tls(_))),
            "opened={desc}"
        );
        return;
    }
    let session = accepted.unwrap();
    let mut stream = session.open_stream().await.unwrap();
    let mut expected = staged_header(target);
    expected.hop_ttl = 1;
    assert_eq!(read_header(&mut stream).await.unwrap(), expected);
    let mut request = Vec::new();
    stream.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, b"request");
    stream.write_all(b"reply").await.unwrap();
    stream.shutdown().await.unwrap();
}

async fn check_private_relay(scheme: &str) {
    let transports = identities();
    let via = TcpListener::bind(LOOPBACK).await.unwrap();
    let endpoint = local_endpoint(scheme, via.local_addr().unwrap());
    let policy = Policy {
        relay: Some((NEXT, endpoint)),
        ..Default::default()
    };
    let relay = TunnelServerModule::new(
        transports(RELAY),
        DnsResolver::new().unwrap(),
        Arc::new(policy),
        None,
    );
    let listener = relay.listen(&private_config("tls")).await.unwrap();
    let frame = staged_header("MiXeD.example.invalid.:443");
    let cfg = private_config(scheme);
    let ingress = transports(PREVIOUS);

    for node in [NEXT, Uuid::from_u128(18)] {
        let peer = transports(node).listen(&cfg).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        // Keep the configured via socket fixed while changing the node behind it.
        let bridge = async {
            let (mut incoming, _) = via.accept().await.unwrap();
            let mut outgoing = TcpStream::connect(peer_addr).await.unwrap();
            tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await
        };
        let (mut client, handler) = open_relay(&relay, &listener, &ingress).await;
        write_header(&mut client, &frame).await.unwrap();
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();

        let receive = check_relay_peer(peer.as_ref(), node == NEXT, &frame.target);
        let (result, (), bridged) = tokio::join!(handler, receive, bridge);
        let result = result.unwrap();
        if node == NEXT {
            result.unwrap();
            bridged.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
        } else {
            assert!(
                matches!(result, Err(CoreError::Transport(TransportError::Tls(reason)))
                if reason.contains("assigned node"))
            );
        }
    }
}

#[tokio::test]
async fn relay_rejects_stale_plan_and_unapproved_predecessor_before_dialing() {
    timeout(DEADLINE, async {
        let transports = identities();
        let via = TcpListener::bind(LOOPBACK).await.unwrap();
        let policy = Policy {
            relay: Some((NEXT, local_endpoint("tls", via.local_addr().unwrap()))),
            ..Default::default()
        };
        let relay = TunnelServerModule::new(
            transports(RELAY),
            DnsResolver::new().unwrap(),
            Arc::new(policy),
            None,
        );
        let listener = relay.listen(&private_config("tls")).await.unwrap();
        for (peer, plan) in [(PREVIOUS, [8; 16]), (NEXT, PLAN)] {
            let (mut client, handler) = open_relay(&relay, &listener, &transports(peer)).await;
            let mut frame = staged_header("target.example.invalid.:443");
            frame.plan = Some(plan);
            write_header(&mut client, &frame).await.unwrap();
            assert!(matches!(
                handler.await.unwrap(),
                Err(CoreError::PolicyDenied(_))
            ));
        }
        assert!(
            timeout(Duration::from_millis(50), via.accept())
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_relay_authenticates_the_approved_node_before_forwarding_rv() {
    timeout(DEADLINE, check_private_relay("tls")).await.unwrap();
}

#[tokio::test]
async fn wss_relay_authenticates_the_approved_node_before_forwarding_rv() {
    timeout(DEADLINE, check_private_relay("wss")).await.unwrap();
}

fn source_options(ip: IpAddr) -> SocketOptions {
    SocketOptions {
        bind_ip: Some(ip),
        ..SocketOptions::default()
    }
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

async fn final_tcp_egress(pool: Option<Arc<PipePool>>) {
    timeout(DEADLINE, async {
        let target = TcpListener::bind(LOOPBACK).await.unwrap();
        let addr = target.local_addr().unwrap();
        let dst = connect_tcp(addr, &source_options(Ipv4Addr::LOCALHOST.into()))
            .await
            .unwrap();
        let (mut upstream, peer) = target.accept().await.unwrap();
        assert_eq!(dst.peer_addr().unwrap(), addr);
        assert_eq!(dst.local_addr().unwrap(), peer);
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);

        let (mut client, src) = tcp_pair().await;
        let prefix = encode_ppv1(
            "198.51.100.10:5000".parse().unwrap(),
            "203.0.113.20:9000".parse().unwrap(),
        )
        .unwrap();
        let handler = tokio::spawn(async move {
            forward_connected(
                TunnelStream::Raw(src),
                EgressSocket::Tcp(dst),
                prefix,
                pool.as_deref(),
            )
            .await
        });
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        upstream.read_to_end(&mut request).await.unwrap();
        assert_eq!(
            request,
            b"PROXY TCP4 198.51.100.10 203.0.113.20 5000 9000\r\nrequest"
        );
        upstream.write_all(b"response").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
        handler.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn final_tcp_egress_copies_with_no_pipe_pool() {
    final_tcp_egress(None).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn final_tcp_egress_splices_connected_native_streams() {
    let pool = Arc::new(PipePool::new(4, 4096));
    final_tcp_egress(Some(Arc::clone(&pool))).await;
    assert!(pool.total_created() > 0, "no splice pipe was used");
    assert_eq!(pool.in_use(), 0);
}

async fn open_udp_egress(
    target: &UdpSocket,
    prefix: bytes::Bytes,
) -> (TcpStream, tokio::task::JoinHandle<Result<(), CoreError>>) {
    let addr = target.local_addr().unwrap();
    let wildcard = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let options = source_options(addr.ip());
    let socket =
        UdpSocket::from_std(bind_udp(wildcard.parse().unwrap(), &options).unwrap()).unwrap();
    assert_eq!(socket.local_addr().unwrap().ip(), addr.ip());
    socket.connect(addr).await.unwrap();
    assert_eq!(socket.peer_addr().unwrap(), addr);

    let (client, stream) = tcp_pair().await;
    let handler = tokio::spawn(async move {
        forward_connected(
            TunnelStream::Raw(stream),
            EgressSocket::Udp(socket),
            prefix,
            None,
        )
        .await
    });
    (client, handler)
}

struct CapturedLogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct CapturedLogMakeWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogMakeWriter {
    type Writer = CapturedLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CapturedLogWriter(Arc::clone(&self.0))
    }
}

/// Serializes the two oversized-first-packet scenarios that share one
/// warn callsite. The capture subscriber is installed exactly once,
/// before either scenario can emit it: a callsite first evaluated with
/// no subscriber caches disabled interest for the rest of this test
/// binary's parallel run, which later installs do not rebuild.
fn oversized_scenario_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));
    &LOCK
}

fn log_capture() -> Arc<std::sync::Mutex<Vec<u8>>> {
    static CAPTURE: std::sync::LazyLock<Arc<std::sync::Mutex<Vec<u8>>>> =
        std::sync::LazyLock::new(|| {
            let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
            let subscriber = tracing_subscriber::fmt::Subscriber::builder()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(CapturedLogMakeWriter(Arc::clone(&captured)))
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            captured
        });
    Arc::clone(&CAPTURE)
}

async fn check_final_udp_egress_drops_oversized_first_packet_then_wraps_exact_limit()
-> (usize, usize) {
    timeout(DEADLINE, async {
        let target = UdpSocket::bind(LOOPBACK).await.unwrap();
        let source = "198.51.100.10:5000".parse().unwrap();
        let destination = "203.0.113.20:9000".parse().unwrap();
        let prefix = wrap_udp_ppv2(source, destination, &[]).unwrap();
        let prefix_len = prefix.len();
        let limit = MAX_UDP_DGRAM_LEN - prefix_len;
        let (mut client, handler) = open_udp_egress(&target, prefix).await;
        write_udp_dgram(&mut client, &vec![0; limit + 1])
            .await
            .unwrap();
        let first = vec![7; limit];
        write_udp_dgram(&mut client, &first).await.unwrap();

        let mut wire = vec![0; MAX_UDP_DGRAM_LEN + 1];
        let (size, peer) = target.recv_from(&mut wire).await.unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(size, MAX_UDP_DGRAM_LEN);
        let trusted = ["127.0.0.1/32".parse().unwrap()];
        let (metadata, payload) = unwrap_udp_ppv2_endpoints(&wire[..size], peer, &trusted).unwrap();
        assert_eq!(metadata, Some((source, destination)));
        assert_eq!(payload, first);

        let mut reply = Vec::new();
        // A follow-up has the full datagram budget and no proxy prefix.
        let maximum = vec![1; MAX_UDP_DGRAM_LEN];
        for packet in [maximum.as_slice(), b"next".as_slice(), b"".as_slice()] {
            write_udp_dgram(&mut client, packet).await.unwrap();
            let (size, other_peer) = target.recv_from(&mut wire).await.unwrap();
            assert_eq!(other_peer, peer);
            assert_eq!(&wire[..size], packet);
            target.send_to(packet, peer).await.unwrap();
            assert_eq!(
                read_udp_dgram(&mut client, &mut reply).await.unwrap(),
                Some(packet.len())
            );
            assert_eq!(reply, packet);
        }
        handler.abort();
        (prefix_len, limit + 1)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn final_udp_egress_drops_oversized_first_packet_then_wraps_exact_limit() {
    let _scenario = oversized_scenario_lock().lock().await;
    let _capture = log_capture();
    check_final_udp_egress_drops_oversized_first_packet_then_wraps_exact_limit().await;
}
#[tokio::test]

async fn final_udp_egress_oversized_first_packet_warns_once_with_drop_fields() {
    const MESSAGE: &str = "dropping oversized UDP datagram exceeding Proxy Protocol prefix limit";
    let _scenario = oversized_scenario_lock().lock().await;
    let captured = log_capture();
    let start = captured.lock().unwrap().len();
    let (prefix_len, packet_len) =
        check_final_udp_egress_drops_oversized_first_packet_then_wraps_exact_limit().await;
    let output = String::from_utf8(captured.lock().unwrap()[start..].to_vec()).unwrap();
    let warnings: Vec<&str> = output
        .lines()
        .filter(|line| line.contains(MESSAGE))
        .collect();
    assert_eq!(warnings.len(), 1, "captured log:\n{output}");
    let warning = warnings[0];
    assert!(warning.contains("WARN"), "captured log:\n{output}");
    assert!(warning.contains("dropped=1 "), "captured log:\n{output}");
    assert!(
        warning.contains(&format!("prefix_len={prefix_len}")),
        "captured log:\n{output}"
    );
    assert!(
        warning.contains(&format!("packet_len={packet_len}")),
        "captured log:\n{output}"
    );
}

#[tokio::test]
async fn final_udp_egress_drops_oversized_ipv6_replies_and_keeps_forwarding() {
    timeout(DEADLINE, async {
        let target = UdpSocket::bind(LOOPBACK_V6).await.unwrap();
        let (mut client, handler) = open_udp_egress(&target, bytes::Bytes::new()).await;
        write_udp_dgram(&mut client, b"request").await.unwrap();
        let mut request = [0; 16];
        let (size, peer) = target.recv_from(&mut request).await.unwrap();
        assert_eq!(peer.ip(), target.local_addr().unwrap().ip());
        assert_eq!(&request[..size], b"request");

        // The second packet exceeds the receive buffer and is truncated on Linux.
        for size in [MAX_UDP_DGRAM_LEN + 1, MAX_UDP_DGRAM_LEN + 20] {
            assert_eq!(target.send_to(&vec![0; size], peer).await.unwrap(), size);
        }
        target.send_to(b"reply", peer).await.unwrap();
        let mut reply = Vec::new();
        assert_eq!(
            read_udp_dgram(&mut client, &mut reply).await.unwrap(),
            Some(5)
        );
        assert_eq!(reply, b"reply");
        handler.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn final_udp_egress_delivers_delayed_reply_after_client_half_close() {
    timeout(Duration::from_secs(8), async {
        let target = UdpSocket::bind(LOOPBACK).await.unwrap();
        let (mut client, handler) = open_udp_egress(&target, bytes::Bytes::new()).await;
        write_udp_dgram(&mut client, b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut packet = [0; 16];
        let (size, peer) = target.recv_from(&mut packet).await.unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(&packet[..size], b"request");

        tokio::time::sleep(Duration::from_millis(100)).await;
        target.send_to(b"reply", peer).await.unwrap();
        let mut reply = Vec::new();
        assert_eq!(
            read_udp_dgram(&mut client, &mut reply).await.unwrap(),
            Some(5)
        );
        assert_eq!(reply, b"reply");
        assert_eq!(read_udp_dgram(&mut client, &mut reply).await.unwrap(), None);
        handler.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
