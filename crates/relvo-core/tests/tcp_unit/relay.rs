#[tokio::test]
async fn server_can_half_close_before_an_allowed_first_client_payload() {
    let (receiver, route) = tunnel().await;
    let mut config = TcpConfig::default();
    config.peek.block_bt = true;
    let (mut client, _, task) =
        connect(ingress(config, route, Arc::new(GuardModule::default()))).await;
    let mut upstream = accept_tunnel(&receiver).await;
    upstream.write_all(b"one-way greeting").await.unwrap();
    upstream.shutdown().await.unwrap();
    let mut payload = Vec::new();
    timeout(WAIT, client.read_to_end(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"one-way greeting");
    client.write_all(b"allowed response").await.unwrap();
    client.shutdown().await.unwrap();
    payload.clear();
    timeout(WAIT, upstream.read_to_end(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload, b"allowed response");
    finish(task).await.unwrap();
}

async fn backpressured_client() -> (TcpStream, TcpStream) {
    let inbound = listener().await;
    let client_socket = TcpSocket::new_v4().unwrap();
    client_socket.set_recv_buffer_size(4096).unwrap();
    let client = client_socket
        .connect(inbound.local_addr().unwrap())
        .await
        .unwrap();
    let (ingress_socket, _) = inbound.accept().await.unwrap();
    socket2::SockRef::from(&ingress_socket)
        .set_send_buffer_size(4096)
        .unwrap();
    (client, ingress_socket)
}

async fn server_first_upload(mut client: TcpStream, mut upstream: TcpStream) -> (usize, usize) {
    socket2::SockRef::from(&upstream)
        .set_send_buffer_size(8192)
        .unwrap();
    let greeting = b"server-first greeting".repeat(32_768);
    let upload = b"allowed client upload".repeat(32_768);
    timeout(WAIT, async {
        let mut download = Vec::new();
        {
            let send_greeting = async {
                upstream.write_all(&greeting).await.unwrap();
                upstream.shutdown().await.unwrap();
            };
            tokio::pin!(send_greeting);
            tokio::select! {
                byte = client.read_u8() => download.push(byte.unwrap()),
                () = &mut send_greeting => panic!("greeting exhausted before downstream backpressure"),
            }
            assert!(
                timeout(Duration::from_millis(50), &mut send_greeting)
                    .await
                    .is_err()
            );
            let ((), download_result) =
                tokio::join!(&mut send_greeting, client.read_to_end(&mut download));
            download_result.unwrap();
        }
        assert_eq!(download, greeting);
        // Start the upload only after observing the server's forwarded FIN.
        let send_upload = async {
            client.write_all(&upload).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let mut actual = Vec::new();
        let ((), received) = tokio::join!(send_upload, upstream.read_to_end(&mut actual));
        received.unwrap();
        assert_eq!(actual, upload);
    })
    .await
    .unwrap();
    (upload.len(), greeting.len())
}

#[tokio::test]
async fn direct_server_first_fin_leaves_only_the_backpressured_relay_upload() {
    // Preconnected loopback pairs exercise the relay without changing the dial guard.
    let (client, ingress_socket) = backpressured_client().await;
    let outbound = listener().await;
    let destination = outbound.local_addr().unwrap();
    let relay_upstream = TcpStream::connect(destination).await.unwrap();
    let (upstream, _) = outbound.accept().await.unwrap();
    let mut config = TcpConfig::default();
    config.peek.block_bt = true;
    let module = ingress(
        config,
        route("127.0.0.1", destination.port()),
        Arc::new(GuardModule::default()),
    );
    let relay = module.clone();
    let task = tokio::spawn(async move {
        relay
            .relay_direct(ingress_socket, relay_upstream, Bytes::new())
            .await
    });
    let (upload_len, greeting_len) = server_first_upload(client, upstream).await;
    let stats = timeout(WAIT, task).await.unwrap().unwrap().unwrap();
    assert_eq!(stats.a_to_b, upload_len as u64);
    assert_eq!(stats.b_to_a, greeting_len as u64);
    assert!(stats.fallback_used);
    assert_eq!(module.pipes.total_created(), 0);
    assert_eq!(module.pipes.in_use(), 0);
}

#[tokio::test]
async fn raw_tunnel_server_first_fin_preserves_upload_after_backpressure() {
    let (receiver, route) = tunnel().await;
    let (client, ingress_socket) = backpressured_client().await;
    let mut config = TcpConfig::default();
    config.peek.block_bt = true;
    let guard = Arc::new(GuardModule::default());
    let module = ingress(config, route, guard.clone());
    let task = tokio::spawn(async move {
        module
            .forward(ingress_socket, &CancellationToken::new())
            .await
    });
    let upstream = accept_tunnel(&receiver).await;
    server_first_upload(client, upstream).await;
    finish(task).await.unwrap();
    assert_eq!(guard.active_connections(), 0);
}

async fn direct_relay_with_pipe_budget(budget: usize) {
    // Preconnected pairs exercise the direct data pump without relaxing the dial guard.
    let (mut client, ingress_socket) = backpressured_client().await;
    let outbound = listener().await;
    let relay_upstream = TcpStream::connect(outbound.local_addr().unwrap())
        .await
        .unwrap();
    let (mut upstream, _) = outbound.accept().await.unwrap();

    let mut config = TcpConfig::default();
    config.peek.block_plain_http = true;
    let mut module = Arc::into_inner(ingress(
        config,
        route("127.0.0.1", outbound.local_addr().unwrap().port()),
        Arc::new(GuardModule::default()),
    ))
    .unwrap();
    let pool = Arc::new(PipePool::new(budget, 4096));
    module.pipes = pool.clone();

    timeout(WAIT, async {
        // With a small downstream window, the pump still has greeting bytes to deliver
        // when the client supplies the rest of its first chunk, completing "GEAR".
        let greeting = b"direct server greeting".repeat(2048);
        upstream.write_all(&greeting).await.unwrap();
        let task = tokio::spawn(async move {
            module
                .relay_direct(ingress_socket, relay_upstream, Bytes::from_static(b"G"))
                .await
        });
        let first = client.read_u8().await.unwrap();
        client.write_all(b"EAR").await.unwrap();
        let mut inspected = [0; 4];
        upstream.read_exact(&mut inspected).await.unwrap();
        assert_eq!(&inspected, b"GEAR");
        client.write_all(b" later client bytes").await.unwrap();
        client.shutdown().await.unwrap();
        let mut upload = Vec::new();
        upstream.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, b" later client bytes");

        let tail = b"reply after client EOF";
        upstream.write_all(tail).await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut download = vec![first];
        client.read_to_end(&mut download).await.unwrap();
        assert_eq!(download, [greeting.as_slice(), tail].concat());
        let stats = task.await.unwrap().unwrap();
        assert_eq!(stats.a_to_b, (inspected.len() + upload.len()) as u64);
        assert_eq!(stats.b_to_a, download.len() as u64);
        let should_splice = cfg!(target_os = "linux") && budget > 0;
        assert_eq!(stats.fallback_used, !should_splice);
        assert_eq!(pool.total_created() > 0, should_splice);
        assert_eq!(pool.in_use(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_relay_with_splice_preserves_both_directions() {
    direct_relay_with_pipe_budget(8).await;
}

#[tokio::test]
async fn direct_relay_with_copy_fallback_preserves_both_directions() {
    direct_relay_with_pipe_budget(0).await;
}

const DIRECT_IDLE: Duration = Duration::from_secs(2);
const SAMPLE_ATTEMPTS: usize = 3;

type Relay = Pin<Box<dyn Future<Output = Result<SpliceStats, CoreError>>>>;

// Drive the relay only while observing its peer. Discard a sample if the executor
// missed the observation window. An early relay exit within that window is a failure.
async fn observe_before<F: Future>(
    relay: &mut Relay,
    deadline: Instant,
    peer: F,
) -> Option<F::Output> {
    let observed = tokio::select! {
        result = timeout_at(deadline, peer) => result.ok(),
        _ = relay => None,
    };
    (Instant::now() < deadline).then(|| observed.expect("relay exited before peer observation"))
}

struct FinSample {
    client: TcpStream,
    upstream: TcpStream,
    relay: Relay,
    started: Instant,
    greeted: Instant,
}

async fn timed_relay_after_client_fin() -> Option<FinSample> {
    let (mut client, ingress_socket) = backpressured_client().await;
    let outbound = listener().await;
    let destination = outbound.local_addr().unwrap();
    let relay_upstream = TcpStream::connect(destination).await.unwrap();
    let (mut upstream, _) = outbound.accept().await.unwrap();
    let mut config = TcpConfig {
        idle_timeout: Some(DIRECT_IDLE),
        ..TcpConfig::default()
    };
    config.peek.block_bt = true;
    let module = ingress(
        config,
        route("127.0.0.1", destination.port()),
        Arc::new(GuardModule::default()),
    );
    let mut relay: Relay = Box::pin(async move {
        module
            .relay_direct(ingress_socket, relay_upstream, Bytes::new())
            .await
    });

    upstream.write_u8(b'g').await.unwrap();
    let started = Instant::now();
    let limit = started + DIRECT_IDLE * 3 / 4;
    let greeting = observe_before(&mut relay, limit, client.read_u8()).await?;
    assert_eq!(greeting.unwrap(), b'g');
    let greeted = Instant::now();
    sleep_until(greeted + DIRECT_IDLE / 2).await;
    client.shutdown().await.unwrap();
    let eof = observe_before(&mut relay, limit, upstream.read(&mut [0])).await?;
    assert_eq!(eof.unwrap(), 0);
    Some(FinSample {
        client,
        upstream,
        relay,
        started,
        greeted,
    })
}

#[tokio::test]
async fn delayed_empty_client_fin_keeps_the_greeting_idle_deadline() {
    for _ in 0..SAMPLE_ATTEMPTS {
        let Some(mut sample) = timed_relay_after_client_fin().await else {
            continue;
        };
        // Leave a byte ready while the relay is unpolled. Resume after the greeting
        // deadline but before a clock restarted by FIN could have expired.
        sample.upstream.write_u8(b'x').await.unwrap();
        sleep_until(sample.greeted + DIRECT_IDLE * 5 / 4).await;
        let result = tokio::select! {
            biased;
            result = &mut sample.relay => Some(result),
            () = std::future::ready(()) => None,
        };
        if Instant::now() >= sample.greeted + DIRECT_IDLE * 3 / 2 {
            continue;
        }
        assert!(
            matches!(result, Some(Err(CoreError::Io(err))) if err.kind() == std::io::ErrorKind::TimedOut)
        );
        let eof = timeout(WAIT, sample.client.read(&mut [0])).await.unwrap();
        assert_eq!(eof.unwrap(), 0);
        return;
    }
    panic!("no sample separated the greeting and FIN deadlines");
}

#[tokio::test]
async fn bytes_after_client_fin_restore_the_full_idle_window() {
    'samples: for _ in 0..SAMPLE_ATTEMPTS {
        let Some(mut sample) = timed_relay_after_client_fin().await else {
            continue;
        };
        let mut deadline = sample.started + DIRECT_IDLE;
        let mut send_at = sample.greeted + DIRECT_IDLE * 3 / 4;
        for byte in *b"abc" {
            sleep_until(send_at).await;
            let sent = Instant::now();
            sample.upstream.write_u8(byte).await.unwrap();
            let Some(received) =
                observe_before(&mut sample.relay, deadline, sample.client.read_u8()).await
            else {
                continue 'samples;
            };
            assert_eq!(received.unwrap(), byte);
            // This gap exceeds the remainder at FIN. The next observation must
            // also precede the earliest expiry allowed by this successful write.
            send_at = Instant::now() + DIRECT_IDLE * 2 / 3;
            deadline = sent + DIRECT_IDLE;
        }
        sample.upstream.shutdown().await.unwrap();
        let result = timeout_at(deadline, sample.relay).await;
        if Instant::now() >= deadline {
            continue;
        }
        let stats = result.unwrap().unwrap();
        let eof = timeout(WAIT, sample.client.read(&mut [0])).await.unwrap();
        assert_eq!(eof.unwrap(), 0);
        assert_eq!(stats.a_to_b, 0);
        assert_eq!(stats.b_to_a, 4);
        return;
    }
    panic!("no sample completed all writes inside their refreshed idle windows");
}

#[tokio::test]
async fn idle_timeout_applies_while_waiting_for_the_first_client_payload() {
    let (receiver, route) = tunnel().await;
    let mut config = TcpConfig {
        idle_timeout: Some(Duration::from_millis(150)),
        ..TcpConfig::default()
    };
    config.peek.block_bt = true;
    let guard = Arc::new(GuardModule::default());
    let (_client, _, task) = connect(ingress(config, route, guard.clone())).await;
    let _upstream = accept_tunnel(&receiver).await;
    assert!(
        matches!(finish(task).await, Err(CoreError::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut)
    );
    assert_eq!(guard.active_connections(), 0);
}

include!("metering.rs");
