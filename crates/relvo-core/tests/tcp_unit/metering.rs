use relvo_core::metrics::RuleMetrics;

fn assert_traffic(metrics: &RuleMetrics, upload: u64, download: u64, active: u64, total: u64) {
    let forwarded = upload + download;
    assert_eq!(metrics.wire_totals(), (forwarded, forwarded));
    // Every byte here is paired. Independent increments would race the
    // sampler even though a single final drain would still appear correct.
    assert_eq!((metrics.wire_rx.load(), metrics.wire_tx.load()), (0, 0));
    let delta = metrics.drain_delta();
    assert_eq!(metrics.wire_totals(), (0, 0));
    assert_eq!((delta.raw_in, delta.raw_out), (upload, download));
    assert_eq!(delta.wire_rx, upload + download);
    assert_eq!(delta.wire_tx, upload + download);
    assert_eq!(delta.diag_bytes, 0);
    assert_eq!((delta.active_conns, delta.total_conns), (active, total));
}

async fn forward_bytes(source: &mut TcpStream, target: &mut TcpStream, payload: &[u8]) {
    let mut got = vec![0; payload.len()];
    tokio::try_join!(source.write_all(payload), target.read_exact(&mut got)).unwrap();
    assert_eq!(got, payload);
}

#[tokio::test]
async fn tunnel_reports_live_payload_excluding_rv_header_and_releases_on_cancel_or_abort() {
    timeout(WAIT, async {
        for abort in [false, true] {
            let (receiver, route) = tunnel().await;
            let guard = Arc::new(GuardModule::default());
            let metrics = Arc::new(RuleMetrics::default());
            let mut config = TcpConfig {
                metrics: Some(metrics.clone()),
                ..TcpConfig::default()
            };
            config.peek.block_bt = true;
            let (mut client, cancel, task) = connect(ingress(config, route, guard.clone())).await;
            let mut upstream = accept_tunnel(&receiver).await;
            assert_traffic(&metrics, 0, 0, 1, 1);
            forward_bytes(&mut upstream, &mut client, b"hello").await;
            assert_traffic(&metrics, 0, 5, 1, 1);
            forward_bytes(&mut client, &mut upstream, b"test payload").await;
            forward_bytes(&mut upstream, &mut client, b"ok").await;
            assert_traffic(&metrics, 12, 2, 1, 1);
            forward_bytes(&mut client, &mut upstream, &vec![9; 45_000]).await;
            if abort {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                cancel.cancel();
                finish(task).await.unwrap();
            }
            assert_eq!(guard.active_connections(), 0);
            assert_traffic(&metrics, 45_000, 0, 0, 1);
            assert_traffic(&metrics, 0, 0, 0, 1);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tunnel_preserves_server_greeting_when_late_client_inspection_fails() {
    timeout(WAIT, async {
        let (receiver, route) = tunnel().await;
        let metrics = Arc::new(RuleMetrics::default());
        let mut config = TcpConfig {
            metrics: Some(metrics.clone()),
            ..TcpConfig::default()
        };
        config.peek.block_bt = true;
        let (mut client, _, task) =
            connect(ingress(config, route, Arc::new(GuardModule::default()))).await;
        let mut upstream = accept_tunnel(&receiver).await;
        forward_bytes(&mut upstream, &mut client, b"welcome").await;
        client.write_all(b"\x13BitTorrent protocol").await.unwrap();
        assert!(matches!(
            finish(task).await,
            Err(CoreError::PolicyDenied(_))
        ));
        assert_traffic(&metrics, 0, 7, 0, 1);
        assert_traffic(&metrics, 0, 0, 0, 1);
    })
    .await
    .unwrap();
}

async fn meter_direct(pipes: usize, paced: bool, late_peek: bool) {
    let metrics = Arc::new(RuleMetrics::default());
    let mut config = TcpConfig {
        metrics: Some(metrics.clone()),
        idle_timeout: Some(WAIT),
        ..TcpConfig::default()
    };
    if paced {
        config.rate_up_bytes_per_sec = 1_000_000;
        config.rate_down_bytes_per_sec = 1_000_000;
        config.rate_burst_bytes = 64 * 1024;
    }
    config.peek.block_bt = late_peek;
    let peer = listener().await;
    let addr = peer.local_addr().unwrap();
    let mut module = ingress(
        config,
        route("127.0.0.1", addr.port()),
        Arc::new(GuardModule::default()),
    );
    let pool = Arc::new(PipePool::new(pipes, 4096));
    Arc::get_mut(&mut module).unwrap().pipes = pool.clone();
    let (mut client, inbound) = backpressured_client().await;
    let outbound = TcpStream::connect(addr).await.unwrap();
    let (mut upstream, _) = peer.accept().await.unwrap();
    let prefix = if late_peek {
        Bytes::new()
    } else {
        Bytes::from_static(b"body")
    };
    let task = tokio::spawn(async move { module.relay_direct(inbound, outbound, prefix).await });
    if late_peek {
        // Account for the greeting sent before the splice path takes over.
        forward_bytes(&mut upstream, &mut client, b"hello").await;
        assert_traffic(&metrics, 0, 5, 0, 0);
        forward_bytes(&mut client, &mut upstream, b"body").await;
    } else {
        let mut body = [0; 4];
        upstream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"body");
    }
    // relay_direct is below the admission gauge. Its bytes are visible
    // while both sockets remain open, including a retained client prefix.
    assert_traffic(&metrics, 4, 0, 0, 0);
    let up = vec![1; 77_131];
    let down = vec![2; 35_119];
    for _ in 0..2 {
        forward_bytes(&mut client, &mut upstream, &up).await;
        forward_bytes(&mut upstream, &mut client, &down).await;
        assert_traffic(&metrics, 77_131, 35_119, 0, 0);
    }
    client.shutdown().await.unwrap();
    upstream.shutdown().await.unwrap();
    let totals = task.await.unwrap().unwrap();
    assert_eq!(totals.a_to_b, 4 + 2 * 77_131);
    assert_eq!(totals.b_to_a, 5 * u64::from(late_peek) + 2 * 35_119);
    assert_eq!(
        totals.fallback_used,
        !cfg!(target_os = "linux") || pipes == 0
    );
    assert_eq!(pool.in_use(), 0);
    assert_traffic(&metrics, 0, 0, 0, 0);
}

#[tokio::test]
async fn direct_prefix_peek_and_live_drains_are_exact_on_paced_and_unpaced_relays() {
    timeout(Duration::from_secs(15), async {
        for pipes in [0, 2] {
            for paced in [false, true] {
                for late_peek in [false, true] {
                    meter_direct(pipes, paced, late_peek).await;
                }
            }
        }
    })
    .await
    .unwrap();
}
