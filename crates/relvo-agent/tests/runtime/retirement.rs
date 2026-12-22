//! A live connection can outlast its enrollment and continue to transfer.
use super::*;
use tokio::net::UdpSocket;
use tokio::time::timeout;

const LOOPBACK: &str = "127.0.0.1:0";

pub(super) fn assert_isolated() {
    let expected = std::env::var_os("RELVO_TEST_NETNS").expect("use agent-retire");
    assert_eq!(
        std::fs::read_link("/proc/self/ns/net").unwrap().as_os_str(),
        expected
    );
    let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
    let names = devices
        .lines()
        .skip(2)
        .map(|line| line.split_once(':').unwrap().0.trim());
    assert_eq!(names.collect::<Vec<_>>(), ["lo"]);
}

fn rule(listen: u16, target: u16, protocol: Protocol) -> RuleSpec {
    RuleSpec {
        protocol: protocol.into(),
        listen_addr: "127.0.0.1".to_owned(),
        listen_port_start: listen.into(),
        listen_port_end: listen.into(),
        port_map_mode: PortMapMode::PortToPort.into(),
        cutoff_mode: relvo_proto::v1::CutoffMode::KeepExisting.into(),
        targets: vec![TargetSpec {
            host: "198.18.0.1".to_owned(),
            port: target.into(),
            weight: 1,
            dns_policy: DnsPolicy::System.into(),
            allow_private_lan: true,
        }],
        ..minimal_rule(RULE_A, 1)
    }
}

async fn publish(h: &mut TestRuntime, version: u64, rules: Vec<RuleSpec>) {
    let mut full = full_with_epoch("epoch-1", version, rules);
    sign_full(&mut full, &h.signing);
    let report = h
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    for status in report.statuses {
        assert_eq!(
            status.sync_state,
            i32::from(SyncState::Applied),
            "{status:?}"
        );
    }
}

async fn delete(h: &mut TestRuntime) {
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".to_owned(),
        base_version: 1,
        target_version: 2,
        ops: vec![RuleDeltaOp {
            op: Some(Op::DeleteRule(RULE_A.to_owned())),
        }],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &h.signing);
    h.runtime
        .apply_delta_batch(&delta, now_unix())
        .await
        .unwrap();
}

fn totals(runtime: &AgentRuntime, owner: &str) -> (u64, u64, u64, u64) {
    let mut sum = (0, 0, 0, 0);
    for item in runtime
        .wal()
        .pending()
        .iter()
        .flat_map(|batch| &batch.items)
    {
        assert_eq!(item.rule_id, RULE_A);
        assert_eq!(item.leg_role, i32::from(LegRole::Ingress));
        assert_eq!(item.wire_rx, item.wire_tx);
        if item.user_id == owner {
            sum.0 += item.raw_in;
            sum.1 += item.raw_out;
            sum.2 += item.wire_rx;
            sum.3 += item.wire_tx;
        }
    }
    sum
}

async fn send(from: &mut TcpStream, to: &mut TcpStream, packet: &[u8]) {
    from.write_all(packet).await.unwrap();
    let mut read = vec![0; packet.len()];
    to.read_exact(&mut read).await.unwrap();
    assert_eq!(read, packet);
}

async fn connect(listen: u16, target: &TcpListener) -> (TcpStream, TcpStream) {
    let mut client = TcpStream::connect(("127.0.0.1", listen)).await.unwrap();
    client.write_all(b"one").await.unwrap();
    let (mut origin, _) = target.accept().await.unwrap();
    let mut buf = [0; 3];
    origin.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, *b"one");
    (client, origin)
}

#[tokio::test]
#[ignore = "requires scripts/test-loopback-netns.sh agent-retire"]
async fn signed_replay_repairs_one_listener_and_preserves_the_other_stream() {
    assert_isolated();
    timeout(Duration::from_secs(8), async {
        let mut h = test_runtime(temp_dir("repair-listener"));
        let target = TcpListener::bind(LOOPBACK).await.unwrap();
        let blocked = TcpListener::bind(LOOPBACK).await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let busy_port = blocked.local_addr().unwrap().port();
        let serving_port = free_port().await;
        let a = rule(serving_port, target_port, Protocol::Tcp);
        let mut b = rule(busy_port, target_port, Protocol::Tcp);
        b.rule_id = RULE_B.to_owned();
        let mut full = full_with_epoch("epoch-1", 1, vec![a, b]);
        sign_full(&mut full, &h.signing);
        let mut blocked = Some(blocked);
        let mut held = None;
        for attempt in 0..4 {
            if attempt == 2 {
                drop(blocked.take());
            }
            let report = h
                .runtime
                .apply_full_snapshot(&full, now_unix())
                .await
                .unwrap();
            assert_eq!(report.changed, attempt == 0);
            assert_eq!(report.statuses.len(), 2);
            let status = |id: &str| report.statuses.iter().find(|s| s.rule_id == id).unwrap();
            assert_eq!(status(RULE_A).sync_state, i32::from(SyncState::Applied));
            assert_eq!(status(RULE_A).actual_listen_port, u32::from(serving_port));
            if blocked.is_some() {
                assert_eq!(status(RULE_B).sync_state, i32::from(SyncState::Failed));
                assert_eq!(status(RULE_B).actual_listen_port, 0);
                assert_eq!(
                    status(RULE_B).error.as_ref().unwrap().params["io_kind"],
                    "AddrInUse"
                );
            } else {
                assert_eq!(status(RULE_B).sync_state, i32::from(SyncState::Applied));
                assert_eq!(status(RULE_B).actual_listen_port, u32::from(busy_port));
                assert!(status(RULE_B).error.is_none());
                let (mut repaired, mut origin) = connect(busy_port, &target).await;
                send(&mut origin, &mut repaired, b"recovered").await;
            }
            if attempt == 0 {
                held = Some(connect(serving_port, &target).await);
            }
            let (client, origin) = held.as_mut().unwrap();
            send(client, origin, b"request").await;
            send(origin, client, b"response").await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires scripts/test-loopback-netns.sh agent-retire"]
async fn signed_delete_keeps_live_tcp_billable_until_last_write() {
    assert_isolated();
    timeout(Duration::from_secs(8), async {
        let mut h = test_runtime(temp_dir("retired-tcp"));
        let target = TcpListener::bind(LOOPBACK).await.unwrap();
        let listen = free_port().await;
        let spec = rule(listen, target.local_addr().unwrap().port(), Protocol::Tcp);
        publish(&mut h, 1, vec![spec]).await;
        let (mut client, mut origin) = connect(listen, &target).await;
        let id = Uuid::parse_str(RULE_A).unwrap();
        let old = Arc::downgrade(&h.runtime.metrics_for(id));
        delete(&mut h).await;
        assert!(h.runtime.registry().get(id).is_none());
        send(&mut client, &mut origin, b"after").await;
        send(&mut origin, &mut client, b"tail").await;
        h.runtime.flush_periodic_traffic(now_unix()).await.unwrap();
        assert_eq!(totals(&h.runtime, "user-1"), (8, 4, 12, 12));
        assert_eq!(h.runtime.registry().total_active_conns(), 1);
        send(&mut origin, &mut client, b"end").await;
        h.runtime.shutdown_and_flush().await.unwrap();
        assert_eq!(totals(&h.runtime, "user-1"), (8, 7, 15, 15));
        assert!(old.upgrade().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires scripts/test-loopback-netns.sh agent-retire"]
async fn replacing_owner_keeps_existing_and_new_streams_separate() {
    assert_isolated();
    timeout(Duration::from_secs(8), async {
        let mut h = test_runtime(temp_dir("changed-owner"));
        let target = TcpListener::bind(LOOPBACK).await.unwrap();
        let listen = free_port().await;
        let mut spec = rule(listen, target.local_addr().unwrap().port(), Protocol::Tcp);
        publish(&mut h, 1, vec![spec.clone()]).await;
        let (mut prior, mut old) = connect(listen, &target).await;
        spec.user_id = "next".to_owned();
        spec.version += 1;
        publish(&mut h, 2, vec![spec]).await;
        let (mut fresh, mut new) = connect(listen, &target).await;
        send(&mut prior, &mut old, b"previous").await;
        send(&mut new, &mut fresh, b"reply").await;
        h.runtime.flush_periodic_traffic(now_unix()).await.unwrap();
        assert_eq!(totals(&h.runtime, "user-1"), (11, 0, 11, 11));
        assert_eq!(totals(&h.runtime, "next"), (3, 5, 8, 8));
        h.runtime.shutdown_and_flush().await.unwrap();
        assert_eq!(totals(&h.runtime, "user-1"), (11, 0, 11, 11));
        assert_eq!(totals(&h.runtime, "next"), (3, 5, 8, 8));
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires scripts/test-loopback-netns.sh agent-retire"]
async fn full_removal_bills_retiring_udp_association() {
    assert_isolated();
    timeout(Duration::from_secs(8), async {
        let mut h = test_runtime(temp_dir("retired-udp"));
        let target = UdpSocket::bind(LOOPBACK).await.unwrap();
        let client = UdpSocket::bind(LOOPBACK).await.unwrap();
        let listen = UdpSocket::bind(LOOPBACK)
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let spec = rule(
            listen.port(),
            target.local_addr().unwrap().port(),
            Protocol::Udp,
        );
        publish(&mut h, 1, vec![spec]).await;
        let mut buf = [0; 64];
        client.send_to(b"one", listen).await.unwrap();
        let (len, peer) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"one");
        publish(&mut h, 2, vec![]).await;
        client.send_to(b"after", listen).await.unwrap();
        let (len, from) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..len], from), (&b"after"[..], peer));
        target.send_to(b"reply", peer).await.unwrap();
        let (len, from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..len], from), (&b"reply"[..], listen));
        h.runtime.flush_periodic_traffic(now_unix()).await.unwrap();
        assert_eq!(totals(&h.runtime, "user-1"), (8, 5, 13, 13));
        h.runtime.shutdown_and_flush().await.unwrap();
        assert_eq!(totals(&h.runtime, "user-1"), (8, 5, 13, 13));
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires scripts/test-loopback-netns.sh agent-retire"]
async fn shutdown_flushes_active_forwarding_to_wal() {
    assert_isolated();
    timeout(Duration::from_secs(8), async {
        let mut h = test_runtime(temp_dir("shutdown-tcp"));
        let target = TcpListener::bind(LOOPBACK).await.unwrap();
        let listen = free_port().await;
        let spec = rule(listen, target.local_addr().unwrap().port(), Protocol::Tcp);
        publish(&mut h, 1, vec![spec]).await;
        let (mut client, mut origin) = connect(listen, &target).await;
        send(&mut origin, &mut client, b"tail").await;
        assert_eq!(h.runtime.wal().pending_count(), 0);
        h.runtime.shutdown_and_flush().await.unwrap();
        assert_eq!(totals(&h.runtime, "user-1"), (3, 4, 7, 7));
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires scripts/test-loopback-netns.sh agent-retire"]
async fn failed_replacement_does_not_reassign_the_remaining_stream() {
    assert_isolated();
    timeout(Duration::from_secs(8), async {
        let mut h = test_runtime(temp_dir("failed-replacement"));
        let target = TcpListener::bind(LOOPBACK).await.unwrap();
        let busy = TcpListener::bind(LOOPBACK).await.unwrap();
        let listen = free_port().await;
        let mut spec = rule(listen, target.local_addr().unwrap().port(), Protocol::Tcp);
        publish(&mut h, 1, vec![spec.clone()]).await;
        let (mut prior, mut old) = connect(listen, &target).await;

        spec.user_id = "unavailable".to_owned();
        spec.version += 1;
        spec.listen_port_start = busy.local_addr().unwrap().port().into();
        spec.listen_port_end = spec.listen_port_start;
        let mut full = full_with_epoch("epoch-1", 2, vec![spec]);
        sign_full(&mut full, &h.signing);
        let report = h
            .runtime
            .apply_full_snapshot(&full, now_unix())
            .await
            .unwrap();
        assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));

        send(&mut old, &mut prior, b"continued").await;
        h.runtime.shutdown_and_flush().await.unwrap();
        assert_eq!(totals(&h.runtime, "user-1"), (3, 9, 12, 12));
        assert_eq!(totals(&h.runtime, "unavailable"), (0, 0, 0, 0));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn readding_the_same_owner_merges_live_and_retired_without_reusing_the_arc() {
    let mut h = test_runtime(temp_dir("retirement-reenrollment"));
    let id = Uuid::parse_str(RULE_A).unwrap();
    let mut first = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut first, &h.signing);
    h.runtime
        .apply_full_snapshot(&first, now_unix())
        .await
        .unwrap();
    let old = h.runtime.metrics_for(id);
    let weak = Arc::downgrade(&old);
    delete(&mut h).await;
    let mut next = full_with_epoch("epoch-1", 3, vec![minimal_rule(RULE_A, 3)]);
    sign_full(&mut next, &h.signing);
    h.runtime
        .apply_full_snapshot(&next, now_unix())
        .await
        .unwrap();
    let fresh = h.runtime.metrics_for(id);
    assert!(!Arc::ptr_eq(&old, &fresh));

    old.add_forwarded(12);
    old.raw_out.add(12);
    fresh.add_forwarded(3);
    fresh.raw_in.add(3);
    drop(old);
    h.runtime.flush_periodic_traffic(now_unix()).await.unwrap();
    assert_eq!(totals(&h.runtime, "user-1"), (3, 12, 15, 15));
    let [report]: [_; 1] = h.runtime.wal().pending().try_into().unwrap();
    assert_eq!(report.items.len(), 1);
    assert!(weak.upgrade().is_none());
    assert_eq!(
        h.runtime
            .flush_periodic_traffic(now_unix())
            .await
            .unwrap()
            .report_seq_id,
        None
    );
}

#[tokio::test]
async fn shutdown_wal_failure_preserves_retired_sample_for_ack_and_retry() {
    let (signing, verifying) = panel();
    let mut config = RuntimeConfig::new(
        Uuid::parse_str(LOCAL).unwrap(),
        verifying,
        temp_dir("retirement-wal"),
    );
    config.wal_config.max_pending_batches = 1;
    let mut h = test_runtime_with_config(signing, config);
    let id = Uuid::parse_str(RULE_A).unwrap();
    let mut first = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut first, &h.signing);
    h.runtime
        .apply_full_snapshot(&first, now_unix())
        .await
        .unwrap();
    let old = h.runtime.metrics_for(id);
    old.diag_bytes.add(1);
    delete(&mut h).await;
    let [report]: [_; 1] = h.runtime.wal().pending().try_into().unwrap();
    old.add_forwarded(19);
    old.raw_in.add(19);
    drop(old);
    assert!(matches!(
        h.runtime.shutdown_and_flush().await,
        Err(relvo_agent::runtime::RuntimeError::Wal(_))
    ));
    assert!(
        h.runtime
            .on_traffic_ack(&TrafficBatchAck {
                seq_id: report.seq_id,
                accepted_items: 1,
                ..Default::default()
            })
            .unwrap()
    );
    h.runtime.shutdown_and_flush().await.unwrap();
    assert_eq!(totals(&h.runtime, "user-1"), (19, 0, 19, 19));
    assert_eq!(
        h.runtime
            .flush_periodic_traffic(now_unix())
            .await
            .unwrap()
            .report_seq_id,
        None
    );
}

#[tokio::test]
async fn full_traffic_wal_requests_latest_signed_snapshot_when_an_ack_frees_space() {
    let (signing, verifying) = panel();
    let mut config = RuntimeConfig::new(
        Uuid::parse_str(LOCAL).unwrap(),
        verifying,
        temp_dir("wal-resync"),
    );
    config.wal_config.max_pending_batches = 1;
    let mut h = test_runtime_with_config(signing, config);
    h.link.set_connected(true, now_unix());
    let mut first = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut first, &h.signing);
    h.runtime
        .apply_full_snapshot(&first, now_unix())
        .await
        .unwrap();
    let metrics = h.runtime.metrics_for(Uuid::parse_str(RULE_A).unwrap());
    metrics.diag_bytes.add(1);
    h.runtime.flush_periodic_traffic(now_unix()).await.unwrap();
    let [report]: [_; 1] = h.runtime.wal().pending().try_into().unwrap();
    metrics.add_forwarded(19);
    metrics.raw_in.add(19);
    let mut delta = SignedDeltaBatch {
        cluster_epoch: "epoch-1".into(),
        base_version: 1,
        target_version: 2,
        ops: vec![RuleDeltaOp {
            op: Some(Op::DeleteRule(RULE_A.into())),
        }],
        issued_at_unix: now_unix(),
        ..Default::default()
    };
    sign_delta(&mut delta, &h.signing);
    assert!(matches!(
        h.runtime.apply_delta_batch(&delta, now_unix()).await,
        Err(relvo_agent::runtime::RuntimeError::Wal(
            relvo_agent::wal::WalError::Full(_)
        ))
    ));
    assert_eq!(h.runtime.current_snapshot().unwrap().config_version, 1);
    assert!(!h.runtime.snapshot_resync_due());
    assert!(
        h.runtime
            .on_traffic_ack(&TrafficBatchAck {
                seq_id: report.seq_id,
                accepted_items: 1,
                ..Default::default()
            })
            .unwrap()
    );
    assert!(h.runtime.snapshot_resync_due());
    assert!(!h.runtime.snapshot_resync_due());
    let mut latest = full_with_epoch("epoch-1", 3, vec![]);
    sign_full(&mut latest, &h.signing);
    let applied = h
        .runtime
        .apply_full_snapshot(&latest, now_unix())
        .await
        .unwrap();
    assert_eq!(applied.generation.config_version, 3);
    assert_eq!(totals(&h.runtime, "user-1"), (19, 0, 19, 19));
}

#[tokio::test]
async fn snapshot_pump_retries_in_order_and_drains_on_shutdown() {
    let mut h = test_runtime(temp_dir("persist-retry"));
    let path = h.runtime.config().snapshot_path();
    std::fs::create_dir(&path).unwrap();
    let mut first = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut first, &h.signing);
    h.runtime
        .apply_full_snapshot(&first, now_unix())
        .await
        .unwrap();
    delete(&mut h).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::fs::remove_dir(&path).unwrap();
    h.runtime.shutdown_and_flush().await.unwrap();
    let recovered =
        SnapshotStore::with_persist_path(h.signing.verifying_key(), VerifyOptions::default(), path)
            .load_persisted()
            .unwrap()
            .unwrap();
    assert_eq!(recovered.config_version, 2);
    assert!(recovered.rules.is_empty());
}

#[tokio::test]
async fn missing_durable_base_requests_a_checkpoint_without_reconciling_twice() {
    let mut h = test_runtime(temp_dir("missing-base"));
    h.link.set_connected(true, now_unix());
    let path = h.runtime.config().snapshot_path();
    let mut first = full_with_epoch("epoch-1", 1, vec![minimal_rule(RULE_A, 1)]);
    sign_full(&mut first, &h.signing);
    h.runtime
        .apply_full_snapshot(&first, now_unix())
        .await
        .unwrap();
    // Wait for the background atomic publication. Persisting a second copy
    // synchronously would race the queued checkpoint against the truncation.
    timeout(Duration::from_secs(3), async {
        while !path.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // An empty base is a permanent gap, so replay of the delta cannot fix it.
    std::fs::write(&path, []).unwrap();
    delete(&mut h).await;
    timeout(Duration::from_secs(3), async {
        while !h.runtime.snapshot_resync_due() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut full = full_with_epoch("epoch-1", 2, vec![]);
    sign_full(&mut full, &h.signing);
    let replay = h
        .runtime
        .apply_full_snapshot(&full, now_unix())
        .await
        .unwrap();
    assert!(!replay.changed);
    assert_eq!(h.runtime.resume_check(0).snapshot_hash, full.snapshot_hash);
    h.runtime.shutdown_and_flush().await.unwrap();
    let recovered =
        SnapshotStore::with_persist_path(h.signing.verifying_key(), VerifyOptions::default(), path)
            .load_persisted()
            .unwrap()
            .unwrap();
    assert_eq!(recovered.config_version, 2);
    assert_eq!(recovered.snapshot_hash.as_slice(), full.snapshot_hash);
}
