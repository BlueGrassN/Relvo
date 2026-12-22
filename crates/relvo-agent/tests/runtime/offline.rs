//! Clock-stepped real periodic sampler, disk WAL, restart and replay.
//! Set `RELVO_WAL_MONTH_DIR` to an empty directory for the 30-day run. The
//! optional export contains only synthetic, fixed test IDs and counters.
use super::{
    RuntimeConfig, TestRuntime, full_with_epoch, minimal_rule, now_unix, panel, sign_full,
    temp_dir, test_runtime_with_config,
};
use relvo_crypto::ed25519::SigningKey;
use relvo_proto::v1::{LegRole, TrafficBatchAck, TrafficBatchPage, control_envelope::Payload};
use relvo_proto::{MAX_TRAFFIC_ITEMS, Message};
use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};
use uuid::Uuid;

const NODE: &str = "11111111-1111-4111-8111-111111111111";
const RULE: &str = "22222222-2222-4222-8222-222222222222";
const USER: &str = "33333333-3333-4333-8333-333333333333";
const START: i64 = 1_768_435_200; // January 15, 2026 UTC
const MONTH: u64 = 30 * 24 * 360;
fn at(seq: u64) -> i64 {
    static ORIGIN: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    let start = ORIGIN.get_or_init(|| {
        let t =
            std::env::var("RELVO_REPLAY_START_UNIX").map_or(START, |value| value.parse().unwrap());
        assert!(t > 0 && t % 3600 == 0);
        t
    });
    start + i64::try_from(seq - 1).unwrap() * 10
}
type Pattern = fn(u64) -> (u64, u64);

fn varied(seq: u64) -> (u64, u64) {
    use std::{collections::hash_map::DefaultHasher, hash::Hasher};
    // Deterministic, independent of runtime entropy. The low and high
    // words supply two changing directions, each from 64 B to 4 MiB.
    let mut stream = DefaultHasher::new();
    stream.write_u64(seq);
    let n = stream.finish();
    let bytes = |value: u64| 64 + value % (4 * 1024 * 1024 - 63);
    (bytes(n & 0xffff_ffff), bytes(n >> 32))
}

fn directions(seq: u64) -> (u64, u64) {
    if seq % 2 == 1 { (31, 7) } else { (7, 31) }
}
fn runtime_at(dir: &Path, key: &SigningKey) -> TestRuntime {
    let config = RuntimeConfig::new(
        Uuid::parse_str(NODE).unwrap(),
        key.verifying_key(),
        dir.into(),
    );
    test_runtime_with_config(key.clone(), config)
}
async fn offline(h: &mut TestRuntime, end: u64, path: &Path, pattern: Pattern) -> u64 {
    let mut rule = minimal_rule(RULE, 1);
    USER.clone_into(&mut rule.user_id);
    let mut snapshot = full_with_epoch("offline", 1, vec![rule]);
    sign_full(&mut snapshot, &h.signing);
    let rt = &mut h.runtime;
    rt.apply_full_snapshot(&snapshot, now_unix()).await.unwrap();
    let metrics = rt.metrics_for(Uuid::parse_str(RULE).unwrap());
    // A timestamped zero slot is not an observation.
    metrics.record_payload_at(at(1) - 1, 0, 0, 0);
    assert_eq!(
        rt.flush_periodic_traffic(at(1) - 1)
            .await
            .unwrap()
            .report_seq_id,
        None
    );
    let mut peak = 0;
    for seq in 1..=end {
        let (a, b) = pattern(seq);
        metrics.record_payload_at(at(seq), a, b, 0);
        metrics.wire_rx.add(a + 2);
        metrics.wire_tx.add(b + 2);
        metrics.diag_bytes.add(1);
        let flushed = rt.flush_periodic_traffic(at(seq)).await.unwrap();
        assert_eq!(flushed.report_seq_id, Some(seq));
        assert!(!flushed.sent && !flushed.deferred);
        if seq % 6 == 0 {
            peak = peak.max(path.metadata().unwrap().len());
            rt.compact_wal(at(seq)).await.unwrap();
        }
    }
    // Reconnect immediately after the last positive sample. The ordinary
    // compaction tick must still have left a young tail in the WAL.
    assert_eq!(
        rt.flush_periodic_traffic(at(end))
            .await
            .unwrap()
            .report_seq_id,
        None
    );
    assert!(rt.wal().pending_count() > usize::try_from(end.div_ceil(4096)).unwrap());
    assert_eq!(rt.wal().next_seq_id(), end + 1);
    assert!(h.sink.lock().unwrap().iter().all(|m| !matches!(
        m.payload,
        Some(Payload::TrafficBatchReport(_) | Payload::TrafficPageFrame(_))
    )));
    peak
}
fn verify(page: &TrafficBatchPage, next: &mut u64, pattern: Pattern) -> TrafficBatchAck {
    assert!((1..=MAX_TRAFFIC_ITEMS).contains(&page.reports.len()));
    assert!(page.encoded_len() <= 1024 * 1024);
    let first = *next;
    for report in &page.reports {
        let seq = *next;
        assert_eq!(
            (
                report.node_id.as_str(),
                report.seq_id,
                report.reported_at_unix
            ),
            (NODE, seq, at(seq))
        );
        let [i] = report.items.as_slice() else {
            panic!("one sample per boundary")
        };
        let (a, b) = pattern(seq);
        assert_eq!(
            (
                i.rule_id.as_str(),
                i.user_id.as_str(),
                i.leg_role,
                i.period_hour_unix
            ),
            (RULE, USER, i32::from(LegRole::Ingress), at(seq))
        );
        assert_eq!(
            (i.raw_in, i.raw_out, i.wire_rx, i.wire_tx, i.diag_bytes),
            (a, b, a + 2, b + 2, 1)
        );
        *next += 1;
    }
    TrafficBatchAck {
        seq_id: first,
        accepted_items: u32::try_from(page.reports.len()).unwrap(),
        ..Default::default()
    }
}

async fn replay(h: &TestRuntime, end: u64, mut export: Option<File>, pattern: Pattern) -> usize {
    let rt = &h.runtime;
    let mut next = 1;
    let mut pages = 0;
    let mut envelope_bytes = 0;
    let mut logical_bytes = 0;
    let mut decode_time = std::time::Duration::ZERO;
    let mut handoff_time = std::time::Duration::ZERO;
    h.link.set_connected(true, at(end) + 1);
    while rt.wal().pending_count() > 0 {
        let start = Instant::now();
        let n = rt.resend_pending().await.unwrap();
        handoff_time += start.elapsed();
        assert_eq!(n, 1);
        let messages = std::mem::take(&mut *h.sink.lock().unwrap());
        assert_eq!(messages.len(), n);
        for msg in messages {
            let bytes = msg.encode_to_vec();
            envelope_bytes += bytes.len();
            let start = Instant::now();
            let envelope = relvo_proto::v1::ControlEnvelope::decode(bytes.as_slice()).unwrap();
            let Some(Payload::TrafficPageFrame(frame)) = envelope.payload else {
                panic!("expected an offline page")
            };
            assert!(relvo_proto::v1::TrafficPageFrame::bounded_wire(
                &frame.encode_to_vec()
            ));
            let page = frame.unpack().unwrap();
            decode_time += start.elapsed();
            logical_bytes += page.encoded_len();
            let ack = verify(&page, &mut next, pattern);
            if let Some(file) = &mut export {
                let frame = page.encode_to_vec();
                file.write_all(&u32::try_from(frame.len()).unwrap().to_le_bytes())
                    .unwrap();
                file.write_all(&frame).unwrap();
            }
            for count in [ack.accepted_items - 1, ack.accepted_items + 1] {
                assert!(
                    !rt.on_traffic_ack(&TrafficBatchAck {
                        accepted_items: count,
                        ..ack.clone()
                    })
                    .unwrap()
                );
            }
            assert!(rt.on_traffic_ack(&ack).unwrap());
            assert!(!rt.on_traffic_ack(&ack).unwrap());
            pages += 1;
        }
    }
    assert!(envelope_bytes < logical_bytes);
    eprintln!(
        "offline control logical_bytes={logical_bytes} envelope_bytes={envelope_bytes} handoff_ms={} decode_ms={}",
        handoff_time.as_millis(),
        decode_time.as_millis()
    );
    assert_eq!(next, end + 1);
    assert_eq!(rt.wal().min_retained_seq_id(), next);
    pages
}

#[tokio::test]
async fn crossing_hours_preserves_every_observation_through_restart_and_replay() {
    let out = std::env::var_os("RELVO_WAL_MONTH_DIR").map(PathBuf::from);
    let irregular = std::env::var("RELVO_WAL_VARIATION").as_deref() == Ok("1");
    let pattern: Pattern = if irregular { varied } else { directions };
    let end = if out.is_some() || irregular {
        MONTH
    } else {
        720
    };
    let dir = temp_dir("offline");
    let path = dir.join("traffic.wal");
    let (key, _) = panel();
    let mut h = runtime_at(&dir, &key);
    let peak = offline(&mut h, end, &path, pattern).await;
    h.runtime.shutdown_and_flush().await.unwrap();
    drop(h);
    let bytes = path.metadata().unwrap().len();
    assert!(bytes <= 5 * 1024 * 1024 && peak <= 6 * 1024 * 1024);
    let export = out.map(|d| {
        let mut wal = File::create_new(d.join("traffic.wal")).unwrap();
        std::io::copy(&mut File::open(&path).unwrap(), &mut wal).unwrap();
        wal.sync_all().unwrap();
        File::create_new(d.join("pages")).unwrap()
    });
    let t = Instant::now();
    let h = runtime_at(&dir, &key);
    let open = t.elapsed();
    assert_eq!(h.runtime.wal().min_retained_seq_id(), 1);
    let pages = replay(&h, end, export, pattern).await;
    let total = t.elapsed();
    assert_eq!(pages, usize::try_from(end.div_ceil(4096)).unwrap());
    drop(h);
    assert!(path.metadata().unwrap().len() < 64);
    let final_run = runtime_at(&dir, &key);
    assert_eq!(final_run.runtime.wal().pending_count(), 0);
    assert_eq!(final_run.runtime.wal().next_seq_id(), end + 1);
    eprintln!(
        "WAL replay reports={end} pages={pages} disk_bytes={bytes} peak_bytes={peak} recovery_ms={} replay_ms={} pending=0",
        open.as_millis(),
        total.checked_sub(open).unwrap().as_millis()
    );
    drop(final_run);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_tcp_offline_drains_reopen_with_the_exact_transmitted_bytes() {
    use super::{RULE_A, direct_rule, free_port, spawn_echo_server, test_runtime};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::{Duration, timeout},
    };
    let dir = temp_dir("offline-tcp");
    let mut h = test_runtime(dir.clone());
    let port = free_port().await;
    let target = spawn_echo_server().await;
    let mut snapshot = full_with_epoch("offline-tcp", 1, vec![direct_rule(port, target, 1)]);
    sign_full(&mut snapshot, &h.signing);
    let rt = &mut h.runtime;
    rt.apply_full_snapshot(&snapshot, now_unix()).await.unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let metrics = rt.metrics_for(Uuid::parse_str(RULE_A).unwrap());
    timeout(Duration::from_secs(10), async {
        for seq in 1_u64..=16 {
            let n = usize::try_from(seq * 19).unwrap();
            let body = vec![u8::try_from(seq).unwrap(); n];
            let mut echo = vec![0; n];
            stream.write_all(&body).await.unwrap();
            stream.read_exact(&mut echo).await.unwrap();
            assert_eq!(echo, body);
            // Successful reads can precede the corresponding metric update.
            while metrics.raw_in.load() < seq * 19 || metrics.raw_out.load() < seq * 19 {
                tokio::task::yield_now().await;
            }
            let flushed = rt.flush_periodic_traffic(now_unix()).await.unwrap();
            assert_eq!(flushed.report_seq_id, Some(seq));
            assert!(!flushed.sent);
        }
    })
    .await
    .unwrap();
    drop(stream);
    let original = rt.wal().try_pending().unwrap();
    assert_eq!(original.len(), 16);
    for report in &original {
        let expected = report.seq_id * 19;
        assert_eq!(report.items.iter().map(|i| i.raw_in).sum::<u64>(), expected);
        assert_eq!(
            report.items.iter().map(|i| i.raw_out).sum::<u64>(),
            expected
        );
    }
    assert_eq!(
        rt.compact_wal(now_unix() + 601).await.unwrap().packed_slots,
        15
    );
    h.link.set_connected(true, now_unix());
    assert_eq!(rt.resend_pending().await.unwrap(), 1);
    let envelopes = std::mem::take(&mut *h.sink.lock().unwrap());
    let page = envelopes
        .into_iter()
        .find_map(|env| match env.payload {
            Some(Payload::TrafficPageFrame(frame)) => Some(frame.unpack().unwrap()),
            _ => None,
        })
        .unwrap();
    assert_eq!(page.reports, original);
    h.link.set_connected(false, now_unix());
    rt.shutdown_and_flush().await.unwrap();
    drop(h);
    let journal = relvo_agent::wal::TrafficWal::open(
        dir.join("traffic.wal"),
        relvo_agent::wal::WalConfig::default(),
    )
    .unwrap();
    assert_eq!(journal.try_pending().unwrap(), original);
    assert!(journal.is_sent(1));
    drop(journal);
    std::fs::remove_dir_all(dir).unwrap();
}
