//! Reopen an offline journal under the ordinary supervisor. Register through
//! HTTPS and deliver only through the panel's authenticated control listener.
use super::{Panel, Utc, Uuid, common, json, node_keypair};
use common::{
    exec, seed_grant, seed_group, seed_member, seed_node, seed_policy, seed_route, seed_workspace,
    vs, vu,
};
use relvo_agent::{
    supervisor::run,
    wal::{TrafficWal, WalConfig},
};
use relvo_proto::v1::{LegRole, TrafficDeltaItem};
use std::{path::Path, time::Instant};
use tokio::{
    net::TcpListener,
    time::{Duration, sleep, timeout},
};

#[path = "offline/balances.rs"]
mod balances;

// IDs in the periodic sampler fixture in relvo-agent/tests/runtime/offline.rs.
const NODE: Uuid = Uuid::from_u128(0x1111_1111_1111_4111_8111_1111_1111_1111);
const RULE: Uuid = Uuid::from_u128(0x2222_2222_2222_4222_8222_2222_2222_2222);
const USER: Uuid = Uuid::from_u128(0x3333_3333_3333_4333_8333_3333_3333_3333);
const NAME: &str = "reconnecting";
const WEEK: i64 = 7 * 86_400;

struct Series {
    start: i64,
    reports: i64,
}

impl Series {
    fn at(&self, seq: i64) -> i64 {
        self.start + (seq - 1) * 10
    }

    fn next(&self) -> u64 {
        u64::try_from(self.reports + 1).unwrap()
    }

    // A short run on either side of the retention edge is always tested.
    // Full runs start with the original journal from the periodic sampler.
    fn prepare(path: &Path) -> Self {
        if let Some(source) = std::env::var_os("RELVO_REPLAY_AGENT_WAL") {
            assert_eq!(
                std::fs::read_link("/proc/self/ns/net").unwrap().as_os_str(),
                std::env::var_os("RELVO_TEST_NETNS").unwrap()
            );
            let interfaces = std::fs::read_to_string("/proc/net/dev").unwrap();
            assert_eq!(interfaces.lines().skip(2).count(), 1);
            assert!(interfaces.contains("lo:"));
            let start = std::env::var("RELVO_REPLAY_START_UNIX")
                .unwrap()
                .parse::<i64>()
                .unwrap();
            assert!(start > 0 && start % 3600 == 0);
            std::fs::copy(source, path).unwrap();
            return Self {
                start,
                reports: 259_200,
            };
        }
        let series = Self {
            start: (Utc::now().timestamp() - WEEK).div_euclid(60) * 60 - 120,
            reports: 36,
        };
        let wal = TrafficWal::open(path, WalConfig::default()).unwrap();
        for seq in 1..=series.reports {
            let at = series.at(seq);
            let incoming = if seq % 2 == 1 { 31 } else { 7 };
            let item = TrafficDeltaItem {
                rule_id: RULE.to_string(),
                user_id: USER.to_string(),
                leg_role: i32::from(LegRole::Ingress),
                period_hour_unix: at,
                raw_in: incoming,
                raw_out: 38 - incoming,
                wire_rx: incoming + 2,
                wire_tx: 40 - incoming,
                diag_bytes: 1,
            };
            wal.append_batch(&NODE.to_string(), vec![item], at).unwrap();
        }
        series
    }
}

async fn configure(panel: &Panel) {
    let db = &panel.assembled.state.db;
    let (policy, group) = (Uuid::new_v4(), Uuid::new_v4());
    seed_workspace(db, USER).await;
    seed_policy(db, policy, 4, 10, 20_000_000).await;
    seed_grant(db, Uuid::new_v4(), USER, policy, 20_000_000, 0, None, None).await;
    seed_group(
        db,
        group,
        "ingress",
        "max_inout",
        "ingress_only",
        10_000,
        10_000,
    )
    .await;
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let port = addr.port();
    seed_node(
        db,
        NODE,
        NAME,
        &node_keypair().1,
        "nic_max_rx_tx",
        "alert",
        None,
        "UTC",
        &port.to_string(),
        "",
    )
    .await;
    exec(
        db,
        r#"UPDATE node SET listen_ips='["127.0.0.1"]' WHERE id=?"#,
        vec![vu(NODE)],
    )
    .await;
    seed_member(db, group, NODE).await;
    seed_route(db, RULE, USER, group, None).await;
    let guard = json!({"listen_port_start":port,"listen_port_end":port});
    exec(
        db,
        "UPDATE route SET matcher_value=?,guard_policy_json=? WHERE id=?",
        vec![vs(&port.to_string()), vs(&guard.to_string()), vu(RULE)],
    )
    .await;

    // Observe committed page boundaries without substituting a sink or
    // counting the locally simulated acknowledgements in the source test.
    exec(
        db,
        "CREATE TABLE counter_changes (amount INTEGER NOT NULL)",
        vec![],
    )
    .await;
    exec(
        db,
        "CREATE TRIGGER track_pages AFTER UPDATE OF traffic_used_bytes ON route
        WHEN new.traffic_used_bytes != old.traffic_used_bytes
        BEGIN INSERT INTO counter_changes VALUES (new.traffic_used_bytes); END",
        vec![],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervisor_settles_retained_wal_after_restart() {
    let panel = Panel::start().await;
    configure(&panel).await;
    let identity = panel.enroll_existing(NODE, NAME).await;
    let config = panel.supervisor(identity, NAME);
    let path = config.agent_config.identity.state_dir.join("traffic.wal");
    let series = Series::prepare(&path);
    let before = TrafficWal::open(&path, WalConfig::default()).unwrap();
    assert_eq!(before.min_retained_seq_id(), 1);
    assert_eq!(before.next_seq_id(), series.next());
    drop(before);

    balances::prune_first_minute(&panel.assembled.state.db, series.start).await;
    panel.assembled.hub.start_pump().await;
    let begun = Utc::now();
    let start = Instant::now();
    let running = tokio::spawn(run(config));
    timeout(Duration::from_secs(30), async {
        while !panel.assembled.hub.is_connected(NODE) {
            assert!(!running.is_finished(), "supervisor failed to connect");
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("authenticated control connection");
    timeout(Duration::from_secs(480), async {
        // The final receipt leaves one watermark frame. Never open the
        // journal while a writer owns it.
        while path.metadata().unwrap().len() != 29 {
            assert!(
                !running.is_finished(),
                "supervisor stopped before final receipt"
            );
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("final receipt persisted");
    let elapsed = start.elapsed();
    let finished = Utc::now();
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    let saved = panel.stop_and_save().await;
    let after = TrafficWal::open(&path, WalConfig::default()).unwrap();
    assert_eq!(after.pending_count(), 0);
    assert_eq!(after.min_retained_seq_id(), series.next());
    assert_eq!(after.next_seq_id(), series.next());
    let db = common::open_db(&saved.path).await;
    let pages = balances::check(&db, &series, &(begun..=finished)).await;
    eprintln!(
        "community WSS reports={} pages={pages} authenticated=1 pending_after_restart=0 elapsed_ms={}",
        series.reports,
        elapsed.as_millis()
    );
}
