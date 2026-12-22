//! DNAT and the public-looking test destination exist only inside an
//! isolated, loopback-only namespace created by scripts/test-loopback-netns.sh.
use super::*;
use common::{
    exec, seed_grant, seed_group, seed_member, seed_policy, seed_route, seed_workspace, vs, vu,
};
use tokio::net::TcpStream;

pub(super) struct Traffic {
    existing: Option<TcpStream>,
    listener: u16,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for Traffic {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl Traffic {
    pub(super) async fn seed(db: &sea_orm::DatabaseConnection, node_id: Uuid) -> Self {
        let ns = std::fs::read_link("/proc/self/ns/net").unwrap();
        assert_eq!(
            std::env::var_os("RELVO_TEST_NETNS").unwrap(),
            ns.as_os_str()
        );
        let links = std::fs::read_to_string("/proc/net/dev").unwrap();
        assert_eq!(links.lines().skip(2).count(), 1);
        assert!(links.contains("lo:"));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let (workspace, policy, group, route) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        seed_workspace(db, workspace).await;
        seed_policy(db, policy, 10, 100, 100_000_000).await;
        let grant = Uuid::new_v4();
        seed_grant(db, grant, workspace, policy, 100_000_000, 777, None, None).await;
        exec(db,"INSERT INTO grant_usage_period (grant_id,end_unix,total_bytes,used_bytes) VALUES (?,1710000000,100000000,569)",vec![vu(grant)]).await;
        seed_group(
            db,
            group,
            "ingress",
            "both_sum",
            "ingress_only",
            10_000,
            10_000,
        )
        .await;
        seed_member(db, group, node_id).await;
        exec(
            db,
            r#"UPDATE node SET listen_ips='["127.0.0.1"]', port_pool_spec=? WHERE id=?"#,
            vec![vs(&listener.to_string()), vu(node_id)],
        )
        .await;
        seed_route(db, route, workspace, group, None).await;
        exec(db,"INSERT INTO traffic_rollup (route_id,bucket_type,bucket_start,raw_in_bytes,raw_out_bytes,wire_bytes,billed_bytes) VALUES (?,'hour',?,420,149,569,569)", vec![vu(route),common::vt(1_709_996_400)]).await;
        let guard = json!({"listen_port_start":listener,"listen_port_end":listener});
        let pool = json!([{"host":"93.184.216.34","port":port,"weight":1}]);
        exec(
            db,
            "UPDATE route SET matcher_value=?,guard_policy_json=?,target_pool_json=? WHERE id=?",
            vec![
                vs(&listener.to_string()),
                vs(&guard.to_string()),
                vs(&pool.to_string()),
                vu(route),
            ],
        )
        .await;
        let worker = tokio::spawn(async move {
            while let Ok((mut stream, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        Self {
            existing: None,
            listener,
            worker,
        }
    }

    async fn round_trip(stream: &mut TcpStream) {
        let challenge = Uuid::new_v4();
        stream.write_all(challenge.as_bytes()).await.unwrap();
        let mut reply = [0_u8; 16];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, challenge.as_bytes());
    }

    // A restore deliberately changes the trust epoch. Require the old
    // manager to close its flows before testing the re-applied rules.
    pub(super) async fn require_retired(traffic: &mut Option<Self>) {
        let Some(traffic) = traffic else { return };
        let mut stream = traffic.existing.take().expect("pre-restore stream");
        let result = timeout(BOUND, stream.read(&mut [0]))
            .await
            .expect("old epoch closed");
        assert!(
            matches!(result, Ok(0))
                || result.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
        );
    }

    pub(super) async fn probe(traffic: &mut Option<Self>) {
        let Some(traffic) = traffic else { return };
        timeout(BOUND, async {
            let mut fresh = TcpStream::connect(("127.0.0.1", traffic.listener))
                .await
                .expect("forwarder listener");
            Self::round_trip(&mut fresh).await;
            if let Some(existing) = &mut traffic.existing {
                Self::round_trip(existing).await;
            } else {
                traffic.existing = Some(fresh);
            }
        })
        .await
        .expect("unchanged stream and fresh connection");
    }
}
