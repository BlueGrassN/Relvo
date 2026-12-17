//! Exercise the real egress pump over preconnected ephemeral loopback sockets.
//! Normal RV dispatch must still reject dialing loopback (policy.rs).
use std::fs;
use std::time::Instant;

use bytes::Bytes;
use relvo_sys_io::PipePool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::*;
use crate::metrics::RuleMetrics;
use crate::tunnel_server::forward::{ForwardOpts, forward_connected_opts};
use crate::tunnel_server::{EgressSocket, TunnelStream};

const LIMIT: Duration = Duration::from_secs(6);
const ID: Uuid = Uuid::from_u128(100);
const FAST: u64 = 1_000_000;

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn lease(budget: &Arc<GrantBudget>) -> Lease {
    Lease {
        signed_expiry: i64::MAX,
        grant_id: ID,
        generation: budget.expiry.borrow().generation,
        budget: budget.clone(),
    }
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    client.set_nodelay(true).unwrap();
    server.set_nodelay(true).unwrap();
    (client, server)
}

struct Flow {
    client: TcpStream,
    target: TcpStream,
    task: JoinHandle<Result<(), CoreError>>,
    metrics: Arc<RuleMetrics>,
}

async fn connect(budget: &Arc<GrantBudget>, boxed: bool) -> Flow {
    let lease = lease(budget);
    lease.reserve().await.unwrap();
    let (client, src) = pair().await;
    let (mut target, dst) = pair().await;
    let metrics = Arc::new(RuleMetrics::default());
    let counters = metrics.clone();
    let task = tokio::spawn(async move {
        let stream = if boxed {
            TunnelStream::Boxed(Box::new(src))
        } else {
            TunnelStream::Raw(src)
        };
        let pool = PipePool::new(2, 4096);
        lease
            .run(Box::pin(forward_connected_opts(
                stream,
                EgressSocket::Tcp(dst),
                Bytes::from_static(b"PP"),
                Some(&pool),
                ForwardOpts {
                    lease: Some(&lease),
                    metrics: Some(counters),
                    ..Default::default()
                },
            )))
            .await
    });
    let mut prefix = [0; 2];
    target.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"PP");
    Flow {
        client,
        target,
        task,
        metrics,
    }
}

async fn transfer(source: &mut TcpStream, target: &mut TcpStream, payload: &[u8]) {
    source.write_all(payload).await.unwrap();
    let mut recv = vec![0; payload.len()];
    target.read_exact(&mut recv).await.unwrap();
    assert_eq!(recv, payload);
}

async fn finish(mut flow: Flow) {
    flow.client.shutdown().await.unwrap();
    flow.target.shutdown().await.unwrap();
    flow.task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_raw_and_boxed_streams_share_total_across_both_directions() {
    timeout(LIMIT, async {
        let budget = Arc::new(GrantBudget::new(19,FAST,now()+60));
        let mut a = connect(&budget,false).await;
        let mut b = connect(&budget,true).await;
        transfer(&mut a.client, &mut a.target, b"abc").await;
        transfer(&mut b.target, &mut b.client, b"xyz").await;
        budget.renew(now()+120);
        let (up, down) = tokio::join!(a.client.write_all(&[7;32]), b.target.write_all(&[8;32]));
        up.unwrap();
        down.unwrap();
        let mut upload = Vec::new();
        let mut download = Vec::new();
        a.target.read_to_end(&mut upload).await.unwrap();
        b.client.read_to_end(&mut download).await.unwrap();
        assert_eq!(upload.len()+download.len(), 13);
        for task in [a.task, b.task] {
            assert!(matches!(task.await.unwrap(), Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied));
        }
        for (metrics, tail) in [(a.metrics, upload), (b.metrics, download)] {
            let accepted = 3 + tail.len() as u64;
            assert_eq!(metrics.wire_totals(), (accepted, accepted));
            let delta = metrics.drain_delta();
            assert_eq!((delta.raw_in, delta.raw_out), (0, 0));
            assert_eq!((delta.wire_rx, delta.wire_tx), (accepted, accepted));
        }
        assert!(lease(&budget).reserve().await.is_err());
    }).await.unwrap();
}

#[tokio::test]
async fn tiny_byte_rate_is_shared_between_upload_and_download_streams() {
    timeout(LIMIT, async {
        let budget = Arc::new(GrantBudget::new(100, 8, now() + 60));
        let mut a = connect(&budget, false).await;
        let mut b = connect(&budget, true).await;
        let started = Instant::now();
        tokio::join!(
            transfer(&mut a.client, &mut a.target, b"abc"),
            transfer(&mut b.target, &mut b.client, b"xyz"),
        );
        // Six bytes at 8 B/s, with a single initial byte of burst credit.
        assert!(started.elapsed() >= Duration::from_millis(600));
        finish(a).await;
        finish(b).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn active_stream_observes_renewal_but_never_resumes_after_a_gap() {
    timeout(LIMIT, async {
        let initial = now() + 2;
        let budget = Arc::new(GrantBudget::new(8, FAST, initial));
        let mut flow = connect(&budget, true).await;
        transfer(&mut flow.client, &mut flow.target, b"data").await;
        budget.renew(initial + 30);
        let old_timer = remaining(initial).unwrap();
        tokio::time::sleep(old_timer + Duration::from_millis(25)).await;
        transfer(&mut flow.target, &mut flow.client, b"ok").await;
        budget.renew(0);
        budget.renew(now() + 60);
        assert!(matches!(
            flow.task.await.unwrap(),
            Err(CoreError::PolicyDenied(_))
        ));
        assert_eq!(flow.metrics.wire_totals(), (6, 6));
        assert_eq!(budget.ledger().unwrap().available, 6..8);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expiry_stops_idle_and_rate_blocked_flows_without_new_input() {
    timeout(LIMIT, async {
        let budget = Arc::new(GrantBudget::new(40, 1, now() + 2));
        let mut a = connect(&budget, false).await;
        let mut b = connect(&budget, true).await;
        a.client.write_all(b"abcdefgh").await.unwrap();
        for task in [a.task, b.task] {
            assert!(matches!(
                task.await.unwrap(),
                Err(CoreError::PolicyDenied(_))
            ));
        }
        let mut delivered = Vec::new();
        a.target.read_to_end(&mut delivered).await.unwrap();
        assert!((1..=2).contains(&delivered.len()));
        let sent = delivered.len() as u64;
        assert_eq!(a.metrics.wire_totals(), (sent, sent));
        assert_eq!(b.metrics.wire_totals(), (0, 0));
        assert_eq!(
            b.client.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    })
    .await
    .unwrap();
}

struct StateDir(PathBuf);

impl StateDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("relvo-grant-{}", Uuid::new_v4())))
    }

    fn path(&self) -> PathBuf {
        self.0.join(ID.to_string())
    }

    fn restart(&self) -> Arc<GrantBudget> {
        Arc::new(GrantBudget::new(4096, FAST, now() + 60).with_checkpoint(self.path()))
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[tokio::test]
async fn restart_charges_reserved_tail_before_allowing_another_stream() {
    timeout(LIMIT, async {
        let dir = StateDir::new();
        {
            let budget = dir.restart();
            let mut flow = connect(&budget, false).await;
            transfer(&mut flow.client, &mut flow.target, b"first").await;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            finish(flow).await;
        }
        let budget = dir.restart();
        let mut flow = connect(&budget, true).await;
        flow.target.write_all(&[1; 4096]).await.unwrap();
        let mut delivered = Vec::new();
        flow.client.read_to_end(&mut delivered).await.unwrap();
        // 4096 / 128 = 32 B reserved by the previous process, of which 5
        // were sent. The whole range must be burned after a restart.
        assert_eq!(delivered.len(), 4096 - 32);
        assert!(flow.task.await.unwrap().is_err());
        assert!(lease(&dir.restart()).reserve().await.is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn concurrent_reservations_are_disjoint_and_corrupt_records_fail_closed() {
    timeout(LIMIT, async {
        let dir = StateDir::new();
        let a = dir.restart();
        let b = dir.restart();
        let x = lease(&a);
        let y = lease(&b);
        tokio::try_join!(x.reserve(), y.reserve()).unwrap();
        let mut claimed = [
            a.ledger().unwrap().available.clone(),
            b.ledger().unwrap().available.clone(),
        ];
        claimed.sort_by_key(|r| r.start);
        assert_eq!(claimed, [0..32, 32..64]);
        let mut bad = fs::read(dir.path()).unwrap();
        bad[40] ^= 1;
        for bytes in [bad, vec![0; 64 * 1024], vec![0; 2]] {
            fs::write(dir.path(), bytes).unwrap();
            assert_eq!(
                lease(&dir.restart()).reserve().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    })
    .await
    .unwrap();
}

#[test]
fn budget_renewals_preserve_the_signed_stream_deadline() {
    let budget = Arc::new(GrantBudget::new(1024, FAST, now() + 10));
    let mut current = lease(&budget);
    current.signed_expiry = now() + 30;
    budget.renew(now() + 120);
    let deadline = *budget.expiry.borrow();
    assert!(current.time_left(deadline).unwrap() <= Duration::from_secs(30));
    current.signed_expiry = now() - 1;
    assert!(current.time_left(deadline).is_none());
}
