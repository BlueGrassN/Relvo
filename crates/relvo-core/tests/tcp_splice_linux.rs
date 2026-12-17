//! E2E-02. Exercise the direct relay stage, which returns per-connection splice stats.
#![cfg(target_os = "linux")]

use std::{collections::HashMap, net::Ipv4Addr, sync::Arc, time::Duration};

use bytes::Bytes;
use relvo_core::RouteDecision;
use relvo_core::dns::DnsResolver;
use relvo_core::guard::GuardModule;
use relvo_core::tcp::{TcpConfig, TcpModule};
use relvo_sys_io::{PipePool, SpliceStats};
use relvo_transport::registry::TransportRegistry;
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const FIXTURE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const WAIT: Duration = Duration::from_secs(30);
const BUDGET: usize = 2;

struct Fixture {
    ingress: TcpListener,
    destination: TcpListener,
    module: Arc<TcpModule>,
}

impl Fixture {
    async fn new() -> Self {
        let expected = std::env::var_os("RELVO_TEST_NETNS").expect("namespace launcher required");
        let actual = std::fs::read_link("/proc/self/ns/net").unwrap();
        assert_eq!(actual.as_os_str(), expected);
        let devices = std::fs::read_to_string("/proc/net/dev").unwrap();
        let names: Vec<_> = devices
            .lines()
            .skip(2)
            .map(|line| line.split_once(':').unwrap().0.trim())
            .collect();
        assert_eq!(names, ["lo"]);

        let ingress = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        SockRef::from(&destination)
            .set_recv_buffer_size(16 * 1024)
            .unwrap();
        let config = TcpConfig::default();
        let module = Arc::new(TcpModule {
            // relay_direct takes connected streams; route selection and dialing are upstream.
            selector: Arc::new(RouteDecision {
                rule_id: config.rule_id,
                hops: Vec::new(),
                target: None,
                pro_extensions: HashMap::new(),
            }),
            config,
            interceptor: Arc::new(GuardModule::default()),
            dns: Arc::new(DnsResolver::new().unwrap()),
            transports: Arc::new(TransportRegistry::new()),
            pipes: Arc::new(PipePool::new(BUDGET, 4096)),
            matcher: None,
        });
        Self {
            ingress,
            destination,
            module,
        }
    }

    async fn open(&self) -> Flow {
        let client = TcpStream::connect(self.ingress.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = self.ingress.accept().await.unwrap();
        let port = self.destination.local_addr().unwrap().port();
        let outbound = TcpStream::connect((FIXTURE, port)).await.unwrap();
        SockRef::from(&outbound)
            .set_send_buffer_size(16 * 1024)
            .unwrap();
        let (target, _) = self.destination.accept().await.unwrap();
        let module = self.module.clone();
        let relay = tokio::spawn(async move {
            module
                .relay_direct(accepted, outbound, Bytes::new())
                .await
                .unwrap()
        });
        Flow {
            client,
            target,
            relay,
        }
    }
}

struct Flow {
    client: TcpStream,
    target: TcpStream,
    relay: JoinHandle<SpliceStats>,
}

// Include the flow/round tag and a sequence number in every eight bytes.
fn payload(tag: u32, words: u32) -> Vec<u8> {
    (0..words)
        .flat_map(|word| ((u64::from(tag) << 32) | u64::from(word)).to_be_bytes())
        .collect()
}

async fn receive_record(receiver: &mut TcpStream, expected: &[u8]) {
    let mut actual = vec![0; expected.len()];
    receiver.read_exact(&mut actual).await.unwrap();
    assert!(actual == expected, "forwarded bytes differ");
}

async fn deliver(sender: &mut TcpStream, receiver: &mut TcpStream, expected: &[u8]) {
    let (sent, ()) = tokio::join!(
        sender.write_all(expected),
        receive_record(receiver, expected)
    );
    sent.unwrap();
}

impl Flow {
    async fn finish(mut self) -> SpliceStats {
        self.client.shutdown().await.unwrap();
        assert_eq!(self.target.read(&mut [0]).await.unwrap(), 0);
        self.target.shutdown().await.unwrap();
        assert_eq!(self.client.read(&mut [0]).await.unwrap(), 0);
        self.relay.await.unwrap()
    }
}

#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn two_pipes_support_twenty_interleaved_splice_connections() {
    const FLOWS: usize = 20;
    const ROUNDS: u32 = 4;
    const WORDS: u32 = 257;
    timeout(WAIT, async {
        let fixture = Fixture::new().await;
        let pool = &fixture.module.pipes;
        let mut flows = Vec::with_capacity(FLOWS);
        for _ in 0..FLOWS {
            flows.push(fixture.open().await);
        }
        // A spurious readable event may already have warmed the cache.
        assert_eq!(pool.in_use(), 0);
        for round in 0..ROUNDS {
            let mut batch = Vec::with_capacity(FLOWS);
            for (index, flow) in flows.iter_mut().enumerate() {
                let tag = (round << 8) | u32::try_from(index).unwrap();
                let request = payload(tag, WORDS);
                flow.client.write_all(&request).await.unwrap();
                batch.push((flow, request, payload(!tag, WORDS)));
            }
            // Every request is outstanding before any target consumes its record.
            for (flow, request, reply) in &mut batch {
                receive_record(&mut flow.target, request).await;
                flow.target.write_all(reply).await.unwrap();
            }
            for (flow, _, reply) in batch {
                receive_record(&mut flow.client, &reply).await;
            }
            assert_eq!(pool.in_use(), 0, "idle connections retained a pipe");
            assert!((1..=BUDGET).contains(&pool.total_created()));
        }
        let bytes = u64::from(ROUNDS * WORDS * 8);
        for flow in flows {
            let stats = flow.finish().await;
            assert_eq!((stats.a_to_b, stats.b_to_a), (bytes, bytes));
            // Empty prefixes and no peek: nonzero counts without fallback are spliced bytes.
            assert!(!stats.fallback_used);
        }
        assert_eq!(pool.in_use(), 0);
        assert!(pool.total_created() <= BUDGET);
    })
    .await
    .expect("twenty-connection splice test timed out");
}

async fn wait_for_leases(pool: &PipePool, expected: usize) {
    timeout(Duration::from_secs(5), async {
        while pool.in_use() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "expected {expected} leased pipes, observed {}",
            pool.in_use()
        )
    });
}

async fn blocked_upload(mut flow: Flow, tag: u32, resume: oneshot::Receiver<()>) {
    let expected = payload(tag, 65_536);
    let send = async {
        flow.client.write_all(&expected).await.unwrap();
        flow.client.shutdown().await.unwrap();
    };
    let receive = async {
        resume.await.unwrap();
        let mut received = Vec::new();
        flow.target.read_to_end(&mut received).await.unwrap();
        assert!(received == expected, "backpressured upload {tag} changed");
        flow.target.shutdown().await.unwrap();
    };
    let ((), (), stats) = tokio::join!(send, receive, flow.relay);
    let stats = stats.unwrap();
    assert_eq!((stats.a_to_b, stats.b_to_a), (expected.len() as u64, 0));
}

#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn full_pipe_budget_falls_back_midstream_without_losing_bytes() {
    const SUFFIX_WORDS: u32 = 32_768;
    timeout(WAIT, async {
        let fixture = Fixture::new().await;
        let pool = &fixture.module.pipes;
        let mut overflow = fixture.open().await;
        let prefix = payload(1, 65_536);
        // Only this upload can own the observed lease. Its target stays unread until then.
        let (sent, ()) = tokio::join!(overflow.client.write_all(&prefix), async {
            wait_for_leases(pool, 1).await;
            receive_record(&mut overflow.target, &prefix).await;
        });
        sent.unwrap();
        assert_eq!(pool.in_use(), 0, "drained upload retained its pipe");

        // Finish the reverse transfer before contention. Only the upload direction can
        // observe an exhausted budget, even though SpliceStats ORs both fallback flags.
        let reply = payload(!2, SUFFIX_WORDS);
        deliver(&mut overflow.target, &mut overflow.client, &reply).await;
        overflow.target.shutdown().await.unwrap();
        assert_eq!(overflow.client.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(pool.in_use(), 0);

        let first = fixture.open().await;
        let second = fixture.open().await;
        let (drain_first, resume_first) = oneshot::channel();
        let (drain_second, resume_second) = oneshot::channel();
        let exercise_fallback = async {
            // Only the other two uploads are active. Each target waits for its drain signal.
            wait_for_leases(pool, BUDGET).await;
            assert_eq!(pool.total_created(), BUDGET);
            let suffix = payload(2, SUFFIX_WORDS);
            deliver(&mut overflow.client, &mut overflow.target, &suffix).await;
            overflow.client.shutdown().await.unwrap();
            assert_eq!(overflow.target.read(&mut [0]).await.unwrap(), 0);
            let stats = overflow.relay.await.unwrap();
            assert_eq!(stats.a_to_b, (prefix.len() + suffix.len()) as u64);
            assert_eq!(stats.b_to_a, reply.len() as u64);
            assert!(stats.fallback_used);
            assert_eq!(pool.in_use(), BUDGET);
            drain_first.send(()).unwrap();
            drain_second.send(()).unwrap();
        };
        tokio::join!(
            blocked_upload(first, 3, resume_first),
            async {
                wait_for_leases(pool, 1).await;
                blocked_upload(second, 4, resume_second).await;
            },
            exercise_fallback,
        );
        assert_eq!(pool.in_use(), 0);
        assert_eq!(pool.total_created(), BUDGET);
    })
    .await
    .expect("full-budget fallback or subsequent drain timed out");
}

/// Check handoff using the real socket parser and the per-flow stats
/// returned by the direct relay. A coalesced prefix alone would not prove
/// that subsequent application data used the kernel fast path.
#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn proxy_prefix_handoff_preserves_splice_without_fallback() {
    use relvo_transport::proxy_proto::{
        ProxyProtoMode::{AutoAccept, V1Only, V2Only},
        encode_ppv1, encode_ppv2, read_inbound_proxy_proto,
    };
    timeout(WAIT, async {
        let fixture = Fixture::new().await;
        for (mode, v1) in [
            (V1Only, true),
            (V2Only, false),
            (AutoAccept, true),
            (AutoAccept, false),
        ] {
            let addr = fixture.ingress.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).await.unwrap();
            let (mut socket, peer) = fixture.ingress.accept().await.unwrap();
            let claimed = "192.0.2.3:54321".parse().unwrap();
            let encode = if v1 { encode_ppv1 } else { encode_ppv2 };
            let mut record = encode(claimed, addr).unwrap().to_vec();
            record.extend_from_slice(b"retained");
            client.write_all(&record).await.unwrap();
            let mut queued = vec![0; record.len()];
            assert_eq!(socket.peek(&mut queued).await.unwrap(), record.len());
            let parsed = read_inbound_proxy_proto(
                &mut socket,
                peer,
                mode,
                &["127.0.0.0/8".parse().unwrap()],
                WAIT,
            )
            .await
            .unwrap();
            assert_eq!(parsed.client_addr, Some(claimed));
            assert_eq!(parsed.leftover.as_ref(), b"retained");

            let outbound = TcpStream::connect(fixture.destination.local_addr().unwrap())
                .await
                .unwrap();
            let (target, _) = fixture.destination.accept().await.unwrap();
            let module = fixture.module.clone();
            let relay = tokio::spawn(async move {
                module
                    .relay_direct(socket, outbound, parsed.leftover)
                    .await
                    .unwrap()
            });
            let mut flow = Flow {
                client,
                target,
                relay,
            };
            receive_record(&mut flow.target, b"retained").await;
            let upload = payload(42, 8193);
            deliver(&mut flow.client, &mut flow.target, &upload).await;
            deliver(&mut flow.target, &mut flow.client, b"reply").await;
            let stats = flow.finish().await;
            assert_eq!(stats.a_to_b, upload.len() as u64 + 8);
            assert_eq!(stats.b_to_a, 5);
            assert!(!stats.fallback_used);
            assert_eq!(fixture.module.pipes.in_use(), 0);
        }
    })
    .await
    .unwrap();
}

#[path = "tcp/backpressure.rs"]
mod backpressure;
