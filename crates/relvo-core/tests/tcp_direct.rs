//! E2E-01. Run with `bash scripts/test-loopback-netns.sh w4-tcp`.
#![cfg(target_os = "linux")]

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use relvo_core::dns::{DnsPolicy, DnsResolver};
use relvo_core::guard::GuardModule;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tcp::pacing::RateBuckets;
use relvo_core::tcp::{TcpConfig, TcpModule};
use relvo_core::{
    ConnectionContext, CoreError, RouteDecision, RouteMatcher, TargetEndpoint, TargetSelector,
};
use relvo_sys_io::PipePool;
use relvo_transport::registry::TransportRegistry;
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const FIXTURE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const WAIT: Duration = Duration::from_secs(45);
const CHUNKS: u64 = 800;
const CHUNK_BYTES: usize = 64 * 1024;
// Python hashlib.sha256 over 800 blocks of bytes(range(256)) * 256,
// with each block's first eight bytes replaced by its big-endian u64 index.
const SHA256: &str = "61f9455a880aa852d419e0641f1d64bc85d3dcc210219ff523191d160fb8a0c5";

fn require_namespace() {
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
}

fn direct(port: u16) -> TcpModule {
    let rule_id = Uuid::from_u128(1);
    TcpModule {
        config: TcpConfig {
            rule_id,
            ..TcpConfig::default()
        },
        interceptor: Arc::new(GuardModule::default()),
        selector: Arc::new(RouteDecision {
            rule_id,
            hops: Vec::new(),
            target: Some(TargetEndpoint {
                host: FIXTURE.to_string(),
                port,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: true,
            }),
            pro_extensions: HashMap::new(),
        }),
        dns: Arc::new(DnsResolver::new().unwrap()),
        transports: Arc::new(TransportRegistry::new()),
        pipes: Arc::new(PipePool::new(2, 0)),
        matcher: None,
    }
}

async fn listener() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

async fn send_then_read_receipt(mut sender: TcpStream) {
    let mut block: Vec<_> = (0..=u8::MAX).cycle().take(CHUNK_BYTES).collect();
    for index in 0..CHUNKS {
        block[..8].copy_from_slice(&index.to_be_bytes());
        sender.write_all(&block).await.unwrap();
    }
    sender.shutdown().await.unwrap();
    let mut receipt = String::new();
    sender.read_to_string(&mut receipt).await.unwrap();
    assert_eq!(receipt, SHA256);
}

async fn hash_until_fin_then_reply(mut receiver: TcpStream) {
    let mut hasher = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = hasher.stdin.take().unwrap();
    let bytes = tokio::io::copy(&mut receiver, &mut input).await.unwrap();
    drop(input);
    assert_eq!(bytes, 50 * 1024 * 1024);
    let output = hasher.wait_with_output().await.unwrap();
    assert!(output.status.success());
    let line = std::str::from_utf8(&output.stdout).unwrap();
    let digest = line.split_whitespace().next().unwrap();
    assert_eq!(digest, SHA256);
    // This write is reachable only after receiving the other side's FIN.
    receiver.write_all(digest.as_bytes()).await.unwrap();
    receiver.shutdown().await.unwrap();
}

async fn transfer(client_sends_first: bool) {
    require_namespace();
    timeout(WAIT, async {
        let ingress = listener().await;
        let destination = listener().await;
        let module = direct(destination.local_addr().unwrap().port());
        let client = TcpStream::connect(ingress.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = ingress.accept().await.unwrap();
        let ingress_options = SockRef::from(&accepted).try_clone().unwrap();
        assert!(!ingress_options.tcp_nodelay().unwrap());
        let cancel = CancellationToken::new();
        let forward = module.forward(accepted, &cancel);
        let peers = async {
            let (target, _) = destination.accept().await.unwrap();
            assert!(ingress_options.tcp_nodelay().unwrap());
            let (sender, receiver) = if client_sends_first {
                (client, target)
            } else {
                (target, client)
            };
            tokio::join!(
                send_then_read_receipt(sender),
                hash_until_fin_then_reply(receiver)
            );
        };
        let (result, ()) = tokio::join!(forward, peers);
        result.unwrap();
    })
    .await
    .expect("direct transfer or half-close timed out");
}

#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn client_fin_precedes_target_receipt() {
    transfer(true).await;
}

#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn target_fin_precedes_client_receipt() {
    transfer(false).await;
}

#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn direct_relay_enables_nodelay_on_both_forwarding_sockets() {
    require_namespace();
    timeout(WAIT, async {
        let ingress = listener().await;
        let destination = listener().await;
        let port = destination.local_addr().unwrap().port();
        let mut client = TcpStream::connect(ingress.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = ingress.accept().await.unwrap();
        let outbound = TcpStream::connect((FIXTURE, port)).await.unwrap();
        let (mut target, _) = destination.accept().await.unwrap();
        // Duplicates refer to the same kernel sockets that relay_direct owns.
        let options = [
            SockRef::from(&accepted).try_clone().unwrap(),
            SockRef::from(&outbound).try_clone().unwrap(),
        ];
        assert!(options.iter().all(|s| !s.tcp_nodelay().unwrap()));
        let module = direct(port);
        let relay = module.relay_direct(accepted, outbound, bytes::Bytes::new());
        let peers = async {
            client.write_u8(17).await.unwrap();
            assert_eq!(target.read_u8().await.unwrap(), 17);
            assert!(options.iter().all(|s| s.tcp_nodelay().unwrap()));
            client.shutdown().await.unwrap();
            target.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(relay, peers);
        assert_eq!(result.unwrap().a_to_b, 1);
    })
    .await
    .expect("forwarding socket option test timed out");
}

type SelectorOutcomes = Arc<Mutex<Vec<(Uuid, String, bool, Option<u32>)>>>;

struct RecordingSelector {
    route: RouteDecision,
    outcomes: SelectorOutcomes,
}

#[async_trait]
impl TargetSelector for RecordingSelector {
    async fn select_route(
        &self,
        _: Uuid,
        _: &ConnectionContext,
    ) -> Result<RouteDecision, CoreError> {
        Ok(self.route.clone())
    }

    async fn report_outcome(&self, rule: Uuid, endpoint: &str, ok: bool, rtt_ms: Option<u32>) {
        // A cooperatively cancelled flow must finish an already-pending
        // outcome callback exactly once, just like a successful flow.
        tokio::task::yield_now().await;
        self.outcomes
            .lock()
            .unwrap()
            .push((rule, endpoint.to_owned(), ok, rtt_ms));
    }
}

async fn socket_pair() -> (TcpStream, TcpStream) {
    let listener = listener().await;
    let peer = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    (peer, accepted)
}

/// P1-01/P1-02: a direct connection through `handle` is paced by the shared
/// buckets, its byte counts land in `RuleMetrics`, and the selector receives
/// exactly one successful outcome with the dial endpoint.
#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn handle_reports_metrics_outcome_and_paces_download() {
    timeout(Duration::from_secs(10), async {
        let echo_listener = listener().await;
        let echo_port = echo_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo_listener.accept().await.unwrap();
            let mut buffer = [0u8; 8192];
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        if stream.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let buckets = Arc::new(RateBuckets::new(0, 100_000, 256 * 1024));
        buckets.download.acquire(256 * 1024).await;

        let rule_id = Uuid::from_u128(7);
        let metrics = Arc::new(RuleMetrics::default());
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let module = Arc::new(TcpModule {
            config: TcpConfig {
                rule_id,
                metrics: Some(metrics.clone()),
                rate_buckets: Some(buckets),
                ..TcpConfig::default()
            },
            interceptor: Arc::new(GuardModule::default()),
            selector: Arc::new(RecordingSelector {
                route: RouteDecision {
                    rule_id,
                    hops: Vec::new(),
                    target: Some(TargetEndpoint {
                        host: FIXTURE.to_string(),
                        port: echo_port,
                        weight: 1,
                        dns_policy: DnsPolicy::System,
                        allow_private_lan: true,
                    }),
                    pro_extensions: HashMap::new(),
                },
                outcomes: outcomes.clone(),
            }),
            dns: Arc::new(DnsResolver::new().unwrap()),
            transports: Arc::new(TransportRegistry::new()),
            pipes: Arc::new(PipePool::new(2, 4096)),
            matcher: None,
        });

        let ingress = listener().await;
        let mut client = TcpStream::connect(ingress.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = ingress.accept().await.unwrap();
        let forward_task =
            tokio::spawn(async move { module.forward(accepted, &CancellationToken::new()).await });

        let payload = vec![7u8; 16 * 1024];
        let started = Instant::now();
        client.write_all(&payload).await.unwrap();
        let mut received = vec![0u8; payload.len()];
        client.read_exact(&mut received).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(received, payload);
        assert!(
            elapsed >= Duration::from_millis(80),
            "download was not paced: {elapsed:?}"
        );
        client.shutdown().await.unwrap();
        forward_task.await.unwrap().unwrap();
        echo_task.await.unwrap();

        assert_eq!(metrics.raw_in.load(), payload.len() as u64);
        assert_eq!(metrics.raw_out.load(), payload.len() as u64);
        let both = 2 * payload.len() as u64;
        assert_eq!(metrics.wire_totals(), (both, both));
        assert_eq!(metrics.total_conns.load(), 1);
        assert_eq!(metrics.active_conns.load(), 0);
        let outcomes = outcomes.lock().unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].0, rule_id);
        assert_eq!(outcomes[0].1, format!("{FIXTURE}:{echo_port}"));
        assert!(outcomes[0].2);
        assert!(outcomes[0].3.is_some());
    })
    .await
    .unwrap();
}

/// P0-02: late peek combined with an idle timeout must hand the remaining
/// idle budget to the splice instead of forcing buffered relay for the
/// whole connection.
#[tokio::test]
async fn late_peek_with_idle_timeout_still_uses_splice() {
    timeout(Duration::from_secs(10), async {
        let (mut client, ingress_socket) = socket_pair().await;
        let (mut upstream, relay_upstream) = socket_pair().await;
        let rule_id = Uuid::from_u128(9);
        let mut config = TcpConfig {
            idle_timeout: Some(Duration::from_secs(5)),
            ..TcpConfig::default()
        };
        config.peek.block_plain_http = true;
        let pool = Arc::new(PipePool::new(2, 4096));
        let module = TcpModule {
            config: TcpConfig { rule_id, ..config },
            interceptor: Arc::new(GuardModule::default()),
            selector: Arc::new(RouteDecision {
                rule_id,
                hops: Vec::new(),
                target: Some(TargetEndpoint {
                    host: Ipv4Addr::LOCALHOST.to_string(),
                    port: 1,
                    weight: 1,
                    dns_policy: DnsPolicy::System,
                    allow_private_lan: true,
                }),
                pro_extensions: HashMap::new(),
            }),
            dns: Arc::new(DnsResolver::new().unwrap()),
            transports: Arc::new(TransportRegistry::new()),
            pipes: pool.clone(),
            matcher: None,
        };
        let relay = tokio::spawn(async move {
            module
                .relay_direct(ingress_socket, relay_upstream, bytes::Bytes::new())
                .await
        });
        client.write_all(b"GEAR later").await.unwrap();
        let mut head = [0u8; 10];
        upstream.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"GEAR later");
        upstream.write_all(b"reply").await.unwrap();
        upstream.shutdown().await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"reply");
        client.shutdown().await.unwrap();
        let stats = relay.await.unwrap().unwrap();
        assert_eq!(stats.a_to_b, 10);
        assert_eq!(stats.b_to_a, 5);
        assert!(
            !stats.fallback_used,
            "late-peek + idle_timeout bypassed splice"
        );
        assert!(pool.total_created() > 0);
        assert_eq!(pool.in_use(), 0);
    })
    .await
    .unwrap();
}

fn late_peek_module(dest_port: u16, guard: Arc<GuardModule>, peek_timeout: Duration) -> TcpModule {
    let rule_id = Uuid::from_u128(77);
    TcpModule {
        config: TcpConfig {
            rule_id,
            peek: relvo_core::peek::PeekPolicy {
                block_bt: true,
                ..Default::default()
            },
            peek_first_chunk_timeout: peek_timeout,
            ..TcpConfig::default()
        },
        interceptor: guard,
        selector: Arc::new(RouteDecision {
            rule_id,
            hops: Vec::new(),
            target: Some(TargetEndpoint {
                host: "198.18.0.1".into(),
                port: dest_port,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: true,
            }),
            pro_extensions: HashMap::new(),
        }),
        dns: Arc::new(DnsResolver::new().unwrap()),
        transports: Arc::new(TransportRegistry::new()),
        pipes: Arc::new(PipePool::new(2, 0)),
        matcher: None,
    }
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = listener().await;
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

#[tokio::test]
async fn late_peek_times_out_without_idle_timeout() {
    timeout(Duration::from_secs(10), async {
        let module = Arc::new(late_peek_module(
            9,
            Arc::new(GuardModule::default()),
            Duration::from_millis(250),
        ));
        // Silent client + silent upstream, no idle timeout configured:
        // the relay must fail with TimedOut at the peek deadline instead
        // of waiting forever.
        let (client, ingress) = tcp_pair().await;
        let (_dest, upstream) = tcp_pair().await;
        let started = Instant::now();
        let result = module
            .relay_direct(ingress, upstream, bytes::Bytes::new())
            .await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(
            matches!(&result, Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "expected peek TimedOut, got {result:?}"
        );
        drop(client);
        // A prompt first chunk still relays both ways.
        let (mut client, ingress) = tcp_pair().await;
        let (mut dest, upstream) = tcp_pair().await;
        let relay = tokio::spawn(async move {
            module
                .relay_direct(ingress, upstream, bytes::Bytes::new())
                .await
        });
        client.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        dest.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        dest.write_all(b"world").await.unwrap();
        dest.shutdown().await.unwrap();
        let mut back = [0u8; 5];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"world");
        client.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the isolated w4-tcp loopback namespace (198.18.0.1 DNAT)"]
async fn late_peek_timeout_releases_guard_permit() {
    require_namespace();
    timeout(WAIT, async {
        let dest_listener = listener().await;
        let dest_port = dest_listener.local_addr().unwrap().port();
        let guard = Arc::new(GuardModule::with_config(
            relvo_core::guard::SourceIpPolicy::default(),
            relvo_core::guard::GuardConfig {
                max_concurrent: std::num::NonZeroU32::new(1),
                max_concurrent_per_ip: None,
            },
        ));
        let module = Arc::new(late_peek_module(
            dest_port,
            guard.clone(),
            Duration::from_millis(250),
        ));
        let ingress = listener().await;
        let ingress_addr = ingress.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server = tokio::spawn(module.run(ingress, cancel.clone()));
        // Silent first client: closed at the peek deadline, permit freed.
        let mut silent = TcpStream::connect(ingress_addr).await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(5), silent.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        timeout(Duration::from_secs(5), async {
            while guard.active_connections() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // Drain the phase-1 dial: it sits in dest's accept backlog
        // already closed by the peek timeout; phase 2 must accept
        // its own fresh dial, not this stale socket.
        let (mut stale_dest, _) = dest_listener.accept().await.unwrap();
        let mut sink = [0u8; 1];
        let _ = stale_dest.read(&mut sink).await;
        // Second client (the freed single permit) relays promptly.
        let mut client = TcpStream::connect(ingress_addr).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let (mut dest, _) = dest_listener.accept().await.unwrap();
        let mut got = [0u8; 5];
        dest.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        dest.write_all(b"world").await.unwrap();
        let mut back = [0u8; 5];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"world");
        cancel.cancel();
        let _ = server.await;
    })
    .await
    .unwrap();
}

struct FixedMatcher(Uuid);

impl RouteMatcher for FixedMatcher {
    fn match_route(&self, _ctx: &ConnectionContext) -> Option<Uuid> {
        Some(self.0)
    }
}

fn matcher_module(rule_id: Uuid, host: String, echo_port: u16, matcher: Option<Uuid>) -> TcpModule {
    TcpModule {
        config: TcpConfig {
            rule_id,
            ..TcpConfig::default()
        },
        interceptor: Arc::new(GuardModule::default()),
        selector: Arc::new(RouteDecision {
            rule_id,
            hops: Vec::new(),
            target: Some(TargetEndpoint {
                host,
                port: echo_port,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: true,
            }),
            pro_extensions: HashMap::new(),
        }),
        dns: Arc::new(DnsResolver::new().unwrap()),
        transports: Arc::new(TransportRegistry::new()),
        pipes: Arc::new(PipePool::new(2, 4096)),
        matcher: matcher.map(|id| Arc::new(FixedMatcher(id)) as Arc<dyn RouteMatcher>),
    }
}

#[tokio::test]
async fn matcher_confirms_current_rule() {
    // Host LAN-IP target is unreachable inside the loopback-only
    // netns fixture; this relay-success case is covered by the
    // host workspace run (netns suites exercise the drop case).
    if std::env::var_os("RELVO_TEST_NETNS").is_some() {
        return;
    }
    timeout(Duration::from_secs(10), async {
        let echo = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        probe.connect("8.8.8.8:80").unwrap();
        let lan_host = probe.local_addr().unwrap().ip().to_string();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
        });
        let rule_id = Uuid::from_u128(21);
        let mut module = matcher_module(rule_id, lan_host, echo_port, Some(rule_id));
        module.matcher = Some(Arc::new(FixedMatcher(rule_id)));
        let module = Arc::new(module);
        let ingress = listener().await;
        let mut client = TcpStream::connect(ingress.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = ingress.accept().await.unwrap();
        let forward_task =
            tokio::spawn(async move { module.forward(accepted, &CancellationToken::new()).await });
        client.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        client.shutdown().await.unwrap();
        forward_task.await.unwrap().unwrap();
        echo_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn matcher_rejecting_other_rule_drops_connection() {
    timeout(Duration::from_secs(10), async {
        let echo = listener().await;
        let echo_port = echo.local_addr().unwrap().port();
        let rule_id = Uuid::from_u128(22);
        let module = Arc::new(matcher_module(
            rule_id,
            "127.0.0.1".to_owned(),
            echo_port,
            Some(Uuid::from_u128(23)),
        ));
        let ingress = listener().await;
        let mut client = TcpStream::connect(ingress.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = ingress.accept().await.unwrap();
        let forward_task =
            tokio::spawn(async move { module.forward(accepted, &CancellationToken::new()).await });
        let result = forward_task.await.unwrap();
        assert!(
            matches!(result, Err(CoreError::PolicyDenied(ref r)) if r.contains("matcher")),
            "{result:?}"
        );
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, Vec::<u8>::new());
        assert!(
            timeout(Duration::from_millis(50), echo.accept())
                .await
                .is_err(),
            "rejected connection must not dial upstream"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the w4-tcp loopback namespace"]
async fn live_splice_preserves_partial_counts_and_gauge_after_timeout_or_cancel() {
    require_namespace();
    timeout(WAIT, async {
        for cancel_flow in [false, true] {
            let upstream = listener().await;
            let port = upstream.local_addr().unwrap().port();
            let metrics = Arc::new(RuleMetrics::default());
            let mut module = direct(port);
            module.config.metrics = Some(metrics.clone());
            module.config.idle_timeout = Some(Duration::from_millis(500));
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            module.selector = Arc::new(RecordingSelector {
                route: RouteDecision {
                    rule_id: module.config.rule_id,
                    hops: Vec::new(),
                    target: Some(TargetEndpoint {
                        host: FIXTURE.to_string(),
                        port,
                        weight: 1,
                        dns_policy: DnsPolicy::System,
                        allow_private_lan: true,
                    }),
                    pro_extensions: HashMap::new(),
                },
                outcomes: outcomes.clone(),
            });
            let (mut client, inbound) = socket_pair().await;
            let cancel = CancellationToken::new();
            let token = cancel.clone();
            let pipes = module.pipes.clone();
            let task = tokio::spawn(async move { module.forward(inbound, &token).await });
            let (mut target, _) = upstream.accept().await.unwrap();
            client.write_all(b"inbound").await.unwrap();
            let mut received = [0; 7];
            target.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"inbound");
            let during = metrics.drain_delta();
            assert_eq!((during.raw_in, during.raw_out), (7, 0));
            assert_eq!((during.wire_rx, during.wire_tx), (7, 7));
            assert_eq!((during.active_conns, during.total_conns), (1, 1));
            target.write_all(b"reply").await.unwrap();
            let mut reply = [0; 5];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"reply");
            if cancel_flow {
                cancel.cancel();
                task.await.unwrap().unwrap();
            } else {
                assert!(matches!(task.await.unwrap(),
                    Err(CoreError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut));
            }
            assert!(pipes.total_created() > 0);
            assert_eq!(pipes.in_use(), 0);
            let last = metrics.drain_delta();
            assert_eq!((last.raw_in, last.raw_out), (0, 5));
            assert_eq!((last.wire_rx, last.wire_tx), (5, 5));
            assert_eq!((last.active_conns, last.total_conns), (0, 1));
            let reports = outcomes.lock().unwrap();
            assert_eq!(reports.len(), 1);
            assert!(!reports[0].2);
        }
    })
    .await
    .unwrap();
}
