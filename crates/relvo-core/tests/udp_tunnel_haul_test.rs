//! Real mTLS endpoints with explicitly held handshakes. Small receive buffers
//! make the difference between kernel and application queues observable.
use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use relvo_core::dns::DnsResolver;
use relvo_core::engine::{Rule, RuleManager, Runtime};
use relvo_core::guard::GuardModule;
use relvo_core::metrics::RuleMetrics;
use relvo_core::tcp::{TcpConfig, pacing::RateBuckets};
use relvo_core::{ListenerConfig, ResolvedHop, TargetEndpoint};
use relvo_crypto::ca::{MtlsPeerPolicy, RootCa};
use relvo_crypto::crl::{CrlSnapshot, CrlVerifier};
use relvo_crypto::ed25519::generate_keypair;
use relvo_proto::v1::{CutoffMode, DnsPolicy, PortMapMode, Protocol};
use relvo_sys_io::PipePool;
use relvo_transport::frame::{
    FrameCmd, read_header, read_udp_dgram,
    udp_mux::{self, Op},
    write_udp_dgram,
};
use relvo_transport::registry::TransportRegistry;
use relvo_transport::tls::TlsTransportModule;
use relvo_transport::wss::WssTransportModule;
use relvo_transport::{BoxedSessionAcceptor, BoxedStream, TunnelSession};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

const RULE: Uuid = Uuid::from_u128(42);
const LOCAL: Uuid = Uuid::from_u128(1);
const REMOTE: Uuid = Uuid::from_u128(2);
const NAME: &str = "example.test";
const BIND: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(8);

struct Fixture {
    manager: RuleManager,
    endpoint: BoxedSessionAcceptor,
    ingress: SocketAddr,
    metrics: Arc<RuleMetrics>,
    guard: Arc<GuardModule>,
}

fn registries() -> (TransportRegistry, TransportRegistry) {
    let now = SystemTime::now().into();
    let root = RootCa::generate("Test CA", now).unwrap();
    let panel = generate_keypair().unwrap();
    let crl = Arc::new(CrlVerifier::new(panel.verifying_key()));
    crl.update(&CrlSnapshot::sign(&panel, 1, now.timestamp(), &[]).unwrap())
        .unwrap();
    let policy = MtlsPeerPolicy::new(crl);
    let registry = |node: Uuid| {
        let cert = root
            .issue_node(node.into_bytes(), &[NAME], &[], now)
            .unwrap();
        let tls = TlsTransportModule::new(&policy, &root.certificate_pem(), &cert).unwrap();
        let wss = WssTransportModule::new(tls.clone(), "/").unwrap();
        let mut registry = TransportRegistry::new();
        registry.register_private(tls, wss);
        registry
    };
    (registry(LOCAL), registry(REMOTE))
}

impl Fixture {
    async fn new(mux: bool, capacity: usize) -> Self {
        Self::with_tcp(mux, capacity, TcpConfig::default()).await
    }

    async fn with_tcp(mux: bool, capacity: usize, tcp: TcpConfig) -> Self {
        Self::configured(mux, capacity, tcp, None).await
    }

    async fn configured(
        mux: bool,
        capacity: usize,
        tcp: TcpConfig,
        udp_idle_override: Option<Duration>,
    ) -> Self {
        let (local, remote) = registries();
        let endpoint = remote
            .listen(&ListenerConfig {
                scheme: "tls".into(),
                listen_addr: BIND.parse().unwrap(),
                tls_server_name: Some(NAME.into()),
                pro_extensions: HashMap::new(),
            })
            .await
            .unwrap();
        let hop = ResolvedHop {
            hop_index: 0,
            node_id: REMOTE,
            scheme: "tls".into(),
            endpoint: endpoint.local_addr().unwrap().to_string(),
            via_endpoint: None,
            server_name: Some(NAME.into()),
            pinned_spki_sha256: None,
            tunnel_credential: None,
            grant: None,
            pro_extensions: HashMap::new(),
        };
        let mut manager = RuleManager::new_with_socket_buffer(
            Runtime {
                local_node: LOCAL,
                routes: HashMap::from([(RULE, vec![hop])]),
                transports: Arc::new(local),
                dns: Arc::new(DnsResolver::new().unwrap()),
                pipes: Arc::new(PipePool::new(1, 4096)),
                udp_workers: NonZeroUsize::MIN,
                udp_capacity: NonZeroUsize::new(capacity).unwrap(),
                udp_idle_secs: NonZeroU64::new(30).unwrap(),
            },
            Some(16 * 1024),
        );
        if mux {
            manager.set_verified_udp_mux_rules([RULE]);
        }
        let ingress = UdpSocket::bind(BIND).await.unwrap().local_addr().unwrap();
        let mut fixture = Self {
            manager,
            endpoint,
            ingress,
            metrics: Arc::default(),
            guard: Arc::default(),
        };
        fixture.publish(1, tcp, udp_idle_override).await;
        fixture
    }

    async fn publish(&mut self, version: u64, tcp: TcpConfig, udp_idle_override: Option<Duration>) {
        let rule = Rule {
            version,
            listen_ip: self.ingress.ip(),
            ports: self.ingress.port()..=self.ingress.port(),
            mapping: PortMapMode::PortToPort,
            protocol: Protocol::Udp,
            cutoff: CutoffMode::KeepExisting,
            hops: vec![REMOTE],
            target: TargetEndpoint {
                host: format!("v{version}.invalid"),
                port: 443,
                weight: 1,
                dns_policy: DnsPolicy::System,
                allow_private_lan: false,
            },
            guard: self.guard.clone(),
            tcp: TcpConfig {
                rule_id: RULE,
                metrics: Some(self.metrics.clone()),
                ..tcp
            },
            udp_proxy: relvo_core::udp::UdpProxyConfig::default(),
            udp_idle_override,
        };
        self.manager.apply(&[Arc::new(rule)]).await.unwrap();
    }

    async fn client(&self) -> UdpSocket {
        let socket = UdpSocket::bind(BIND).await.unwrap();
        socket.connect(self.ingress).await.unwrap();
        socket
    }

    async fn shutdown(self) {
        self.manager.shutdown().await;
        assert_eq!(self.metrics.active_udp_sessions.load(), 0);
        assert_eq!(self.guard.active_connections(), 0);
    }
}

async fn open(session: &Arc<dyn TunnelSession>, cmd: FrameCmd, version: u64) -> BoxedStream {
    let mut stream = session.open_stream().await.unwrap();
    assert_eq!(session.peer_node_id(), Some(LOCAL));
    let header = read_header(&mut stream).await.unwrap();
    assert_eq!(header.cmd, cmd);
    assert_eq!(header.target, format!("v{version}.invalid:443"));
    stream
}

async fn exchange(client: &UdpSocket, stream: &mut BoxedStream, expected: &[u8]) {
    let mut data = Vec::new();
    assert_eq!(
        read_udp_dgram(stream, &mut data).await.unwrap(),
        Some(expected.len())
    );
    assert_eq!(data, expected);
    write_udp_dgram(stream, &data).await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 1200];
    let n = client.recv(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], expected);
}

#[tokio::test]
async fn stalled_stream_handshake_does_not_block_other_clients_or_reorder_initial_burst() {
    timeout(WAIT, async {
        let f = Fixture::new(false, 2).await;
        let hot = f.client().await;
        hot.send(b"warm").await.unwrap();
        let warm = f.endpoint.accept_session().await.unwrap();
        let mut leg = open(&warm, FrameCmd::UdpStream, 1).await;
        exchange(&hot, &mut leg, b"warm").await;

        let cold = f.client().await;
        cold.send(&[0; 1024]).await.unwrap();
        while f.guard.active_connections() != 2 {
            tokio::task::yield_now().await;
        }
        for index in 1..24 {
            cold.send(&[index; 1024]).await.unwrap();
            tokio::task::yield_now().await;
        }
        hot.send(b"live").await.unwrap();
        timeout(Duration::from_secs(1), exchange(&hot, &mut leg, b"live"))
            .await
            .expect("active stream stalled behind another client's TLS handshake");
        assert_eq!(f.metrics.total_conns.load(), 1);
        let stalled = f.endpoint.accept_session().await.unwrap();
        let mut fresh = open(&stalled, FrameCmd::UdpStream, 1).await;
        for index in 0..24 {
            exchange(&cold, &mut fresh, &[index; 1024]).await;
        }
        assert_eq!(f.metrics.total_conns.load(), 2);
        assert_eq!(f.metrics.raw_in.load(), 8 + 24 * 1024);
        assert_eq!(f.metrics.raw_out.load(), 8 + 24 * 1024);
        leg.shutdown().await.unwrap();
        fresh.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mux_buffers_until_ready_and_serves_admitted_clients_round_robin() {
    timeout(WAIT, async {
        let f = Fixture::new(true, 2).await;
        let clients = [f.client().await, f.client().await];
        clients[0].send(&[0; 1024]).await.unwrap();
        let session = f.endpoint.accept_session().await.unwrap();
        let mut stream = open(&session, FrameCmd::UdpMux, 1).await;
        for index in 1..64 {
            clients[0].send(&[index; 1024]).await.unwrap();
            sleep(Duration::from_millis(1)).await;
        }
        clients[1].send(b"probe").await.unwrap();
        let mut head = [0; 1];
        assert!(
            timeout(Duration::from_millis(40), stream.read(&mut head))
                .await
                .is_err()
        );
        assert_eq!(f.metrics.raw_in.load(), 0);
        udp_mux::ready(&mut stream).await.unwrap();
        let mut received = [0usize; 2];
        let mut response = [0u8; 1200];
        while let Ok(Ok(Some(packet))) =
            timeout(Duration::from_millis(500), udp_mux::read(&mut stream)).await
        {
            let id = usize::try_from(packet.id - 1).unwrap();
            let op = if received[id] == 0 {
                Op::Open
            } else {
                Op::Data
            };
            assert_eq!(packet.op, op);
            if id == 0 {
                assert_eq!(
                    packet.payload,
                    vec![u8::try_from(received[id]).unwrap(); 1024]
                );
            } else {
                assert_eq!(packet.payload, b"probe");
                assert_eq!(
                    received[0], 1,
                    "queued probe waited behind a single source burst"
                );
            }
            udp_mux::write(&mut stream, Op::Reply, packet.id, &packet.payload)
                .await
                .unwrap();
            let n = clients[id].recv(&mut response).await.unwrap();
            assert_eq!(response[..n], packet.payload);
            received[id] += 1;
            if received == [64, 1] {
                break;
            }
        }
        assert_eq!(received, [64, 1], "datagrams returned after delayed READY");
        assert_eq!(f.metrics.raw_in.load(), 64 * 1024 + 5);
        assert_eq!(f.metrics.raw_out.load(), 64 * 1024 + 5);
        stream.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn replacing_mux_during_ready_releases_peers_without_replaying_queued_packets() {
    timeout(WAIT, async {
        let mut f = Fixture::new(true, 2).await;
        let first = f.client().await;
        first.send(b"first").await.unwrap();
        let old = f.endpoint.accept_session().await.unwrap();
        let mut pending = open(&old, FrameCmd::UdpMux, 1).await;
        let second = f.client().await;
        second.send(b"second").await.unwrap();
        while f.metrics.active_udp_sessions.load() != 2 {
            tokio::task::yield_now().await;
        }
        f.publish(2, TcpConfig::default(), None).await;
        while f.metrics.active_udp_sessions.load() != 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(f.metrics.raw_in.load(), 0);
        assert_eq!(f.metrics.total_conns.load(), 0);
        let mut head = [0; 1];
        assert!(!matches!(pending.read(&mut head).await, Ok(1)));
        second.send(b"fresh").await.unwrap();
        let new = f.endpoint.accept_session().await.unwrap();
        let mut stream = open(&new, FrameCmd::UdpMux, 2).await;
        udp_mux::ready(&mut stream).await.unwrap();
        let packet = udp_mux::read(&mut stream).await.unwrap().unwrap();
        assert_eq!(packet.op, Op::Open);
        assert_eq!(packet.id, 1);
        assert_eq!(packet.payload, b"fresh");
        assert_eq!(f.metrics.raw_in.load(), 5);
        stream.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mux_delayed_ready_keeps_each_open_and_expires_only_stale_data() {
    timeout(WAIT, async {
        let f = Fixture::new(true, 3).await;
        let first = f.client().await;
        let second = f.client().await;
        let third = f.client().await;
        first.send(b"initial").await.unwrap();
        let session = f.endpoint.accept_session().await.unwrap();
        let mut stream = open(&session, FrameCmd::UdpMux, 1).await;
        first.send(b"stale").await.unwrap();
        second.send(b"other").await.unwrap();
        while f.metrics.active_udp_sessions.load() != 2 {
            tokio::task::yield_now().await;
        }
        sleep(Duration::from_millis(2100)).await;
        first.send(b"fresh").await.unwrap();
        first.send(b"tail").await.unwrap();
        // Admission of the third peer confirms the listener drained both
        // fresh packets before READY, even with a small receive buffer.
        third.send(b"last").await.unwrap();
        while f.metrics.active_udp_sessions.load() != 3 {
            tokio::task::yield_now().await;
        }
        assert_eq!(f.metrics.raw_in.load(), 0);
        udp_mux::ready(&mut stream).await.unwrap();
        for (op, id, expected) in [
            (Op::Open, 1, b"initial".as_slice()),
            (Op::Open, 2, b"other"),
            (Op::Open, 3, b"last"),
            (Op::Data, 1, b"fresh"),
            (Op::Data, 1, b"tail"),
        ] {
            let packet = udp_mux::read(&mut stream).await.unwrap().unwrap();
            assert_eq!((packet.op, packet.id), (op, id));
            assert_eq!(packet.payload, expected);
        }
        assert_eq!(f.metrics.total_conns.load(), 3);
        assert_eq!(f.metrics.raw_in.load(), 7 + 5 + 4 + 5 + 4);
        stream.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mux_bursts_recheck_both_live_buckets_without_changing_the_association() {
    timeout(WAIT, async {
        // Exhaust credit before the unlimited interval. Reintroducing a
        // limit on this same stream must hold all eight buffered packets.
        let rates = Arc::new(RateBuckets::new(1, 1, 0));
        for bucket in [&rates.upload, &rates.download] {
            bucket.acquire(bucket.burst_bytes()).await;
            bucket.set_rate_bps(0);
        }
        let tcp = TcpConfig {
            rate_buckets: Some(rates.clone()),
            ..TcpConfig::default()
        };
        let f = Fixture::with_tcp(true, 1, tcp).await;
        let client = f.client().await;
        client.send(b"open").await.unwrap();
        let session = f.endpoint.accept_session().await.unwrap();
        let mut stream = open(&session, FrameCmd::UdpMux, 1).await;
        udp_mux::ready(&mut stream).await.unwrap();
        let open = udp_mux::read(&mut stream).await.unwrap().unwrap();
        assert_eq!((open.op, open.id), (Op::Open, 1));
        let mut buf = [0; 128];
        for round in [0, 1, 2] {
            if round == 1 {
                rates.upload.set_rate_bps(1);
                rates.download.set_rate_bps(1);
            }
            let mut bytes = Vec::new();
            for index in 0..8 {
                client.send(&[round * 8 + index; 64]).await.unwrap();
                udp_mux::append(&mut bytes, Op::Reply, 1, &[round * 8 + index; 96]).unwrap();
            }
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
            let wait = Duration::from_millis(100);
            if round == 1 {
                assert!(timeout(wait, stream.read(&mut buf)).await.is_err());
                assert_eq!(f.metrics.raw_in.load(), 4 + 8 * 64);
                rates.upload.set_rate_bps(0);
            }
            for index in 0..8 {
                let frame = udp_mux::read(&mut stream).await.unwrap().unwrap();
                assert_eq!((frame.op, frame.id), (Op::Data, 1));
                assert_eq!(frame.payload, [round * 8 + index; 64]);
            }
            if round == 1 {
                assert!(timeout(wait, client.recv(&mut buf)).await.is_err());
                assert_eq!(f.metrics.raw_out.load(), 8 * 96);
                rates.download.set_rate_bps(0);
            }
            for index in 0..8 {
                let n = client.recv(&mut buf).await.unwrap();
                assert_eq!(buf[..n], [round * 8 + index; 96]);
            }
        }
        assert_eq!(f.metrics.total_conns.load(), 1);
        assert_eq!(f.metrics.raw_in.load(), 4 + 24 * 64);
        assert_eq!(f.metrics.raw_out.load(), 24 * 96);
        stream.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mux_open_pacing_is_bounded_for_clients_admitted_before_and_after_ready() {
    timeout(WAIT, async {
        let rates = Arc::new(RateBuckets::new(1, 0, 0));
        let tcp = TcpConfig {
            rate_buckets: Some(rates.clone()),
            ..TcpConfig::default()
        };
        let f = Fixture::with_tcp(true, 3, tcp).await;
        let first = f.client().await;
        let blocked = f.client().await;
        let late = f.client().await;
        first.send(b"x").await.unwrap();
        let session = f.endpoint.accept_session().await.unwrap();
        let mut stream = open(&session, FrameCmd::UdpMux, 1).await;
        blocked.send(b"blocked before READY").await.unwrap();
        while f.metrics.active_udp_sessions.load() != 2 {
            tokio::task::yield_now().await;
        }
        // Leave just enough for the first OPEN to confirm READY.
        rates.upload.acquire(rates.upload.burst_bytes() - 1).await;
        udp_mux::ready(&mut stream).await.unwrap();
        let packet = udp_mux::read(&mut stream).await.unwrap().unwrap();
        assert_eq!((packet.op, packet.id), (Op::Open, 1));
        late.send(b"blocked after READY").await.unwrap();
        while f.metrics.active_udp_sessions.load() != 3 {
            tokio::task::yield_now().await;
        }
        timeout(Duration::from_secs(4), async {
            while f.metrics.active_udp_sessions.load() != 1 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("queued OPENs retained the longer handshake deadline after READY");
        assert_eq!(f.metrics.raw_in.load(), 1);
        assert_eq!(f.metrics.total_conns.load(), 1);
        stream.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_first_mux_packet_never_promotes_queued_payload_to_open() {
    timeout(WAIT, async {
        let f =
            Fixture::configured(true, 1, TcpConfig::default(), Some(Duration::from_secs(1))).await;
        let client = f.client().await;
        client.send(b"initial").await.unwrap();
        let session = f.endpoint.accept_session().await.unwrap();
        let mut stream = open(&session, FrameCmd::UdpMux, 1).await;
        // Queue a still-fresh tail before the initial packet hits idle.
        sleep(Duration::from_millis(500)).await;
        client.send(b"later").await.unwrap();
        sleep(Duration::from_millis(600)).await;
        udp_mux::ready(&mut stream).await.unwrap();
        while f.metrics.active_udp_sessions.load() != 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(f.metrics.raw_in.load(), 0);
        client.send(b"new").await.unwrap();
        let packet = udp_mux::read(&mut stream).await.unwrap().unwrap();
        assert_eq!((packet.op, packet.id), (Op::Open, 2));
        assert_eq!(packet.payload, b"new");
        stream.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stream_pending_dial_respects_capacity_and_shutdown_releases_permits() {
    timeout(WAIT, async {
        let f = Fixture::new(false, 1).await;
        let first = f.client().await;
        first.send(b"one").await.unwrap();
        while f.guard.active_connections() != 1 {
            tokio::task::yield_now().await;
        }
        let second = f.client().await;
        second.send(b"two").await.unwrap();
        sleep(Duration::from_millis(50)).await;
        assert_eq!(f.guard.active_connections(), 1);
        assert_eq!(f.metrics.active_udp_sessions.load(), 0);
        timeout(Duration::from_millis(500), f.shutdown())
            .await
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stream_keeps_initial_packet_across_a_long_handshake_but_expires_stale_tail() {
    timeout(WAIT, async {
        let f = Fixture::new(false, 1).await;
        let client = f.client().await;
        client.send(b"initial").await.unwrap();
        while f.guard.active_connections() != 1 {
            tokio::task::yield_now().await;
        }
        client.send(b"stale").await.unwrap();
        sleep(Duration::from_millis(2100)).await;
        assert_eq!(f.guard.active_connections(), 1);
        assert_eq!(f.metrics.raw_in.load(), 0);
        client.send(b"fresh").await.unwrap();
        let session = f.endpoint.accept_session().await.unwrap();
        let mut leg = open(&session, FrameCmd::UdpStream, 1).await;
        exchange(&client, &mut leg, b"initial").await;
        exchange(&client, &mut leg, b"fresh").await;
        assert_eq!(f.metrics.total_conns.load(), 1);
        assert_eq!(f.metrics.raw_in.load(), 12);
        assert_eq!(f.metrics.raw_out.load(), 12);
        leg.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn established_streams_from_one_nat_do_not_use_up_pending_dial_slots() {
    timeout(Duration::from_secs(20), async {
        let f = Fixture::new(false, 80).await;
        let mut peers = Vec::new();
        for id in 0..72u8 {
            let client = f.client().await;
            client.send(&[id]).await.unwrap();
            let session = f.endpoint.accept_session().await.unwrap();
            let mut leg = open(&session, FrameCmd::UdpStream, 1).await;
            exchange(&client, &mut leg, &[id]).await;
            peers.push((client, session, leg));
        }
        assert_eq!(f.metrics.active_udp_sessions.load(), 72);
        assert_eq!(f.guard.active_connections(), 72);
        for (client, _session, leg) in &mut peers {
            client.send(b"again").await.unwrap();
            exchange(client, leg, b"again").await;
            leg.shutdown().await.unwrap();
        }
        assert_eq!(f.metrics.total_conns.load(), 72);
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mux_accepts_packet_400_while_ready_open_is_paced() {
    timeout(WAIT, async {
        let rates = Arc::new(RateBuckets::new(1, 0, 0));
        let tcp = TcpConfig {
            rate_buckets: Some(rates.clone()),
            ..TcpConfig::default()
        };
        let f = Fixture::with_tcp(true, 2, tcp).await;
        let client = f.client().await;
        let other = f.client().await;
        let mut payload = [0; 1200];
        client.send(&payload).await.unwrap();
        let session = f.endpoint.accept_session().await.unwrap();
        let mut stream = open(&session, FrameCmd::UdpMux, 1).await;
        for index in 1u16..399 {
            payload[..2].copy_from_slice(&index.to_be_bytes());
            client.send(&payload).await.unwrap();
            if index.is_multiple_of(4) {
                sleep(Duration::from_millis(1)).await;
            }
        }
        // Leave half an OPEN in the bucket. A half-packet debit succeeds
        // immediately until the larger OPEN is waiting at the head.
        rates.upload.acquire(rates.upload.burst_bytes() - 600).await;
        udp_mux::ready(&mut stream).await.unwrap();
        while timeout(Duration::from_millis(10), rates.upload.acquire(600))
            .await
            .is_ok()
        {
            rates.upload.refund(600);
            tokio::task::yield_now().await;
        }
        payload[..2].copy_from_slice(&399u16.to_be_bytes());
        client.send(&payload).await.unwrap();
        // Admission of a second peer confirms ingress drained packet 400.
        other.send(b"probe").await.unwrap();
        while f.metrics.active_udp_sessions.load() != 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(f.metrics.raw_in.load(), 0);
        rates.upload.set_rate_bps(0);
        for index in 0u16..400 {
            if index == 2 {
                let probe = udp_mux::read(&mut stream).await.unwrap().unwrap();
                assert_eq!((probe.op, probe.id), (Op::Open, 2));
                assert_eq!(probe.payload, b"probe");
            }
            let packet = udp_mux::read(&mut stream).await.unwrap().unwrap();
            let op = if index == 0 { Op::Open } else { Op::Data };
            assert_eq!((packet.op, packet.id), (op, 1));
            payload[..2].copy_from_slice(&index.to_be_bytes());
            assert_eq!(packet.payload, payload);
        }
        assert_eq!(f.metrics.raw_in.load(), 400 * 1200 + 5);
        stream.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn lone_mux_client_borrows_until_another_client_arrives_before_ready() {
    timeout(WAIT, async {
        let f = Fixture::new(true, 2).await;
        let client = f.client().await;
        let other = f.client().await;
        let mut payload = [0u8; 1200];
        client.send(&payload).await.unwrap();
        let session = f.endpoint.accept_session().await.unwrap();
        let mut stream = open(&session, FrameCmd::UdpMux, 1).await;
        for index in 1u16..434 {
            if index == 217 {
                other.send(b"probe").await.unwrap();
                while f.guard.active_connections() != 2 {
                    tokio::task::yield_now().await;
                }
            }
            payload[..2].copy_from_slice(&index.to_be_bytes());
            client.send(&payload).await.unwrap();
            if index.is_multiple_of(4) {
                sleep(Duration::from_millis(1)).await;
            }
        }
        // OPEN plus 217 packets after the probe fill ordinary capacity.
        // The 216 borrowed packets leave room for two more, now off limits.
        client.send(&[255; 1200]).await.unwrap();
        sleep(Duration::from_millis(20)).await;
        udp_mux::ready(&mut stream).await.unwrap();
        for index in 0u16..434 {
            if index == 1 {
                let probe = udp_mux::read(&mut stream).await.unwrap().unwrap();
                assert_eq!((probe.op, probe.id), (Op::Open, 2));
                assert_eq!(probe.payload, b"probe");
            }
            let packet = udp_mux::read(&mut stream).await.unwrap().unwrap();
            let op = if index == 0 { Op::Open } else { Op::Data };
            assert_eq!((packet.op, packet.id), (op, 1));
            payload[..2].copy_from_slice(&index.to_be_bytes());
            assert_eq!(packet.payload, payload);
        }
        client.send(b"tail").await.unwrap();
        let tail = udp_mux::read(&mut stream).await.unwrap().unwrap();
        assert_eq!((tail.op, tail.id), (Op::Data, 1));
        assert_eq!(tail.payload, b"tail");
        assert_eq!(f.metrics.raw_in.load(), 434 * 1200 + 5 + 4);
        stream.shutdown().await.unwrap();
        f.shutdown().await;
    })
    .await
    .unwrap();
}
