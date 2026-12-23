//! Production snapshot-to-telemetry path over a loopback framed UDP leg.
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::{LOCAL, NODE_X, RuntimeConfig, panel, test_runtime_with_registry};
use relvo_crypto::{
    ca::{MtlsPeerPolicy, RootCa},
    crl::{CrlSnapshot, CrlVerifier},
};
use relvo_proto::v1::control_envelope::Payload;
use relvo_proto::v1::{HopSpec, PortMapMode, Protocol, RuleSpec, SyncState, TargetSpec};
use relvo_proto::{
    SIGNED_TUNNEL_ROLE_CAPABILITY, SIGNED_UDP_MUX_CAPABILITY,
    v1::{TunnelAssignment, TunnelRole},
};
use relvo_transport::frame::{FrameCmd, read_header, udp_mux};
use relvo_transport::{
    ListenerConfig, registry::TransportRegistry, tls::TlsTransportModule, wss::WssTransportModule,
};
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use uuid::Uuid;

use super::{
    RULE_A, RULE_B, full_with_epoch, minimal_rule, now_unix, sign_full, temp_dir, test_runtime,
};

const SERVER: &str = "udp.test";

pub(super) async fn tls_pair() -> (super::TestRuntime, relvo_transport::BoxedSessionAcceptor) {
    let (key, verifying) = panel();
    let at = std::time::SystemTime::now().into();
    let root = RootCa::generate("UDP metrics fixture", at).unwrap();
    let crl = Arc::new(CrlVerifier::new(verifying));
    crl.update(&CrlSnapshot::sign(&key, 1, at.timestamp(), &[]).unwrap())
        .unwrap();
    let policy = MtlsPeerPolicy::new(crl);
    let registry = |id: Uuid| {
        let cert = root
            .issue_node(id.into_bytes(), &[SERVER], &[], at)
            .unwrap();
        let tls = TlsTransportModule::new(&policy, &root.certificate_pem(), &cert).unwrap();
        let wss = WssTransportModule::new(tls.clone(), "/").unwrap();
        let mut registry = TransportRegistry::new();
        registry.register_private(tls, wss);
        registry
    };
    let peer = registry(NODE_X.parse().unwrap())
        .listen(&ListenerConfig {
            scheme: "tls".into(),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tls_server_name: Some(SERVER.into()),
            pro_extensions: HashMap::new(),
        })
        .await
        .unwrap();
    let local = LOCAL.parse().unwrap();
    let cfg = RuntimeConfig::new(local, verifying, temp_dir("tls-pair"));
    (test_runtime_with_registry(key, cfg, registry(local)), peer)
}

fn udp_rule(listen: SocketAddr, endpoint: SocketAddr) -> RuleSpec {
    RuleSpec {
        protocol: i32::from(Protocol::Udp),
        listen_addr: listen.ip().to_string(),
        listen_port_start: u32::from(listen.port()),
        listen_port_end: u32::from(listen.port()),
        port_map_mode: i32::from(PortMapMode::PortToPort),
        udp_idle_timeout_secs: 60,
        targets: vec![TargetSpec {
            host: "echo.invalid".into(),
            port: 443,
            weight: 1,
            ..Default::default()
        }],
        tunnel_direction: relvo_proto::v1::TunnelDirection::Forward.into(),
        hops: vec![HopSpec {
            origin: relvo_proto::v1::NodeOrigin::Local.into(),
            node_id: NODE_X.into(),
            scheme: "tls".into(),
            server_name: SERVER.into(),
            endpoint: endpoint.to_string(),
            ..Default::default()
        }],
        tunnel_assignment: Some(TunnelAssignment {
            recipient_node_id: LOCAL.into(),
            role: TunnelRole::Ingress.into(),
            ..Default::default()
        }),
        pro_extensions: [
            (SIGNED_UDP_MUX_CAPABILITY.into(), b"1".to_vec()),
            (
                relvo_proto::stage::CAPABILITY.into(),
                relvo_proto::stage::Stage {
                    plan: [6; 16],
                    remaining: 1,
                }
                .encode(),
            ),
        ]
        .into(),
        ..minimal_rule(RULE_A, 1)
    }
}

#[tokio::test]
async fn managed_udp_gauge_survives_billing_flush_and_reaps_failed_tunnel() {
    timeout(Duration::from_secs(8), async {
        let (mut harness, peer) = tls_pair().await;
        let listen = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let rule = udp_rule(listen, peer.local_addr().unwrap());
        let mut full = full_with_epoch("udp-epoch", 1, vec![rule]);
        full.required_extensions = vec![
            SIGNED_TUNNEL_ROLE_CAPABILITY.into(),
            SIGNED_UDP_MUX_CAPABILITY.into(),
            relvo_proto::stage::CAPABILITY.into(),
        ];
        sign_full(&mut full, &harness.signing);
        let now = now_unix();
        let report = harness
            .runtime
            .apply_full_snapshot(&full, now)
            .await
            .unwrap();
        assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Applied));
        harness.link.set_connected(true, now);
        let metrics = harness
            .runtime
            .metrics_for(Uuid::parse_str(RULE_A).unwrap());
        // Simulate retirement racing the worker's first packet. The billing
        // source must be absent while the listener can still open a session.
        assert_eq!(metrics.active_udp_sessions.load(), 0);
        assert!(!metrics.active_udp_sessions.is_drained());
        harness.runtime.registry().evict_except(&HashSet::new());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"first", listen).await.unwrap();
        let mut stream = peer
            .accept_session()
            .await
            .unwrap()
            .open_stream()
            .await
            .unwrap();
        let header = read_header(&mut stream).await.unwrap();
        assert_eq!(header.cmd, FrameCmd::UdpMux);
        assert_eq!(header.plan, Some([6; 16]));
        assert_eq!(header.hop_ttl, 1);
        assert_eq!(header.target, "echo.invalid:443");
        udp_mux::ready(&mut stream).await.unwrap();
        client.send_to(b"again", listen).await.unwrap();
        for packet in [b"first", b"again"] {
            let frame = udp_mux::read(&mut stream).await.unwrap().unwrap();
            assert_eq!(&frame.payload, packet);
        }

        assert_eq!(harness.runtime.registry().rule_ids(), Vec::<Uuid>::new());
        assert_eq!(harness.runtime.collect_metrics(now).active_udp_sessions, 1);
        assert!(
            harness
                .runtime
                .flush_periodic_traffic(now)
                .await
                .unwrap()
                .sent
        );
        assert_eq!(metrics.raw_in.load(), 0);
        let sent = harness.runtime.send_metrics(now);
        assert_eq!((sent.active_tcp_conns, sent.active_udp_sessions), (0, 1));
        assert!(harness.sink.lock().unwrap().iter().any(|env| {
            matches!(&env.payload, Some(Payload::NodeMetrics(sample)) if sample == &sent)
        }));

        // A truncated length prefix fails the pump. No client packet or idle
        // expiry should be necessary to release the association.
        stream.write_all(&[0]).await.unwrap();
        stream.shutdown().await.unwrap();
        while metrics.active_udp_sessions.load() != 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(harness.runtime.collect_metrics(now).active_udp_sessions, 0);

        client.send_to(b"fresh", listen).await.unwrap();
        let mut replacement = peer
            .accept_session()
            .await
            .unwrap()
            .open_stream()
            .await
            .unwrap();
        assert_eq!(
            read_header(&mut replacement).await.unwrap().cmd,
            FrameCmd::UdpMux
        );
        udp_mux::ready(&mut replacement).await.unwrap();
        let frame = udp_mux::read(&mut replacement).await.unwrap().unwrap();
        assert_eq!(frame.payload, b"fresh");
        assert_eq!(harness.runtime.collect_metrics(now).active_udp_sessions, 1);
        drop(replacement);
        harness.runtime.shutdown_and_flush().await.unwrap();
        assert!(metrics.active_udp_sessions.is_drained());
        assert_eq!(harness.runtime.collect_metrics(now).active_udp_sessions, 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end signed rebind and traffic assertions"
)]
async fn retired_direct_udp_rebinds_a_new_mux_uuid_after_signed_replay() {
    use relvo_proto::v1::{CutoffMode, DnsPolicy};

    timeout(Duration::from_secs(12), async {
        let (mut harness, peer) = tls_pair().await;
        let old_target = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let listen = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let old = RuleSpec {
            protocol: Protocol::Udp.into(),
            listen_addr: listen.ip().to_string(),
            listen_port_start: listen.port().into(),
            listen_port_end: listen.port().into(),
            port_map_mode: PortMapMode::PortToPort.into(),
            cutoff_mode: CutoffMode::KeepExisting.into(),
            udp_idle_timeout_secs: 3,
            targets: vec![TargetSpec {
                host: super::local_lan_ip(),
                port: old_target.local_addr().unwrap().port().into(),
                weight: 1,
                dns_policy: DnsPolicy::System.into(),
                allow_private_lan: true,
            }],
            ..minimal_rule(RULE_A, 1)
        };
        let mut first = full_with_epoch("udp-rebind", 1, vec![old]);
        sign_full(&mut first, &harness.signing);
        let now = now_unix();
        harness.link.set_connected(true, now);
        let initial = harness
            .runtime
            .apply_full_snapshot(&first, now)
            .await
            .unwrap();
        assert_eq!(
            initial.statuses[0].sync_state,
            i32::from(SyncState::Applied)
        );
        client.send_to(b"old", listen).await.unwrap();
        let mut buf = [0; 64];
        let (len, old_upstream) = old_target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"old");
        old_target
            .send_to(b"old-reply", old_upstream)
            .await
            .unwrap();
        let (len, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"old-reply");

        let mut withdrawn = full_with_epoch("udp-rebind", 2, vec![]);
        sign_full(&mut withdrawn, &harness.signing);
        harness
            .runtime
            .apply_full_snapshot(&withdrawn, now)
            .await
            .unwrap();

        let mut new = udp_rule(listen, peer.local_addr().unwrap());
        new.rule_id = RULE_B.into();
        let mut desired = full_with_epoch("udp-rebind", 3, vec![new]);
        desired.required_extensions = vec![
            SIGNED_TUNNEL_ROLE_CAPABILITY.into(),
            SIGNED_UDP_MUX_CAPABILITY.into(),
            relvo_proto::stage::CAPABILITY.into(),
        ];
        sign_full(&mut desired, &harness.signing);
        let rejected = harness
            .runtime
            .apply_full_snapshot(&desired, now)
            .await
            .unwrap();
        let status = &rejected.statuses[0];
        assert_eq!(status.sync_state, i32::from(SyncState::Failed));
        assert!(status.error.as_ref().unwrap().params.is_empty());
        assert!(!harness.runtime.snapshot_resync_due());

        // The supervisor's periodic tick asks for a fresh signed full only
        // after the old listener exits. No agent restart is required.
        while !harness.runtime.snapshot_resync_due() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let recovered = harness
            .runtime
            .apply_full_snapshot(&desired, now_unix())
            .await
            .unwrap();
        assert!(!recovered.changed);
        let status = &recovered.statuses[0];
        assert_eq!(status.rule_id, RULE_B);
        assert_eq!(status.sync_state, i32::from(SyncState::Applied));
        assert_eq!(status.actual_listen_port, u32::from(listen.port()));
        assert!(!harness.runtime.snapshot_resync_due());

        // The new UUID gets a fresh kernel listener, not a duplicate of the
        // prior direct socket. Old-target replies must not reach its peer.
        old_target.send_to(b"late-old", old_upstream).await.unwrap();
        client.send_to(b"new", listen).await.unwrap();
        let mut stream = peer
            .accept_session()
            .await
            .unwrap()
            .open_stream()
            .await
            .unwrap();
        assert_eq!(
            read_header(&mut stream).await.unwrap().cmd,
            FrameCmd::UdpMux
        );
        udp_mux::ready(&mut stream).await.unwrap();
        let frame = udp_mux::read(&mut stream).await.unwrap().unwrap();
        assert_eq!(frame.payload, b"new");
        udp_mux::write(&mut stream, udp_mux::Op::Reply, frame.id, b"new-reply")
            .await
            .unwrap();
        let (len, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"new-reply");
        assert!(
            timeout(Duration::from_millis(150), client.recv_from(&mut buf))
                .await
                .is_err()
        );
        drop(stream);
        harness.runtime.shutdown_and_flush().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn udp_gauges_saturate_independently_and_never_reenroll_draining_rules_for_billing() {
    let harness = test_runtime(temp_dir("udp-gauge-registry"));
    let runtime = &harness.runtime;
    let id = Uuid::parse_str(RULE_A).unwrap();
    let other = Uuid::parse_str(RULE_B).unwrap();
    let first = runtime.metrics_for(id);
    let second = runtime.metrics_for(other);
    let sample = || {
        let metrics = runtime.collect_metrics(now_unix());
        (metrics.active_tcp_conns, metrics.active_udp_sessions)
    };
    first.active_udp_sessions.add(2);
    second.active_conns.add(3);
    second.active_udp_sessions.add(u64::MAX);
    assert_eq!(sample(), (3, u32::MAX));
    second.active_udp_sessions.sub(u64::MAX - 1);
    assert_eq!(sample(), (3, 3));
    let registry = runtime.registry();
    for _ in 0..3 {
        registry.evict_except(&HashSet::from([other]));
        assert_eq!(registry.rule_ids(), vec![other]);
        assert_eq!(sample(), (3, 3));
        assert!(Arc::ptr_eq(&runtime.metrics_for(id), &first));
        assert_eq!(sample(), (3, 3));
    }
    registry.evict_except(&HashSet::from([other]));
    first.active_udp_sessions.sub(2);
    registry.evict_except(&HashSet::from([other]));
    assert_eq!(Arc::weak_count(&first), 0);
    assert_eq!(sample(), (3, 1));
}
