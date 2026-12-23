//! The first socket receives a signed snapshot. The next one receives only
//! a 304. Exercise the real supervisor bridge, TLS bind and WS reply cursor.
use super::*;
use relvo_agent::config::{TunnelListenConfig, TunnelListenScheme};
use relvo_crypto::{ca::MtlsPeerPolicy, crl::CrlVerifier};
use relvo_proto::stage::{CAPABILITY, Stage};
use relvo_proto::v1::{
    EgressRulePolicy, HopSpec, NodeOrigin, RouteNodeStatusReport, TunnelAssignment,
    TunnelDirection, TunnelRole,
};
use relvo_transport::{tls::TlsTransportModule, wss::WssTransportModule};

const RELAY: u128 = 8;
const EXIT: u128 = 9;
const REJECTED: u128 = 10;
const INGRESS: u128 = 11;
const DIRECT: u128 = 12;
const BUSY: u128 = 13;
const PAUSED: u128 = 14;
const COUNT: usize = 7;

fn staged(id: u128, role: TunnelRole) -> RuleSpec {
    let hop = |node: Uuid, index| HopSpec {
        hop_index: index,
        origin: NodeOrigin::Local.into(),
        node_id: node.to_string(),
        scheme: if id == REJECTED { "wss" } else { "tls" }.into(),
        endpoint: "relay.example.test:443".into(),
        ..Default::default()
    };
    let next = Uuid::from_u128(3);
    let (hops, remaining) = match role {
        TunnelRole::Relay => (vec![hop(NODE_ID, 0), hop(next, 1)], 1),
        TunnelRole::Egress => (vec![hop(NODE_ID, 0)], 0),
        TunnelRole::Ingress => (vec![hop(next, 0)], 2),
        TunnelRole::Unspecified => unreachable!(),
    };
    RuleSpec {
        rule_id: Uuid::from_u128(id).to_string(),
        version: 2,
        lifecycle_state: RouteLifecycleState::Active.into(),
        protocol: Protocol::Tcp.into(),
        listen_addr: "127.0.0.1".into(),
        listen_port_start: 12345,
        listen_port_end: 12345,
        port_map_mode: PortMapMode::PortToPort.into(),
        targets: vec![TargetSpec {
            host: "app.example.test".into(),
            port: 8443,
            ..Default::default()
        }],
        hops,
        tunnel_direction: TunnelDirection::Forward.into(),
        tunnel_assignment: Some(TunnelAssignment {
            recipient_node_id: NODE_ID.to_string(),
            role: role.into(),
            hop_index: (role != TunnelRole::Ingress).then_some(0),
            predecessor_node_ids: if role == TunnelRole::Ingress {
                Vec::new()
            } else {
                vec![Uuid::from_u128(2).to_string()]
            },
        }),
        pro_extensions: [(
            CAPABILITY.into(),
            Stage {
                plan: [7; 16],
                remaining,
            }
            .encode(),
        )]
        .into(),
        ..Default::default()
    }
}

fn user_rule(id: u128, port: u16) -> RuleSpec {
    let mut rule = staged(id, TunnelRole::Ingress);
    rule.listen_port_start = u32::from(port);
    rule.listen_port_end = u32::from(port);
    if id != INGRESS {
        rule.hops.clear();
        rule.tunnel_assignment = None;
        rule.pro_extensions.clear();
    }
    if id == PAUSED {
        rule.lifecycle_state = RouteLifecycleState::Paused.into();
    }
    rule
}

fn snapshot(key: &SigningKey, ports: [u16; 3]) -> FullSnapshot {
    let rules = vec![
        staged(RELAY, TunnelRole::Relay),
        staged(EXIT, TunnelRole::Egress),
        staged(REJECTED, TunnelRole::Relay),
        user_rule(INGRESS, ports[0]),
        user_rule(DIRECT, ports[1]),
        user_rule(BUSY, ports[2]),
        user_rule(PAUSED, ports[2]),
    ];
    let mut view = FullSnapshot {
        cluster_epoch: EPOCH.into(),
        config_version: 3,
        required_extensions: vec![
            relvo_proto::SIGNED_TUNNEL_ROLE_CAPABILITY.into(),
            CAPABILITY.into(),
        ],
        issued_at_unix: now_unix(),
        egress_policies: vec![EgressRulePolicy {
            rule_id: rules[1].rule_id.clone(),
            version: rules[1].version,
            lifecycle_state: rules[1].lifecycle_state,
            ..Default::default()
        }],
        rules,
        ..Default::default()
    };
    sign_full(&mut view, key);
    view
}

fn registry(crl: Arc<CrlVerifier>) -> TransportRegistry {
    let at = std::time::SystemTime::now().into();
    let ca = RootCa::generate("resume listener", at).unwrap();
    let cert = ca
        .issue_node(NODE_ID.into_bytes(), &["stage.test"], &[], at)
        .unwrap();
    let tls =
        TlsTransportModule::new(&MtlsPeerPolicy::new(crl), &ca.certificate_pem(), &cert).unwrap();
    let wss = WssTransportModule::new(tls.clone(), "/").unwrap();
    let mut registry = TransportRegistry::new();
    registry.register_private(tls, wss);
    registry
}

fn reports(shared: &PanelShared, resumed: bool) -> Vec<RouteNodeStatusReport> {
    phases(shared, resumed)
        .into_iter()
        .filter(|row| {
            !matches!(
                SyncState::try_from(row.sync_state),
                Ok(SyncState::Received | SyncState::Bound)
            )
        })
        .collect()
}

fn phases(shared: &PanelShared, resumed: bool) -> Vec<RouteNodeStatusReport> {
    shared
        .outcome
        .lock()
        .unwrap()
        .received
        .iter()
        .filter_map(|env| {
            let Some(Payload::RouteStatusReport(row)) = &env.payload else {
                return None;
            };
            if (env.reply_to == "resume-2") != resumed {
                return None;
            }
            if resumed {
                assert_eq!(env.correlation_id, "reconnected");
            }
            Some(row.clone())
        })
        .collect()
}

fn persisted_busy_rule(dir: &std::path::Path, key: &SigningKey, port: u16) {
    use relvo_agent::snapshot::{SnapshotStore, VerifyOptions};
    let mut old = FullSnapshot {
        cluster_epoch: EPOCH.into(),
        config_version: 2,
        issued_at_unix: now_unix(),
        rules: vec![user_rule(BUSY, port)],
        ..Default::default()
    };
    sign_full(&mut old, key);
    let store = SnapshotStore::with_persist_path(
        key.verifying_key(),
        VerifyOptions::default(),
        dir.join("snapshot.wal"),
    );
    let applied = store.apply_full(&old, now_unix()).unwrap();
    store.persist(&applied.persist).unwrap();
}

async fn check_user_listeners(rows: &[RouteNodeStatusReport], ports: [u16; 3]) {
    for (row, id) in rows[3..].iter().zip([INGRESS, DIRECT, BUSY, PAUSED]) {
        assert_eq!(row.rule_id, Uuid::from_u128(id).to_string());
        assert_eq!(row.version, 2);
        match id {
            INGRESS | DIRECT => {
                let port = ports[usize::from(id == DIRECT)];
                assert_eq!(row.sync_state, i32::from(SyncState::Applied), "{row:?}");
                assert_eq!(row.actual_listen_port, u32::from(port));
                assert!(TcpListener::bind(("127.0.0.1", port)).await.is_err());
            }
            BUSY => {
                assert_eq!(row.sync_state, i32::from(SyncState::Failed));
                assert_eq!(row.actual_listen_port, 0);
                assert!(row.error.as_ref().unwrap().params.is_empty());
                // The conflicting owner went away. A 304 must not bind a new
                // listener, replay an old port conflict, or invent a success.
                assert!(TcpListener::bind(("127.0.0.1", ports[2])).await.is_ok());
            }
            PAUSED => {
                assert_eq!(row.sync_state, i32::from(SyncState::Pending));
                assert_eq!(row.actual_listen_port, 0);
                assert_eq!(row.error.as_ref().unwrap().code, "inactive");
            }
            _ => unreachable!(),
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one full apply, disconnect, 304 and bind recovery"
)]
async fn exercise(defer: bool) {
    let dir = temp_dir();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let panel = listener.local_addr().unwrap();
    let identity = fixture_identity();
    let panel_signing = generate_keypair().unwrap();
    let key = panel_signing.verifying_key();
    let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ports = [&ingress, &direct, &busy].map(|socket| socket.local_addr().unwrap().port());
    if defer {
        persisted_busy_rule(&dir, &panel_signing, ports[2]);
    }
    let shared = Arc::new(PanelShared {
        outcome: Arc::default(),
        kill_first_session: Arc::default(),
        expected_pubkey: identity.signing_key.verifying_key(),
        snapshot: snapshot(&panel_signing, ports),
        panel_signing,
    });
    let panel_handle = tokio::spawn(run_panel(listener, shared.clone()));
    let crl = Arc::new(CrlVerifier::new(key));
    let transports = registry(crl.clone());
    let initial = AtomicBool::new(true);
    let available = Arc::new(AtomicBool::new(!defer));
    let ready = available.clone();
    let listen_addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    drop((ingress, direct));
    let supervisor_handle = tokio::spawn(run(SupervisorConfig {
        agent_config: AgentConfig {
            agent_endpoints: vec![format!("ws://{panel}")],
            panel_spki_pins: vec![],
            panel_public_key_hex: Some(public_key_to_hex(&key)),
            enroll: None,
            identity: IdentityConfig {
                state_dir: dir.clone(),
                key_file: None,
                cert_file: None,
                ca_file: None,
                node_id_file: None,
                endpoints_file: None,
            },
            control_proxy: None,
            max_offline_secs: None,
            websockets: relvo_agent::config::WebSockets::default(),
            source_audit: None,
            tunnel_max_connections: relvo_core::tunnel_server::DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            tunnel_listens: vec![TunnelListenConfig {
                scheme: TunnelListenScheme::Tls,
                listen_addr,
            }],
            agent_version: None,
        },
        identity,
        transports: Arc::new(transports.clone()),
        pipes: Arc::new(PipePool::new(4, 65_536)),
        tunnel_factory: Arc::new(move || {
            (initial.swap(false, Ordering::SeqCst) || ready.load(Ordering::SeqCst))
                .then(|| (transports.clone(), DnsResolver::new().unwrap()))
        }),
        config_path: None,
        known_extensions: vec![],
        selector_factory: None,
        crl_verifier: crl,
    }));
    wait_until("initial full ACK", || {
        reports(&shared, false).len() == COUNT
    })
    .await;
    let initial_rows = phases(&shared, false);
    for row in reports(&shared, false) {
        let actual: Vec<i32> = initial_rows
            .iter()
            .filter(|r| r.rule_id == row.rule_id)
            .map(|r| r.sync_state)
            .collect();
        let mut expected = vec![i32::from(SyncState::Received)];
        if row.sync_state == i32::from(SyncState::Applied) {
            expected.push(i32::from(SyncState::Bound));
        }
        expected.push(row.sync_state);
        assert_eq!(actual, expected);
    }
    if defer {
        let initial = shared.outcome.lock().unwrap().resumes[0].clone();
        assert_eq!(initial.config_version, 2);
        assert!(initial.snapshot_hash.is_empty(), "startup bind failed");
    }
    assert_eq!(
        reports(&shared, false)[5].error.as_ref().unwrap().params["io_kind"],
        "AddrInUse"
    );
    drop(busy);
    shared.kill_first_session.store(true, Ordering::SeqCst);
    wait_until("fresh route ACKs", || reports(&shared, true).len() == COUNT).await;
    let resumed = reports(&shared, true);
    let resume = shared.outcome.lock().unwrap().resumes[1].clone();
    assert_eq!(resume.config_version, 3);
    assert_eq!(resume.snapshot_hash, shared.snapshot.snapshot_hash);
    check_user_listeners(&resumed, ports).await;
    for (row, id) in resumed.iter().zip([RELAY, EXIT, REJECTED]) {
        assert_eq!(row.rule_id, Uuid::from_u128(id).to_string());
        assert_eq!(row.node_id, NODE_ID.to_string());
        assert_eq!(row.version, 2);
        assert_eq!(row.actual_listen_port, 0);
        if id == REJECTED || defer {
            assert_eq!(row.sync_state, i32::from(SyncState::Failed));
            let expected = if id == REJECTED {
                "apply_failed"
            } else {
                "tunnel_listen_unavailable"
            };
            assert_eq!(row.error.as_ref().unwrap().code, expected);
        } else {
            assert_eq!(row.sync_state, i32::from(SyncState::Applied));
        }
    }
    if defer {
        assert!(TcpStream::connect(listen_addr).await.is_err());
        available.store(true, Ordering::SeqCst);
        wait_until("live listener recovered", || {
            reports(&shared, true).len() == COUNT + 2
        })
        .await;
        let rows = reports(&shared, true);
        for (row, id) in rows[COUNT..].iter().zip([RELAY, EXIT]) {
            assert_eq!(row.rule_id, Uuid::from_u128(id).to_string());
            assert_eq!(row.sync_state, i32::from(SyncState::Applied));
        }
    }
    assert!(TcpStream::connect(listen_addr).await.is_ok());
    assert!(
        !shared
            .outcome
            .lock()
            .unwrap()
            .received
            .iter()
            .any(|env| matches!(env.payload, Some(Payload::ResumeCheck(_))))
    );
    supervisor_handle.abort();
    panel_handle.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn matched_resume_reports_all_current_listeners_without_reapply() {
    exercise(false).await;
}

#[tokio::test]
async fn unbound_receivers_fail_on_resume_and_recover_after_bind() {
    exercise(true).await;
}
