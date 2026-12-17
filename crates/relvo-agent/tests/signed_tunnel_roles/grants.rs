//! The factory in these tests only models authentication of the opaque grant.
//! The panel signature, role checks, snapshot store and runtime are real.
use super::*;
use relvo_agent::runtime::{GrantAuthorization, GrantFactory};
use relvo_core::{CoreError, PeerGrantVerifier, VerifiedPeerGrant};
use relvo_proto::SIGNED_GRANT_CAPABILITY as KEY;
use relvo_transport::frame::{FLAG_HAS_GRANT, GrantAuth};
use std::future::Future;
use std::pin::Pin;

const GRANT: u128 = 17;

struct Verifier(i64);

impl PeerGrantVerifier for Verifier {
    fn verify_grant<'s, 'p, 'f>(
        &'s self,
        grant_id: Uuid,
        proof: &'p [u8],
        rule: Uuid,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedPeerGrant, CoreError>> + Send + 'f>>
    where
        's: 'f,
        'p: 'f,
        Self: 'f,
    {
        Box::pin(async move {
            if grant_id != id(GRANT) || rule != id(RULE) || proof != [9; 64] {
                return Err(CoreError::InvalidGrant("bad binding".into()));
            }
            Ok(VerifiedPeerGrant {
                grant_id,
                subject_rule_id: Some(rule),
                issuer_panel_id: "fixture".into(),
                max_speed_bps: Some(2048),
                expires_at_unix: self.0,
            })
        })
    }
}

fn factory(expiry: i64) -> Arc<GrantFactory> {
    Arc::new(move |epoch, local, spec| {
        if epoch != "signed-role-tests"
            || spec.tunnel_assignment.as_ref().unwrap().recipient_node_id != local.to_string()
        {
            return Err("wrong audience");
        }
        let deadline = match spec.pro_extensions[KEY].as_slice() {
            [1] => expiry - 60,
            [2] => expiry,
            [3] => now() - 1,
            _ => return Err("untrusted issuer"),
        };
        Ok(GrantAuthorization {
            verifier: Arc::new(Verifier(deadline)),
            max_bytes_total: 4096,
            rate_bps: 2048,
            expires_at_unix: deadline,
            grant_expires_at_unix: expiry,
        })
    })
}

fn configured(
    key: &SigningKey,
    dir: &Path,
    local: u128,
    f: Option<Arc<GrantFactory>>,
) -> AgentRuntime {
    let mut cfg = RuntimeConfig::new(id(local), key.verifying_key(), dir.to_owned());
    cfg.known_extensions.insert(KEY.into());
    cfg.grant_factory = f;
    cfg.tunnel_listens.push(ListenerConfig {
        scheme: "tls".into(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_server_name: None,
        pro_extensions: HashMap::new(),
    });
    let mut transports = TransportRegistry::new();
    if local == A {
        use relvo_crypto::ca::{MtlsPeerPolicy, RootCa};
        use relvo_crypto::crl::CrlVerifier;
        use relvo_transport::tls::TlsTransportModule;
        let at = SystemTime::now().into();
        let ca = RootCa::generate("grant-fixture", at).unwrap();
        let peer = ca.issue_node(*id(A).as_bytes(), &[], &[], at).unwrap();
        let policy = MtlsPeerPolicy::new(Arc::new(CrlVerifier::new(key.verifying_key())));
        let tls = TlsTransportModule::new(&policy, &ca.certificate_pem(), &peer).unwrap();
        transports.register(Arc::new(tls));
    }
    let mut runtime = assemble(cfg, transports);
    runtime
        .install_tunnel_server_with_factory(Arc::new(|| {
            Some((TransportRegistry::new(), DnsResolver::new().unwrap()))
        }))
        .unwrap();
    runtime
}

fn grant_rule(local: u128, envelope: u8, listen: u16) -> RuleSpec {
    let ingress = local == A;
    let mut spec = rule(
        local,
        if ingress {
            TunnelRole::Ingress
        } else {
            TunnelRole::Egress
        },
        listen,
    );
    spec.hops.truncate(1);
    spec.hops[0].node_id = id(EXIT).to_string();
    spec.hops[0].grant_id = Some(id(GRANT).to_string());
    spec.hops[0].proof = Some(vec![9; 64]);
    if !ingress {
        let a = spec.tunnel_assignment.as_mut().unwrap();
        a.hop_index = Some(0);
        a.predecessor_node_ids = vec![id(A).to_string()];
    }
    spec.pro_extensions.insert(KEY.into(), vec![envelope]);
    spec
}

fn snapshot(key: &SigningKey, spec: RuleSpec, egress: bool) -> FullSnapshot {
    let mut message = full(key, spec, egress);
    message.required_extensions.insert(0, KEY.into());
    message.snapshot_hash = full_snapshot_hash(&message).to_vec();
    message.panel_signature = sign(key, &message.snapshot_hash).to_vec();
    message
}

fn granted() -> RvFrameHeader {
    let mut header = frame(false);
    header.flags = FLAG_HAS_GRANT;
    header.grant = Some(GrantAuth {
        grant_id: id(GRANT),
        proof: vec![9; 64],
    });
    header
}

#[tokio::test]
async fn grants_need_both_critical_markers_and_the_factory() {
    let key = generate_keypair().unwrap();
    let spec = grant_rule(EXIT, 1, 3041);
    let message = snapshot(&key, spec.clone(), true);
    let dir = Temp::new();
    let mut unknown = runtime(&key, EXIT, &dir.0, &["tls"]);
    assert!(unknown.apply_full_snapshot(&message, now()).await.is_err());
    assert!(unknown.current_snapshot().is_none());
    unknown.shutdown_and_flush().await.unwrap();
    let dir = Temp::new();
    let mut missing = configured(&key, &dir.0, EXIT, None);
    let r = missing.apply_full_snapshot(&message, now()).await.unwrap();
    assert_eq!(r.statuses[0].sync_state, i32::from(SyncState::Failed));
    assert_eq!(missing.tunnel_policy().unwrap().egress_entry_count(), 0);
    missing.shutdown_and_flush().await.unwrap();
    let dir = Temp::new();
    let mut node = configured(&key, &dir.0, EXIT, Some(factory(now() + 3600)));
    assert!(
        node.apply_full_snapshot(&full(&key, spec, true), now())
            .await
            .is_err()
    );
    let mut tampered = message.clone();
    tampered.rules[0].pro_extensions.get_mut(KEY).unwrap()[0] = 2;
    assert!(node.apply_full_snapshot(&tampered, now()).await.is_err());
    assert!(node.current_snapshot().is_none());
    node.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn grant_cannot_be_omitted_substituted_or_used_outside_the_signed_tcp_edge() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut node = configured(&key, &dir.0, EXIT, Some(factory(now() + 3600)));
    let message = snapshot(&key, grant_rule(EXIT, 1, 3041), true);
    let report = node.apply_full_snapshot(&message, now()).await.unwrap();
    assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Applied));
    let p = node.tunnel_policy().unwrap();
    let peer = "127.0.0.1:1001".parse().unwrap();
    let valid = granted();
    assert!(p.egress_on("tls", peer, Some(id(A)), &valid).is_some());
    assert!(p.egress_on("tls", peer, Some(id(B)), &valid).is_none());
    assert!(p.egress_on("tls", peer, None, &valid).is_none());
    assert!(p.egress_on("wss", peer, Some(id(A)), &valid).is_none());
    assert!(
        p.egress_on("tls", peer, Some(id(A)), &frame(false))
            .is_none()
    );
    for change in [
        (|h: &mut RvFrameHeader| h.flags = 0) as fn(&mut RvFrameHeader),
        |h| h.flags |= 1,
        |h| h.grant = None,
        |h| h.grant.as_mut().unwrap().grant_id = id(RULE),
        |h| h.grant.as_mut().unwrap().proof[0] ^= 1,
        |h| h.target = "app.example.test:8444".into(),
        |h| h.remaining_hops = frame(true).remaining_hops,
        |h| h.cmd = FrameCmd::DiagThroughput,
        |h| h.cmd = FrameCmd::DiagEcho,
        |h| h.cmd = FrameCmd::UdpStream,
    ] {
        let mut h = valid.clone();
        change(&mut h);
        assert!(p.egress_on("tls", peer, Some(id(A)), &h).is_none());
        assert!(p.relay_on("tls", peer, Some(id(A)), &h).is_none());
    }
    node.shutdown_and_flush().await.unwrap();
}

fn refresh(key: &SigningKey, base: u64, envelope: u8) -> SignedDeltaBatch {
    let mut spec = grant_rule(EXIT, envelope, 3041);
    spec.version = base + 1;
    let view = snapshot(key, spec.clone(), true);
    let mut msg = delta(
        key,
        base,
        RuleDeltaOp {
            op: Some(Op::Rule(spec)),
        },
    );
    msg.ops.push(RuleDeltaOp {
        op: Some(Op::EgressPolicy(view.egress_policies[0].clone())),
    });
    msg.required_extensions.insert(0, KEY.into());
    msg.snapshot_hash = delta_snapshot_hash(&msg).to_vec();
    msg.panel_signature = sign(key, &msg.snapshot_hash).to_vec();
    msg
}

#[tokio::test]
async fn signed_grants_reconcile_delta_restart_and_rejection_without_legacy_fallback() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let expiry = now() + 3600;
    let mut node = configured(&key, &dir.0, EXIT, Some(factory(expiry)));
    let message = snapshot(&key, grant_rule(EXIT, 1, 3041), true);
    let report = node.apply_full_snapshot(&message, now()).await.unwrap();
    assert!(report.tunnel_rotated);
    node.persist_report_sync(&report).unwrap();

    let mut no_marker = refresh(&key, 1, 2);
    no_marker.required_extensions.remove(0);
    no_marker.snapshot_hash = delta_snapshot_hash(&no_marker).to_vec();
    no_marker.panel_signature = sign(&key, &no_marker.snapshot_hash).to_vec();
    assert!(node.apply_delta_batch(&no_marker, now()).await.is_err());
    assert_eq!(node.current_snapshot().unwrap().config_version, 1);
    let report = node
        .apply_delta_batch(&refresh(&key, 1, 2), now())
        .await
        .unwrap();
    assert!(report.tunnel_rotated);
    assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Applied));
    node.persist_report_sync(&report).unwrap();
    node.shutdown_and_flush().await.unwrap();
    drop(node);

    let mut resumed = configured(&key, &dir.0, EXIT, Some(factory(expiry)));
    let outcomes = resumed.start().await.unwrap();
    assert_eq!(outcomes[0].actual_listen_port, 0);
    assert_eq!(resumed.tunnel_policy().unwrap().egress_entry_count(), 1);
    for (base, envelope) in [(2, 3), (3, 0)] {
        let report = resumed
            .apply_delta_batch(&refresh(&key, base, envelope), now())
            .await
            .unwrap();
        assert_eq!(report.statuses[0].sync_state, i32::from(SyncState::Failed));
        assert_eq!(resumed.tunnel_policy().unwrap().egress_entry_count(), 0);
    }
    resumed.shutdown_and_flush().await.unwrap();
    drop(resumed);

    // The same previously accepted signed log is re-evaluated at bootstrap.
    let mut expired = configured(&key, &dir.0, EXIT, Some(factory(now() - 1)));
    let outcomes = expired.start().await.unwrap();
    assert!(matches!(
        outcomes[0].status,
        relvo_agent::runtime::CompileStatus::Failed(_)
    ));
    assert_eq!(expired.tunnel_policy().unwrap().egress_entry_count(), 0);
    expired.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn ingress_requires_live_verified_grant_before_binding_user_port() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut node = configured(&key, &dir.0, A, Some(factory(now() + 3600)));
    let addr = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    for (version, envelope, expected) in [
        (1, 0, SyncState::Failed),
        (2, 1, SyncState::Applied),
        (3, 3, SyncState::Failed),
    ] {
        let mut spec = grant_rule(A, envelope, addr.port());
        spec.version = version;
        let r = node
            .apply_full_snapshot(&snapshot(&key, spec, false), now())
            .await
            .unwrap();
        assert_eq!(
            r.statuses[0].sync_state,
            i32::from(expected),
            "{:?}",
            r.statuses[0].error
        );
        assert_eq!(node.tunnel_policy().unwrap().egress_entry_count(), 0);
        if expected == SyncState::Applied {
            assert_eq!(r.statuses[0].actual_listen_port, u32::from(addr.port()));
        } else {
            assert_eq!(r.statuses[0].actual_listen_port, 0);
            tokio::net::TcpListener::bind(addr).await.unwrap();
        }
    }
    node.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn disconnected_ingress_releases_listener_when_lease_expires() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let base = now();
    let deadline = base + 2;
    let mut node = configured(&key, &dir.0, A, Some(factory(deadline)));
    let addr = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let active = snapshot(&key, grant_rule(A, 2, addr.port()), false);
    let r = node.apply_full_snapshot(&active, now()).await.unwrap();
    assert_eq!(r.statuses[0].sync_state, i32::from(SyncState::Applied));
    assert_eq!(node.ingress_grant_deadline(), Some(deadline));
    assert!(!node.retire_expired_grants().await.unwrap());
    assert!(node.route_decision(id(RULE)).is_none());
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(node.retire_expired_grants().await.unwrap());
    assert_eq!(node.ingress_grant_deadline(), None);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let replay = node.apply_full_snapshot(&active, now()).await.unwrap();
    assert!(!replay.changed);
    assert_eq!(replay.statuses[0].sync_state, i32::from(SyncState::Failed));
    drop(listener);
    node.shutdown_and_flush().await.unwrap();
}

#[tokio::test]
async fn retained_grant_checks_new_predecessors_and_releases_removed_peers() {
    let key = generate_keypair().unwrap();
    let dir = Temp::new();
    let mut node = configured(&key, &dir.0, EXIT, Some(factory(now() + 3600)));
    let mut view = snapshot(&key, grant_rule(EXIT, 1, 3041), true);
    // Fill B's share with other grants. The original grant only charges A.
    for i in 0..4096 {
        let mut spec = view.rules[0].clone();
        let mut policy = view.egress_policies[0].clone();
        spec.rule_id = id(10000 + i).to_string();
        policy.rule_id = spec.rule_id.clone();
        spec.hops[0].grant_id = Some(id(20000 + i).to_string());
        spec.tunnel_assignment
            .as_mut()
            .unwrap()
            .predecessor_node_ids = vec![id(B).to_string()];
        view.rules.push(spec);
        view.egress_policies.push(policy);
    }
    view.snapshot_hash = full_snapshot_hash(&view).to_vec();
    view.panel_signature = sign(&key, &view.snapshot_hash).to_vec();
    let report = node.apply_full_snapshot(&view, now()).await.unwrap();
    assert_eq!(report.statuses.len(), 4097);
    assert!(
        report
            .statuses
            .iter()
            .all(|s| s.sync_state == i32::from(SyncState::Applied))
    );

    // Absent grants retain their budgets until expiry. Renewing one of B's
    // grants is legal at the limit, adding B to another grant must fail.
    for (version, index, peers, state) in [
        (2, 1, vec![B], SyncState::Applied),
        (3, 0, vec![A, B], SyncState::Failed),
        (4, 1, vec![A], SyncState::Applied),
        (5, 0, vec![A, B], SyncState::Applied),
        (6, 1, vec![B], SyncState::Failed),
    ] {
        let mut spec = view.rules[index].clone();
        spec.version = version;
        spec.tunnel_assignment
            .as_mut()
            .unwrap()
            .predecessor_node_ids = peers.into_iter().map(|peer| id(peer).to_string()).collect();
        let report = node
            .apply_full_snapshot(&snapshot(&key, spec, true), now())
            .await
            .unwrap();
        assert_eq!(
            report.statuses[0].sync_state,
            i32::from(state),
            "version {version}"
        );
        assert_eq!(
            node.tunnel_policy().unwrap().egress_entry_count(),
            usize::from(state == SyncState::Applied)
        );
        if state == SyncState::Failed {
            assert_eq!(
                report.statuses[0].error.as_ref().unwrap().message,
                "grant accounting capacity reached"
            );
        }
    }
    node.shutdown_and_flush().await.unwrap();
}

mod peer;
