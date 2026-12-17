use std::{
    io::Write,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use relvo_public_identity_wire::{InnerExporterMaterial, SUBPROTOCOL};
use rustls::{
    Connection, HandshakeKind, SignatureScheme, client::ResolvesClientCert, sign::CertifiedKey,
    time_provider::TimeProvider,
};

use super::{
    Clock, ClockSource, Failure, FullPair, FullTlsObservation, GroupPlan, Pair,
    fixture::{Fixture, L1, L2, NOW, Revoked},
    memory::{MAX_PENDING, MAX_STEPS, MAX_TOTAL, Pump, Queue, transfer},
};

fn completed(mut pair: Pair) -> Result<FullPair, Failure> {
    Pump::default().drive(&mut pair)?;
    pair.into_full()
}

fn observation(pair: Pair) -> Result<FullTlsObservation, Failure> {
    completed(pair)?.into_tls_observation()
}

#[test]
fn real_full_handshakes_have_matching_exporters_only_within_the_connection() {
    let f = Fixture::new(Revoked::None);
    let first = completed(f.pair()).unwrap();
    let second = completed(f.pair()).unwrap();
    assert!(first.compare_fresh(second).unwrap()); // no raw exporter in failures or output
    assert_eq!(f.signs(), 2);
}

#[test]
fn hello_retry_request_is_still_an_actual_full_handshake() {
    let f = Fixture::new(Revoked::None);
    let mut pair = f.prepared(GroupPlan::Retry).start().unwrap();
    Pump::default().drive(&mut pair).unwrap();
    for end in [&pair.agent, &pair.panel] {
        assert_eq!(
            end.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
    }
    assert!(pair.into_full().unwrap().into_tls_observation().is_ok());
}

#[test]
fn a_local_exporter_or_a_peer_certificate_is_not_two_finished_messages() {
    let f = Fixture::new(Revoked::None);
    let mut pair = f.pair();
    let local_exporter_available = |c: &Connection| {
        let mut output = zeroize::Zeroizing::new([0; 32]);
        c.export_keying_material(
            &mut *output,
            InnerExporterMaterial::LABEL,
            Some(InnerExporterMaterial::CONTEXT),
        )
        .is_ok()
    };
    assert!(!local_exporter_available(&pair.agent));
    assert!(!local_exporter_available(&pair.panel));
    let mut pump = Pump::default();
    for _ in 0..MAX_STEPS {
        let progressed = transfer(&mut pair.agent, &mut pump.to_panel, &mut pair.panel).unwrap();
        if !progressed {
            break;
        }
    }
    // Withhold the client's new outbound flight: only Panel -> Agent is
    // serviced now. This is ordinary delivery delay, not a forged record.
    for _ in 0..MAX_STEPS {
        if !pair.agent.is_handshaking() {
            break;
        }
        assert!(transfer(&mut pair.panel, &mut pump.to_agent, &mut pair.agent).unwrap());
    }
    assert!(pair.agent.peer_certificates().is_some());
    assert!(!pair.agent.is_handshaking());
    assert!(local_exporter_available(&pair.agent));
    assert!(pair.panel.is_handshaking());
    assert!(!local_exporter_available(&pair.panel));
    assert_eq!(pair.into_full().err(), Some(Failure::Incomplete));
}

#[test]
fn rejected_server_pin_revocation_and_root_precede_node_certificate_verify_signing() {
    let mut wrong_pin = Fixture::new(Revoked::None);
    wrong_pin.agent.policy.pin = [0x77; 32];
    let revoked = Fixture::new(Revoked::Service);
    let mut wrong_root = Fixture::new(Revoked::None);
    Arc::make_mut(&mut wrong_root.agent.policy.view).root = revoked.agent.policy.view.root.clone();
    for f in [wrong_pin, revoked, wrong_root] {
        let mut pair = f.pair();
        assert_eq!(Pump::default().drive(&mut pair), Err(Failure::Tls));
        assert_eq!(f.signs(), 0);
        assert!(!pair.checks.agent.checked_signature());
        assert!(!pair.checks.panel.checked_signature());
        assert!(pair.into_full().is_err());
    }
}

#[test]
fn each_side_rejects_an_unpinned_but_valid_crl_that_only_revokes_unused_l2() {
    let mut f = Fixture::new(Revoked::None);
    f.assert_alternate_only_revokes_unused_node();
    assert!(observation(f.pair()).is_ok());
    assert_eq!(f.signs(), 1);

    let pinned_agent_view = f.agent.policy.view.clone();
    let pinned_panel_view = f.panel.policy.view.clone();
    for replace_agent in [true, false] {
        let before = f.signs();
        let view = if replace_agent {
            &mut f.agent.policy.view
        } else {
            &mut f.panel.policy.view
        };
        // Change only one endpoint's read object. Same signed metadata and
        // both presented certs remain valid; both preset baselines stay fixed.
        Arc::make_mut(view).crl = f.other_crl.clone();
        assert_eq!(observation(f.pair()).err(), Some(Failure::Tls));
        assert_eq!(f.signs() - before, usize::from(!replace_agent));
        f.agent.policy.view = pinned_agent_view.clone();
        f.panel.policy.view = pinned_panel_view.clone();
    }

    // The exact alternate object also works for the same L1 and service
    // when it is the independently preset object at both ends.
    f.provision_alternate_baseline_before_connection();
    let before = f.signs();
    assert!(observation(f.pair()).is_ok());
    assert_eq!(f.signs() - before, 1);
}

#[test]
fn exactly_the_cert_used_on_this_connection_must_be_unrevoked_and_issued() {
    let mut f = Fixture::new(Revoked::FirstNode);
    assert_eq!(observation(f.pair()).err(), Some(Failure::Tls));
    assert_eq!(f.signs(), 0);
    f.agent.credential = f.second_node.clone();
    assert!(observation(f.pair()).is_ok());

    let mut missing = Fixture::new(Revoked::None);
    Arc::make_mut(&mut missing.panel.policy.directory)
        .issuances
        .retain(|row| row.serial == L2);
    assert!(
        missing
            .panel
            .policy
            .directory
            .issuances
            .iter()
            .all(|row| row.serial != L1)
    );
    assert_eq!(observation(missing.pair()).err(), Some(Failure::Tls));
    assert_eq!(missing.signs(), 1);
    missing.agent.credential = missing.second_node.clone();
    assert!(observation(missing.pair()).is_ok());
}

#[derive(Debug)]
struct NoNodeCert;
impl ResolvesClientCert for NoNodeCert {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }
    fn has_certs(&self) -> bool {
        false
    }
}

#[test]
fn anonymous_client_and_disabled_registration_never_complete() {
    let mut f = Fixture::new(Revoked::None);
    let mut no_client = f.prepared(GroupPlan::Default);
    no_client.agent.client_auth_cert_resolver = Arc::new(NoNodeCert);
    assert_eq!(
        observation(no_client.start().unwrap()).err(),
        Some(Failure::Tls)
    );
    assert_eq!(f.signs(), 0);
    Arc::make_mut(&mut f.panel.policy.directory).eligibility[0].disabled = true;
    let mut pair = f.pair();
    assert_eq!(Pump::default().drive(&mut pair), Err(Failure::Tls));
    assert_eq!(f.signs(), 1);
    assert!(!pair.checks.panel.checked_signature());
    assert!(pair.into_full().is_err());
}

#[test]
fn inner_service_requires_sni_and_a_single_exact_alpn_offer() {
    let f = Fixture::new(Revoked::None);
    let wrong_name = f.prepared(GroupPlan::Default);
    // A different local ClientHello SNI, not a DNS lookup or dial. Use the
    // exact same endpoint configs, verifier instances and memory carrier.
    let wrong_pair = Pair {
        agent: rustls::ClientConnection::new(
            Arc::new(wrong_name.agent),
            rustls::pki_types::ServerName::try_from("other.control.relvo.invalid").unwrap(),
        )
        .unwrap()
        .into(),
        panel: rustls::ServerConnection::new(Arc::new(wrong_name.panel))
            .unwrap()
            .into(),
        checks: wrong_name.checks,
    };
    assert_eq!(observation(wrong_pair).err(), Some(Failure::Tls));
    let mut missing_sni = f.prepared(GroupPlan::Default);
    missing_sni.agent.enable_sni = false;
    assert_eq!(
        observation(missing_sni.start().unwrap()).err(),
        Some(Failure::Tls)
    );
    for offers in [
        vec![],
        vec![b"http/1.1".to_vec()],
        vec![SUBPROTOCOL.as_bytes().to_vec(), b"other".to_vec()],
    ] {
        let mut wrong = f.prepared(GroupPlan::Default);
        wrong.agent.alpn_protocols = offers;
        assert_eq!(
            observation(wrong.start().unwrap()).err(),
            Some(Failure::Tls)
        );
    }
    assert_eq!(f.signs(), 0);
}

#[test]
fn the_final_material_check_uses_both_trusted_current_clocks() {
    for agent in [true, false] {
        for (now, expected) in [(NOW - 1, Failure::Clock), (-1, Failure::Clock)] {
            let f = Fixture::new(Revoked::None);
            let mut pair = f.pair();
            Pump::default().drive(&mut pair).unwrap();
            let clock = if agent { &f.agent_time } else { &f.panel_time };
            clock.store(now, Ordering::Release);
            assert_eq!(pair.into_full().err(), Some(expected));
        }
        let f = Fixture::new(Revoked::None);
        let boundary = f.isolated_service_boundary();
        let mut pair = f.pair();
        Pump::default().drive(&mut pair).unwrap();
        let clock = if agent { &f.agent_time } else { &f.panel_time };
        clock.store(boundary, Ordering::Release);
        assert_eq!(pair.into_full().err(), Some(Failure::Material));
    }
}

#[test]
fn the_system_clock_and_cumulative_time_and_byte_limits_are_fail_closed() {
    assert!(Clock::new(ClockSource::System).current_time().is_some());
    let f = Fixture::new(Revoked::None);
    let mut pair = f.pair();
    pair.checks.deadline = Instant::now();
    assert_eq!(observation(pair).err(), Some(Failure::Deadline));
    assert_eq!(f.signs(), 0);
    let mut q = Queue::default();
    assert!(q.write(&vec![0; MAX_PENDING + 1]).is_err());
    assert!(q.is_empty());
    let chunk = vec![0; MAX_PENDING];
    for _ in 0..MAX_TOTAL / MAX_PENDING {
        assert_eq!(q.write(&chunk).unwrap(), MAX_PENDING);
        q.discard();
    }
    assert!(q.write(&[0]).is_err());
}

#[test]
fn expiry_between_server_certificate_verify_and_finished_blocks_real_client_signing() {
    let f = Fixture::new(Revoked::None);
    let boundary = f.isolated_service_boundary();
    let before_boundary = boundary - 1;
    f.panel_time.store(before_boundary, Ordering::Release);
    for agent_finish_time in [before_boundary, boundary] {
        // Both attempts verify the very same actual service leaf just before
        // notAfter. Change only the Agent's sample before it would sign.
        f.agent_time.store(before_boundary, Ordering::Release);
        let signed_before = f.signs();
        let mut prepared = f.prepared(GroupPlan::Default);
        prepared.panel.max_fragment_size = Some(32); // ordinary legal rustls fragmentation
        let mut pair = prepared.start().unwrap();
        let mut pump = Pump::default();
        pump.to_agent.tiny_chunks = true;
        for _ in 0..MAX_STEPS {
            if !transfer(&mut pair.agent, &mut pump.to_panel, &mut pair.panel).unwrap() {
                break;
            }
        }
        for _ in 0..MAX_STEPS {
            if pair.checks.agent.checked_signature() {
                break;
            }
            assert!(transfer(&mut pair.panel, &mut pump.to_agent, &mut pair.agent).unwrap());
        }
        assert!(pair.checks.agent.checked_signature());
        assert!(pair.agent.is_handshaking());
        assert_eq!(f.signs() - signed_before, 0);
        f.agent_time.store(agent_finish_time, Ordering::Release);
        let driven = pump.drive(&mut pair);
        if agent_finish_time == boundary {
            assert_eq!(driven, Err(Failure::Tls));
            assert_eq!(f.signs() - signed_before, 0);
            assert!(!pair.checks.panel.checked_signature());
            assert!(pair.into_full().is_err());
        } else {
            assert_eq!(driven, Ok(()));
            assert_eq!(f.signs() - signed_before, 1);
            assert!(pair.checks.panel.checked_signature());
            assert!(pair.into_full().unwrap().into_tls_observation().is_ok());
        }
    }
}
