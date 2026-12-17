use std::{io::Write, sync::atomic::Ordering, time::Instant};

use relvo_crypto::ed25519::generate_keypair;
use relvo_public_identity_wire::encode_frame;

use super::*;
use crate::handshake::{
    GroupPlan,
    fixture::{Fixture, NOW, Revoked},
    memory::send,
};

const PORT: NonZeroU16 = NonZeroU16::new(45123).unwrap();
const OTHER: NonZeroU16 = NonZeroU16::new(45124).unwrap();

fn begin<'a>(
    f: &'a Fixture,
    case: &'static str,
    split_delivery: bool,
    panel_port: NonZeroU16,
) -> Exchange<'a> {
    let plan = if split_delivery {
        GroupPlan::Retry
    } else {
        GroupPlan::Default
    };
    Exchange::begin(
        case,
        f.prepared(plan).start().unwrap(),
        &Local {
            port: PORT,
            key: &f.node_app,
        },
        &Local {
            port: panel_port,
            key: &f.panel_app,
        },
        split_delivery,
    )
    .unwrap()
}

fn steps(e: &mut Exchange<'_>, count: usize) {
    for _ in 0..count {
        assert_eq!(e.advance(), Ok(Progress::Pending));
    }
}

fn both(e: &mut Exchange<'_>, case: &'static str) -> Digest {
    assert_eq!(e.advance(), Ok(Progress::Ended));
    assert_eq!(e.report.signed, [1, 1, 1]);
    assert_eq!(e.report.flushed, [1, 1, 1, 1]);
    let agent = e.report.agent.as_ref().unwrap();
    let panel = e.report.panel.as_ref().unwrap();
    assert_eq!(e.report.panel_final_failure, None);
    assert_eq!((agent.case, agent.side), (case, Side::Agent));
    assert_eq!((panel.case, panel.side), (case, Side::Panel));
    assert_eq!(agent.transcript_hash, panel.transcript_hash);
    assert!(e.live.is_none());
    assert_eq!(e.advance(), Err(Failure::Order));
    assert_eq!(e.report.signed, [1, 1, 1]);
    e.report.agent.as_ref().unwrap().transcript_hash
}

fn rejects(e: &mut Exchange<'_>, reason: Failure, signed: [usize; 3], flushed: [usize; 4]) {
    assert_eq!(e.advance(), Err(reason));
    assert!(e.live.is_none());
    assert_eq!(e.report.signed, signed);
    assert_eq!(e.report.flushed, flushed);
    assert!(e.report.agent.is_none());
    assert!(e.report.panel.is_none());
    assert_eq!(e.advance(), Err(Failure::Order));
}

#[test]
fn independently_encoded_proofs_complete_on_one_real_channel_and_repeat_fresh() {
    let f = Fixture::new(Revoked::None);
    let mut first = begin(&f, "coalesced", false, PORT);
    let mut second = begin(&f, "split-hrr", true, PORT);
    let l = first.live.as_ref().unwrap();
    let r = second.live.as_ref().unwrap();
    assert!(l.agent.end.binding == l.panel.as_ref().unwrap().end.binding);
    assert!(r.agent.end.binding == r.panel.as_ref().unwrap().end.binding);
    assert!(l.agent.end.binding != r.agent.end.binding);
    // After a has been sent, no observer is successful. Panel then awaits
    // the authenticated client close before sending any final record.
    steps(&mut first, 3);
    assert_eq!(first.report.signed, [1, 1, 0]);
    assert!(first.report.agent.is_none() && first.report.panel.is_none());
    steps(&mut first, 1);
    assert_eq!(first.report.flushed, [1, 1, 1, 1]);
    assert!(first.report.agent.is_none() && first.report.panel.is_none());
    steps(&mut first, 1);
    assert!(first.report.panel.is_some() && first.report.agent.is_none());
    steps(&mut second, 5);
    assert_ne!(
        both(&mut first, "coalesced"),
        both(&mut second, "split-hrr")
    );
    assert_eq!(f.signs(), 2); // both actual TLS client CertificateVerify calls
}

#[test]
fn different_locally_fixed_audience_or_exact_crl_rejects_p_after_full_tls() {
    let mut f = Fixture::new(Revoked::None);
    {
        let mut e = begin(&f, "different-audience", false, OTHER);
        steps(&mut e, 2);
        rejects(&mut e, Failure::Proof, [1, 0, 0], [1, 1, 0, 0]);
    }
    {
        let agent_original = f.agent.policy.view.clone();
        f.assert_alternate_only_revokes_unused_node();
        f.provision_alternate_baseline_before_connection();
        let mut matched = begin(&f, "both-preset-alternate", false, PORT);
        steps(&mut matched, 5);
        both(&mut matched, "both-preset-alternate");
        drop(matched);
        // Both individually trusted objects remain valid, but only one side
        // now binds the alternate. This fails at p, not at the TLS gate.
        f.agent.policy.view = agent_original;
        let mut mismatch = begin(&f, "different-preset-crls", false, PORT);
        steps(&mut mismatch, 2);
        rejects(&mut mismatch, Failure::Proof, [1, 0, 0], [1, 1, 0, 0]);
    }
    assert_eq!(f.signs(), 3);
}

#[test]
fn sender_keys_are_bound_to_their_exact_app_anchor_and_actual_node_leaf() {
    let mut wrong_panel = Fixture::new(Revoked::None);
    wrong_panel.panel_app = generate_keypair().unwrap();
    let mut e = begin(&wrong_panel, "wrong-panel-key", false, PORT);
    steps(&mut e, 1);
    rejects(&mut e, Failure::Material, [0, 0, 0], [1, 0, 0, 0]);
    let mut wrong_node = Fixture::new(Revoked::None);
    wrong_node.node_app = generate_keypair().unwrap();
    let mut e = begin(&wrong_node, "wrong-node-key", false, PORT);
    steps(&mut e, 2);
    rejects(&mut e, Failure::Material, [1, 0, 0], [1, 1, 0, 0]);
}

#[test]
fn wrong_direction_or_declared_node_does_not_reach_panel_signing() {
    let f = Fixture::new(Revoked::None);
    for (record, failure) in [
        (
            IdentityRecord::IdentityResult { r: [0; 64] },
            Failure::Order,
        ),
        (
            IdentityRecord::AgentHello {
                na: [1; 32],
                ta: u64::try_from(NOW).unwrap(),
                node: [2; 16],
            },
            Failure::Material,
        ),
    ] {
        let mut e = begin(&f, "wrong-direction-or-node", false, PORT);
        let live = e.live.as_mut().unwrap();
        // Well-framed ordinary rejects, sent inside this same real TLS pair.
        send(
            &mut live.agent.end.tls,
            &mut live.carrier.to_panel,
            &record,
            Flight::Record,
            live.agent.end.deadline,
        )
        .unwrap();
        live.next = Step::PanelProof;
        rejects(&mut e, failure, [0, 0, 0], [0, 0, 0, 0]);
    }
}

#[test]
fn panel_key_signature_for_the_wrong_domain_does_not_release_the_node_signature() {
    let f = Fixture::new(Revoked::None);
    let mut e = begin(&f, "wrong-proof-purpose", false, PORT);
    steps(&mut e, 1);
    let live = e.live.as_mut().unwrap();
    let panel = live.panel.as_mut().unwrap();
    let IdentityRecord::PanelProof { np, tp, .. } = panel
        .prove(&mut live.carrier.to_panel, &mut e.report)
        .unwrap()
    else {
        panic!("not the expected Panel test step")
    };
    let local = panel.awaiting.as_ref().unwrap();
    // Same synthetic signer and locally constructed T, but a signature for
    // the final-result domain is not a PanelProof.
    let wrong = local
        .transcript
        .identity_result_input(&local.p, &[0; 64])
        .unwrap();
    let p = sign(&f.panel_app, wrong.as_bytes());
    assert!(verify(&f.panel_app.verifying_key(), wrong.as_bytes(), &p).is_ok());
    send(
        &mut panel.end.tls,
        &mut live.carrier.to_agent,
        &IdentityRecord::PanelProof { np, tp, p },
        Flight::Record,
        panel.end.deadline,
    )
    .unwrap();
    live.next = Step::AgentProof;
    rejects(&mut e, Failure::Proof, [1, 0, 0], [1, 0, 0, 0]);
}

#[test]
fn well_framed_bad_a_or_r_and_protected_close_are_not_success() {
    let f = Fixture::new(Revoked::None);
    let mut e = begin(&f, "invalid-a", false, PORT);
    steps(&mut e, 2);
    let live = e.live.as_mut().unwrap();
    send(
        &mut live.agent.end.tls,
        &mut live.carrier.to_panel,
        &IdentityRecord::NodeProof { a: [0; 64] },
        Flight::Final,
        live.agent.end.deadline,
    )
    .unwrap();
    live.next = Step::PanelResult;
    rejects(&mut e, Failure::Proof, [1, 0, 0], [1, 1, 0, 0]);

    let mut e = begin(&f, "invalid-r", false, PORT);
    steps(&mut e, 3);
    let live = e.live.as_mut().unwrap();
    let panel = live.panel.as_mut().unwrap();
    send(
        &mut panel.end.tls,
        &mut live.carrier.to_agent,
        &IdentityRecord::IdentityResult { r: [0; 64] },
        Flight::Final,
        panel.end.deadline,
    )
    .unwrap();
    live.next = Step::AgentObserve;
    rejects(&mut e, Failure::Proof, [1, 1, 0], [1, 1, 1, 0]);
}

#[derive(Clone, Copy)]
enum Malformed {
    TrailingByte,
    Duplicate,
    Partial,
}

fn send_malformed_node_flight(e: &mut Exchange<'_>, malformed: Malformed) {
    let live = e.live.as_mut().unwrap();
    let a = live
        .agent
        .prove(&mut live.carrier.to_agent, &mut e.report)
        .unwrap();
    let mut plain = encode_frame(&a).unwrap();
    match malformed {
        Malformed::TrailingByte => plain.push(0),
        Malformed::Duplicate => plain.extend(encode_frame(&a).unwrap()),
        Malformed::Partial => plain.truncate(plain.len() - 1),
    }
    // A fixed, malformed local fixture flight only. Still protected by real
    // rustls, including the close alert; no bypass of the receiving parser.
    let source = &mut live.agent.end.tls;
    let carrier = &mut live.carrier.to_panel;
    source.writer().write_all(&plain).unwrap();
    source.send_close_notify();
    for _ in 0..4 {
        if !source.wants_write() {
            break;
        }
        assert_ne!(source.write_tls(carrier).unwrap(), 0);
    }
    assert!(!source.wants_write());
    carrier.flush().unwrap();
    live.next = Step::PanelResult;
}

#[test]
fn protected_node_proof_cannot_hide_duplicate_trailing_or_partial_plaintext() {
    for (bad, reason) in [
        (Malformed::TrailingByte, Failure::Trailing),
        (Malformed::Duplicate, Failure::Trailing),
        (Malformed::Partial, Failure::Format),
    ] {
        let f = Fixture::new(Revoked::None);
        let mut e = begin(&f, "malformed-a-flight", true, PORT);
        steps(&mut e, 2);
        send_malformed_node_flight(&mut e, bad);
        rejects(&mut e, reason, [1, 1, 0], [1, 1, 0, 0]);
    }
}

#[test]
fn bare_transport_eof_after_valid_a_cannot_trigger_r() {
    let f = Fixture::new(Revoked::None);
    let mut e = begin(&f, "client-alert-lost", false, PORT);
    steps(&mut e, 3);
    e.live
        .as_mut()
        .unwrap()
        .carrier
        .to_panel
        .lose_alert_at_eof();
    rejects(
        &mut e,
        Failure::UnauthenticatedClose,
        [1, 1, 0],
        [1, 1, 1, 0],
    );
}

#[test]
fn final_flush_failure_prohibits_panel_observation() {
    let f = Fixture::new(Revoked::None);
    let mut e = begin(&f, "panel-flush-failed", false, PORT);
    steps(&mut e, 3);
    e.live.as_mut().unwrap().carrier.to_agent.fail_flush = true;
    rejects(&mut e, Failure::TransportLimit, [1, 1, 1], [1, 1, 1, 0]);
}

#[test]
fn loss_after_real_panel_flush_is_a_panel_only_observation() {
    let f = Fixture::new(Revoked::None);
    for keep_result in [false, true] {
        let mut e = begin(&f, "last-flight-lost", false, PORT);
        steps(&mut e, 5);
        let carrier = &mut e.live.as_mut().unwrap().carrier.to_agent;
        if keep_result {
            carrier.lose_alert_at_eof();
        } else {
            carrier.discard();
            carrier.eof = true;
        }
        assert_eq!(e.advance(), Err(Failure::UnauthenticatedClose));
        assert!(e.live.is_none());
        assert_eq!(e.report.signed, [1, 1, 1]);
        assert_eq!(e.report.flushed, [1, 1, 1, 1]);
        assert_eq!(e.report.panel.as_ref().unwrap().side, Side::Panel);
        assert!(e.report.agent.is_none());
        assert_eq!(e.advance(), Err(Failure::Order));
    }
}

#[test]
fn independent_local_clocks_allow_only_inclusive_sixty_second_skew() {
    let f = Fixture::new(Revoked::None);
    for (agent_fast, delta) in [(true, 60), (false, 60), (true, 61), (false, 61)] {
        f.agent_time
            .store(NOW + if agent_fast { delta } else { 0 }, Ordering::Release);
        f.panel_time
            .store(NOW + if agent_fast { 0 } else { delta }, Ordering::Release);
        let mut e = begin(&f, "skew", false, PORT);
        if delta == 60 {
            steps(&mut e, 5);
            both(&mut e, "skew");
        } else {
            steps(&mut e, 1);
            rejects(&mut e, Failure::Clock, [0, 0, 0], [1, 0, 0, 0]);
        }
    }

    f.agent_time.store(NOW, Ordering::Release);
    f.panel_time.store(NOW, Ordering::Release);
    let mut e = begin(&f, "skew-at-p", false, PORT);
    steps(&mut e, 2);
    f.agent_time.store(NOW + 61, Ordering::Release);
    rejects(&mut e, Failure::Clock, [1, 0, 0], [1, 1, 0, 0]);
}

#[test]
fn only_the_service_leaf_reaches_expiry_at_each_critical_local_check() {
    let f = Fixture::new(Revoked::None);
    let until = f.isolated_service_boundary();
    let reset = || {
        f.agent_time.store(until - 1, Ordering::Release);
        f.panel_time.store(until - 1, Ordering::Release);
    };
    reset();
    let mut valid = begin(&f, "before-expiry", true, PORT);
    steps(&mut valid, 5);
    both(&mut valid, "before-expiry");
    for (count, clock, signed, flushed) in [
        (1, &f.panel_time, [0, 0, 0], [1, 0, 0, 0]),
        (2, &f.agent_time, [1, 0, 0], [1, 1, 0, 0]),
        (3, &f.panel_time, [1, 1, 0], [1, 1, 1, 0]),
    ] {
        reset();
        let mut e = begin(&f, "expiry-before-local", true, PORT);
        steps(&mut e, count);
        clock.store(until, Ordering::Release);
        rejects(&mut e, Failure::Material, signed, flushed);
    }
    reset();
    let mut e = begin(&f, "agent-expiry-after-panel-fact", true, PORT);
    steps(&mut e, 5);
    f.agent_time.store(until, Ordering::Release);
    assert_eq!(e.advance(), Err(Failure::Material));
    assert!(e.live.is_none() && e.report.panel.is_some() && e.report.agent.is_none());
}

#[test]
fn cumulative_deadline_and_rollback_fail_after_tls_without_new_observations() {
    let f = Fixture::new(Revoked::None);
    let mut e = begin(&f, "deadline-after-a", false, PORT);
    steps(&mut e, 3);
    let end = &mut e.live.as_mut().unwrap().panel.as_mut().unwrap().end;
    end.deadline = Instant::now();
    rejects(&mut e, Failure::Deadline, [1, 1, 0], [1, 1, 1, 0]);

    let mut e = begin(&f, "clock-rollback-after-p", false, PORT);
    steps(&mut e, 2);
    f.agent_time.store(NOW - 1, Ordering::Release);
    rejects(&mut e, Failure::Clock, [1, 0, 0], [1, 1, 0, 0]);
}

#[test]
fn panel_local_expiry_after_flush_does_not_decide_agent_delivery_or_success() {
    let f = Fixture::new(Revoked::None);
    let until = f.isolated_service_boundary();
    for deliver in [false, true] {
        f.agent_time.store(until - 1, Ordering::Release);
        f.panel_time.store(until - 1, Ordering::Release);
        let mut e = begin(&f, "panel-final-local-expiry", false, PORT);
        steps(&mut e, 4);
        f.panel_time.store(until, Ordering::Release);
        steps(&mut e, 1);
        assert!(e.report.panel.is_none() && e.report.agent.is_none());
        assert_eq!(e.report.panel_final_failure, Some(Failure::Material));
        let live = e.live.as_mut().unwrap();
        assert!(live.panel.is_none()); // Panel has already ended.
        if deliver {
            assert_eq!(e.advance(), Ok(Progress::Ended));
            assert_eq!(e.report.agent.as_ref().unwrap().side, Side::Agent);
        } else {
            live.carrier.to_agent.discard();
            live.carrier.to_agent.eof = true;
            assert_eq!(e.advance(), Err(Failure::UnauthenticatedClose));
            assert!(e.report.agent.is_none());
        }
        assert!(e.live.is_none() && e.report.panel.is_none());
        assert_eq!(e.report.signed, [1, 1, 1]);
        assert_eq!(e.report.flushed, [1, 1, 1, 1]);
    }
}

#[test]
fn final_skew_rechecks_are_local_and_keep_already_flushed_delivery_independent() {
    let f = Fixture::new(Revoked::None);
    let mut e = begin(&f, "agent-final-skew", false, PORT);
    steps(&mut e, 5);
    f.agent_time.store(NOW + 61, Ordering::Release);
    assert_eq!(e.advance(), Err(Failure::Clock));
    assert!(e.live.is_none() && e.report.panel.is_some() && e.report.agent.is_none());

    f.agent_time.store(NOW, Ordering::Release);
    let mut e = begin(&f, "panel-final-skew", false, PORT);
    steps(&mut e, 4);
    f.panel_time.store(NOW + 61, Ordering::Release);
    steps(&mut e, 1);
    assert_eq!(e.report.panel_final_failure, Some(Failure::Clock));
    assert_eq!(e.advance(), Ok(Progress::Ended));
    assert!(e.live.is_none() && e.report.panel.is_none() && e.report.agent.is_some());
}
