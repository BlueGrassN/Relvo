//! A missing initial CRL must be retried without pushing zero on every heartbeat.

use super::*;
use relvo_panel_core::services::ca::crl::verify_crl_update;

async fn full(agent: &mut Agent, crl_version: u64) {
    assert!(matches!(
        resume(agent, "stale-epoch", 0, vec![], crl_version).await,
        Payload::FullSnapshot(_)
    ));
}

async fn heartbeat(agent: &Agent, crl_version: u64) {
    send(
        agent,
        Payload::Heartbeat(Heartbeat {
            crl_version,
            ..Default::default()
        }),
    )
    .await;
}

pub(super) async fn signed(agent: &mut Agent, world: &World, version: u64) {
    let Payload::CrlUpdate(update) = next_payload(&mut agent.out_rx).await else {
        panic!("expected a signed CRL before the next snapshot");
    };
    assert_eq!(update.crl_version, version);
    verify_crl_update(&world.panel_key.verifying_key(), &update, EPOCH).expect("valid CRL");
}

#[tokio::test]
async fn heartbeat_recovers_missed_zero_once_per_session() {
    let world = make_world(HubLimits::default());
    world.crl.version.store(0, Ordering::SeqCst);
    world.crl.unavailable.store(true, Ordering::SeqCst);
    let mut agent = connect(&world).await;
    full(&mut agent, 0).await;
    heartbeat(&agent, 0).await;
    // The reply to a second resume proves the unavailable heartbeat ran.
    full(&mut agent, 0).await;
    world.crl.unavailable.store(false, Ordering::SeqCst);
    let mut other = connect(&world).await;
    // A heartbeat alone must not consume a seed for either connection.
    heartbeat(&other, 0).await;
    full(&mut other, 0).await;
    signed(&mut other, &world, 0).await;
    heartbeat(&agent, 0).await;
    signed(&mut agent, &world, 0).await;
    for session in [&mut agent, &mut other] {
        heartbeat(session, 0).await;
        full(session, 0).await;
        // Ordered snapshots detect duplicate pushes without a timed sleep.
        full(session, 0).await;
    }
}

#[tokio::test]
async fn repeated_resume_can_seed_before_the_first_healthy_heartbeat() {
    let world = make_world(HubLimits::default());
    world.crl.version.store(0, Ordering::SeqCst);
    world.crl.unavailable.store(true, Ordering::SeqCst);
    let mut agent = connect(&world).await;
    full(&mut agent, 0).await;
    world.crl.unavailable.store(false, Ordering::SeqCst);
    full(&mut agent, 0).await;
    signed(&mut agent, &world, 0).await;
    heartbeat(&agent, 0).await;
    full(&mut agent, 0).await;
}

#[tokio::test]
async fn initial_seed_never_downgrades_or_suppresses_newer_revocations() {
    let world = make_world(HubLimits::default());
    world.crl.version.store(0, Ordering::SeqCst);
    world.crl.unavailable.store(true, Ordering::SeqCst);
    let mut agent = connect(&world).await;
    full(&mut agent, 0).await;
    world.crl.unavailable.store(false, Ordering::SeqCst);
    heartbeat(&agent, 2).await;
    full(&mut agent, 2).await;
    world.crl.version.store(3, Ordering::SeqCst);
    heartbeat(&agent, 2).await;
    signed(&mut agent, &world, 3).await;
    heartbeat(&agent, 3).await;
    full(&mut agent, 3).await;
}

#[tokio::test]
async fn restored_nonzero_crl_retries_once_and_never_replaces_a_higher_version() {
    let world = make_world(HubLimits::default());
    world.crl.version.store(7, Ordering::SeqCst);
    world.crl.unavailable.store(true, Ordering::SeqCst);
    let mut agent = connect(&world).await;
    full(&mut agent, 7).await;
    world.crl.unavailable.store(false, Ordering::SeqCst);
    heartbeat(&agent, 7).await;
    signed(&mut agent, &world, 7).await;
    heartbeat(&agent, 7).await;
    full(&mut agent, 7).await;
    full(&mut agent, 7).await;
    // A fresh connection with the same epoch and version needs no seed.
    let mut same = connect(&world).await;
    assert!(matches!(
        resume(&mut same, EPOCH, 0, vec![], 7).await,
        Payload::FullSnapshot(_)
    ));
    full(&mut same, 7).await;
    // The agent retained a newer list than the archive. No old list may
    // be queued, even during a full replay from a different epoch.
    let mut newer = connect(&world).await;
    full(&mut newer, 8).await;
    heartbeat(&newer, 8).await;
    full(&mut newer, 8).await;
}

#[tokio::test]
async fn signature_refresh_is_independent_of_configuration_and_retries_failed_reads() {
    let world = make_world(HubLimits::default());
    let mut agent = connect(&world).await;
    let snap = NodeSnapshot::new(EPOCH, 3, vec![sample_rule("r1", 3)], vec![]);
    world.snapshots.set(agent.node_id, snap.clone());
    let digest = snap.full_hash.to_vec();
    assert!(matches!(
        resume(&mut agent, EPOCH, 0, vec![], 1).await,
        Payload::FullSnapshot(_)
    ));
    heartbeat(&agent, 1).await;
    send(
        &agent,
        Payload::ResumeCheck(ResumeCheck {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: digest.clone(),
            crl_version: 1,
            protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
            refresh_crl: true,
        }),
    )
    .await;
    assert!(matches!(
        next_payload(&mut agent.out_rx).await,
        Payload::UpToDate(_)
    ));
    signed(&mut agent, &world, 1).await;
    assert_eq!(world.crl.reads.load(Ordering::SeqCst), 1);
    world.crl.unavailable.store(true, Ordering::SeqCst);
    send(
        &agent,
        Payload::Heartbeat(Heartbeat {
            crl_version: 1,
            refresh_crl: true,
            ..Default::default()
        }),
    )
    .await;
    assert!(matches!(
        resume(&mut agent, EPOCH, 3, digest.clone(), 1).await,
        Payload::UpToDate(_)
    ));
    world.crl.unavailable.store(false, Ordering::SeqCst);
    heartbeat(&agent, 1).await;
    signed(&mut agent, &world, 1).await;
    let count = world.crl.reads.load(Ordering::SeqCst);
    heartbeat(&agent, 1).await;
    assert!(matches!(
        resume(&mut agent, EPOCH, 3, digest, 1).await,
        Payload::UpToDate(_)
    ));
    assert_eq!(world.crl.reads.load(Ordering::SeqCst), count);
    world.crl.version.store(2, Ordering::SeqCst);
    heartbeat(&agent, 1).await;
    signed(&mut agent, &world, 2).await;
}
