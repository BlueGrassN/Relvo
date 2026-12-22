use super::*;
use std::time::Duration;

fn sample(session: Uuid, probe: Uuid, operation: DiagOperation) -> Measurement {
    Measurement {
        permit: DiagThroughputPermit {
            operation: operation as i32,
            protocol: "tcp".into(),
            streams: 1,
            duration_secs: 1,
            payload_bytes: 1024,
            session_id: session.as_bytes().to_vec(),
            probe_id: probe.to_string(),
            expires_at_unix: crate::conn::now_unix() + 15,
            ..Default::default()
        },
        route: RouteDecision {
            rule_id: Uuid::new_v4(),
            hops: Vec::new(),
            target: None,
            pro_extensions: std::collections::HashMap::new(),
        },
        metrics: Arc::default(),
        peer: Uuid::new_v4(),
        listener: None,
        next: None,
        deadline: Instant::now() + Duration::from_secs(15),
    }
}

#[tokio::test]
async fn one_use_both_roles_and_revocation() {
    let state = DiagState::new();
    let registry = Arc::new(Probes::default());
    let guard = registry.guard();
    let session = registry.begin();
    let id = Uuid::new_v4();
    let send = || sample(session, id, DiagOperation::Start);
    let receive = || sample(session, Uuid::new_v4(), DiagOperation::Prepare);
    let lease = registry.reserve(send(), &state).unwrap().unwrap();
    assert!(matches!(registry.reserve(receive(), &state), Err(BUSY)));
    registry.invalidate();
    assert!(lease.run(async { Ok(()) }).await.is_err());
    assert!(matches!(registry.reserve(send(), &state), Err(INVALID)));
    assert!(registry.reserve(receive(), &state).unwrap().is_none());
    drop(lease);
    let next = || sample(session, Uuid::new_v4(), DiagOperation::Start);
    assert!(matches!(registry.reserve(next(), &state), Err(BUSY)));
    drop(guard);
    assert!(registry.reserve(next(), &state).is_err());
    let fresh = registry.begin();
    assert!(registry.reserve(next(), &state).is_err());
    let job = registry
        .reserve(sample(fresh, id, DiagOperation::Start), &state)
        .unwrap()
        .unwrap();
    drop(registry.guard());
    assert!(job.run(async { Ok(()) }).await.is_err());
}

#[tokio::test]
async fn stale_reservations_do_not_hold_the_receiver_slot() {
    let state = DiagState::new();
    let probes = Arc::new(Probes::default());
    let id = probes.begin();
    let mut incoming = sample(id, Uuid::new_v4(), DiagOperation::Prepare);
    incoming.deadline = Instant::now() + Duration::from_millis(10);
    assert!(probes.reserve(incoming, &state).unwrap().is_none());
    tokio::time::sleep(Duration::from_millis(30)).await;
    let outgoing = sample(id, Uuid::new_v4(), DiagOperation::Start);
    assert!(probes.reserve(outgoing, &state).unwrap().is_some());
}

#[tokio::test]
async fn listener_is_exclusive_and_revoked_by_updates_and_disconnects() {
    let probes = Arc::new(Probes::default());
    let guard = probes.guard();
    let session = probes.begin();
    let make = || sample(session, Uuid::new_v4(), DiagOperation::Listener);
    let first = make();
    let other = make();
    let mut revoked = probes.claim_listener(&first.permit, first.peer).unwrap();
    assert!(probes.claim_listener(&other.permit, other.peer).is_err());
    let transfer = sample(session, Uuid::new_v4(), DiagOperation::Start);
    assert!(matches!(
        probes.reserve(transfer, &DiagState::new()),
        Err(BUSY)
    ));
    probes.invalidate();
    assert!(revoked.changed().await.is_err());
    assert!(probes.claim_listener(&first.permit, first.peer).is_err());
    let mut revoked = probes.claim_listener(&other.permit, other.peer).unwrap();
    drop(guard);
    assert!(revoked.changed().await.is_err());
}
