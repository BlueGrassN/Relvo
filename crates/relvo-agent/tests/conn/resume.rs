//! A failed initial snapshot leaves the TCP connection open on the panel.
use super::*;
use relvo_proto::v1::ErrorDetail;
use tokio::time::timeout;

async fn resume_on(
    listener: &TcpListener,
    key: &VerifyingKey,
    nonce: u8,
) -> (WsConnection, ResumeCheck) {
    let (tcp, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut ws = WsConnection::server_handshake(Box::new(tcp), 1 << 20)
        .await
        .unwrap();
    send_env(
        &mut ws,
        &envelope(Payload::Challenge(Challenge {
            nonce: vec![nonce; 32],
            server_unix: now_unix(),
            cluster_epoch: EPOCH.into(),
        })),
    )
    .await;
    assert!(matches!(
        recv_env(&mut ws).await.unwrap().payload,
        Some(Payload::AuthResponse(_))
    ));
    send_env(
        &mut ws,
        &envelope(Payload::AuthResult(AuthResult {
            accepted: true,
            reason: String::new(),
            panel_public_key_hex: public_key_to_hex(key),
            cluster_epoch: EPOCH.into(),
        })),
    )
    .await;
    let Some(Payload::ResumeCheck(check)) = recv_env(&mut ws).await.unwrap().payload else {
        panic!("expected resume before reports")
    };
    (ws, check)
}

#[tokio::test]
async fn unavailable_snapshot_reconnects_without_dropping_queued_reports() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Endpoint::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let panel = generate_keypair().unwrap().verifying_key();
    let handler = Arc::new(CollectingHandler::default());
    let control = Arc::new(ControlLoop::with_jitter(
        test_identity(),
        ConnConfig {
            heartbeat_interval: None,
            backoff: Backoff {
                base: Duration::from_millis(15),
                cap: Duration::from_millis(60),
            },
            ..ConnConfig::default()
        },
        Arc::new(TcpControlDialer::direct()),
        handler.clone(),
        Arc::new(StaticResumeState(ResumeState {
            cluster_epoch: EPOCH.into(),
            config_version: 3,
            snapshot_hash: vec![9; 32],
            crl_version: 2,
        })),
        Arc::new(|| 1.0),
        vec![endpoint],
        Vec::new(),
        Vec::new(),
        Some(panel),
        EPOCH.into(),
    ));
    let link = control.link();
    let report = envelope(Payload::DiagProgressEvent(DiagProgressEvent {
        task_id: "queued".into(),
        ..Default::default()
    }));
    assert!(link.sender().try_send(report.clone()).unwrap());
    let task = tokio::spawn(control.run());
    let (mut first, initial) = resume_on(&listener, &panel, 1).await;
    let unavailable = envelope(Payload::ErrorDetail(ErrorDetail {
        code: "snapshot_unavailable".into(),
        ..Default::default()
    }));
    send_env(&mut first, &unavailable).await;
    // Leave the peer open. The agent has to initiate recovery.
    assert!(
        timeout(Duration::from_secs(2), first.recv_message())
            .await
            .expect("agent stalled after failed resume")
            .is_err()
    );
    let (mut next, retried) = resume_on(&listener, &panel, 2).await;
    assert_eq!(initial, retried);
    send_env(
        &mut next,
        &envelope(Payload::UpToDate(UpToDate {
            config_version: initial.config_version,
            crl_version: initial.crl_version,
        })),
    )
    .await;
    assert_eq!(recv_env(&mut next).await, Some(report));
    // In steady state an explicit re-sync already has its own retry timer.
    send_env(&mut next, &unavailable).await;
    wait_until("steady error forwarded", || {
        handler.envelopes.lock().unwrap().contains(&unavailable)
    })
    .await;
    assert_eq!(*handler.states.lock().unwrap(), [true, false, true]);
    link.stop();
    timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
