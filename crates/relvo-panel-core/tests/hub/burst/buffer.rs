//! Keep status errors and `ResumeCheck` replies in stream order across
//! more reports than fit in one default inbound channel.
use super::*;

#[tokio::test]
async fn mixed_control_frames_keep_commit_and_error_order() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let f = Fixture::new().await;
        f.stage(140).await;
        let mut ws = f.connect().await;
        let full = f.full(resume(&mut ws, 0, &[]).await, 140);
        let version = full.config_version;
        report(&mut ws, f.node, &full.rules[..139]).await;
        let mut later = status(f.node, &full.rules[0]);
        later.version += 1;
        write(&mut ws, Payload::RouteStatusReport(later)).await;
        let mut invalid = status(f.node, &full.rules[1]);
        invalid.actual_listen_port = u32::MAX;
        write(&mut ws, Payload::RouteStatusReport(invalid)).await;
        let mut large = envelope(
            Payload::RouteStatusReport(status(f.node, &full.rules[139])),
            "",
            "",
        );
        large.msg_id = "x".repeat(256 * 1024);
        ws.send(Message::Binary(large.encode_to_vec().into()))
            .await
            .unwrap();
        let mut failed = status(f.node, &full.rules[2]);
        failed.sync_state = SyncState::Failed.into();
        failed.actual_listen_port = 0;
        write(&mut ws, Payload::RouteStatusReport(failed)).await;
        report(&mut ws, f.node, &full.rules[2..3]).await;
        write(
            &mut ws,
            Payload::ResumeCheck(ResumeCheck {
                protocol_revision: relvo_proto::CONTROL_PROTOCOL_REVISION,
                cluster_epoch: EPOCH.into(),
                config_version: version,
                snapshot_hash: full.snapshot_hash.clone(),
                ..Default::default()
            }),
        )
        .await;
        let mut rejected = status(f.node, &full.rules[3]);
        rejected.node_id = Uuid::new_v4().to_string();
        write(&mut ws, Payload::RouteStatusReport(rejected)).await;

        for expected in ["route_not_bound", "invalid_port"] {
            assert!(matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == expected));
        }
        assert!(matches!(frame(&mut ws).await, Payload::UpToDate(_)));
        assert!(
            matches!(frame(&mut ws).await, Payload::ErrorDetail(e) if e.code == "node_mismatch")
        );
        f.check(140, version).await;
        f.finish(ws).await;
    })
    .await
    .expect("mixed WebSocket sequence");
}
