use super::*;

#[tokio::test]
async fn udp_and_dual_rules_publish_explicit_cutoffs_across_protocol_changes() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    for (protocol, port) in [(Protocol::Udp, "18100"), (Protocol::TcpUdp, "18101")] {
        let mut req = make_req(w.ws, w.group_in, port);
        req.protocol = protocol;
        req.cutoff_mode_override = Some(CutoffMode::HardCut);
        let before = node_version(&w.db, w.node_in).await;
        let saved = svc.create(&req, None).await.unwrap();
        assert_eq!(saved.cutoff_mode_override, Some(CutoffMode::HardCut));
        assert!(node_version(&w.db, w.node_in).await > before);
        let mut update = RouteUpdateRequest {
            protocol: Some(Protocol::Tcp),
            ..Default::default()
        };
        let tcp = svc.update(saved.id, &update, None).await.unwrap();
        assert_eq!(tcp.cutoff_mode_override, Some(CutoffMode::HardCut));
        update.protocol = Some(protocol);
        update.cutoff_mode_override = Some(Some(CutoffMode::GracefulDrain));
        let udp = svc.update(saved.id, &update, None).await.unwrap();
        assert_eq!(udp.protocol, protocol);
        assert_eq!(udp.cutoff_mode_override, Some(CutoffMode::GracefulDrain));
        update.cutoff_mode_override = Some(Some(CutoffMode::HardCut));
        svc.update(saved.id, &update, None).await.unwrap();
        svc.suspend(saved.id, None).await.unwrap();
        let restored = svc.resume(saved.id, None).await.unwrap();
        assert_eq!(restored.cutoff_mode_override, Some(CutoffMode::HardCut));
    }
    w.close().await;
}
