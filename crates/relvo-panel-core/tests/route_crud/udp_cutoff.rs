use super::*;
use relvo_panel_core::entity::route;

fn rejected(error: &ApiError) {
    assert_eq!(error.code, ErrorCode::ValidationFailed);
    assert!(error.params.contains_key("cutoff_mode_override"));
}

#[tokio::test]
async fn udp_hard_cut_rejected_before_publishing_and_old_rules_can_be_repaired() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    for (protocol, port) in [(Protocol::Udp, "18100"), (Protocol::TcpUdp, "18101")] {
        let mut req = make_req(w.ws, w.group_in, port);
        req.protocol = protocol;
        req.cutoff_mode_override = Some(CutoffMode::HardCut);
        let before = node_version(&w.db, w.node_in).await;
        rejected(&svc.create(&req, None).await.unwrap_err());
        assert_eq!(node_version(&w.db, w.node_in).await, before);

        req.hops = vec![hop(0, w.node_egress, "egress.example:9002")];
        let err = svc.create(&req, None).await.unwrap_err();
        assert_eq!(err.message, relvo_proto::SIGNED_TUNNEL_UDP_UNAVAILABLE);
        req.hops.clear();

        // A protocol-only patch must also check an existing TCP override.
        req.protocol = Protocol::Tcp;
        let saved = svc.create(&req, None).await.unwrap();
        let mut update = RouteUpdateRequest {
            protocol: Some(protocol),
            ..Default::default()
        };
        let before = node_version(&w.db, w.node_in).await;
        rejected(&svc.update(saved.id, &update, None).await.unwrap_err());
        assert_eq!(node_version(&w.db, w.node_in).await, before);
        assert_eq!(svc.get(saved.id).await.unwrap().protocol, Protocol::Tcp);
        update.cutoff_mode_override = Some(Some(CutoffMode::GracefulDrain));
        let udp = svc.update(saved.id, &update, None).await.unwrap();
        assert_eq!(udp.protocol, protocol);

        update.cutoff_mode_override = Some(Some(CutoffMode::HardCut));
        update.protocol = None;
        rejected(&svc.update(saved.id, &update, None).await.unwrap_err());
        update.protocol = Some(Protocol::Tcp);
        rejected(&svc.update(saved.id, &update, None).await.unwrap_err());

        svc.suspend(saved.id, None).await.unwrap();
        // Recreate an old persisted UDP rule without bypassing the resume check.
        route::ActiveModel {
            id: Set(saved.id),
            cutoff_mode_override: Set(Some(CutoffMode::HardCut)),
            ..Default::default()
        }
        .update(&w.db)
        .await
        .unwrap();
        rejected(&svc.resume(saved.id, None).await.unwrap_err());
        update.protocol = None;
        update.cutoff_mode_override = Some(Some(CutoffMode::GracefulDrain));
        svc.update(saved.id, &update, None).await.unwrap();
        let repaired = svc.resume(saved.id, None).await.unwrap();
        assert_eq!(repaired.protocol, protocol);
        assert_eq!(
            repaired.cutoff_mode_override,
            Some(CutoffMode::GracefulDrain)
        );
    }
    w.close().await;
}
