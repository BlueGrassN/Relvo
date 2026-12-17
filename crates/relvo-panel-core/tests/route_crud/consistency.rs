use super::*;

#[tokio::test]
async fn route_limit_suspends_listener_until_usage_is_reduced() {
    use relvo_panel_core::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};
    let w = setup(PolicySpec::default()).await;
    let mut req = make_req(w.ws, w.group_in, "18100");
    req.traffic_limit_bytes = Some(100);
    let svc = w.routes();
    let id = svc.create(&req, None).await.unwrap().id;
    let x = svc
        .adjust_traffic(
            id,
            &TrafficAdjustRequest {
                delta_bytes: Some(100),
                reset_used: None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(x.lifecycle_state, RouteLifecycleState::QuotaExceeded);
    relvo_panel_core::services::lifecycle::LifecycleService::new(w.db.clone())
        .run_sweep(chrono::Utc::now())
        .await
        .unwrap();
    let y = svc.get(id).await.unwrap();
    let snap = DbSnapshotSource::new(w.db.clone(), "audit")
        .preview(w.node_in)
        .await
        .unwrap();
    assert_eq!(y.lifecycle_state, RouteLifecycleState::QuotaExceeded);
    assert_eq!(snap.rules.len(), 1);
    assert_eq!(snap.rules[0].targets.len(), 0);
    let reset = svc
        .adjust_traffic(
            id,
            &TrafficAdjustRequest {
                delta_bytes: None,
                reset_used: Some(true),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(reset.lifecycle_state, RouteLifecycleState::Active);
    w.close().await;
}
#[tokio::test]
async fn expired_route_renews_from_today_and_rejects_past_expiry() {
    use relvo_panel_core::entity::route;
    use relvo_panel_core::hub::{SnapshotSource, snapshot_db::DbSnapshotSource};
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let id = svc
        .create(&make_req(w.ws, w.group_in, "18100"), None)
        .await
        .unwrap()
        .id;
    let now = chrono::Utc::now();
    route::ActiveModel {
        id: Set(id),
        expires_at: Set(Some(now - chrono::Duration::days(40))),
        lifecycle_state: Set(RouteLifecycleState::ExpiredSuspended),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    let x = svc
        .extend(
            id,
            &RouteExtendRequest {
                extend_days: Some(30),
                expires_at: None,
            },
            None,
        )
        .await
        .unwrap();
    let snap = DbSnapshotSource::new(w.db.clone(), "audit")
        .preview(w.node_in)
        .await
        .unwrap();
    assert_eq!(x.lifecycle_state, RouteLifecycleState::Active);
    assert_eq!((x.expires_at.unwrap() - now).num_days(), 30);
    assert_eq!(snap.rules.len(), 1);
    assert_eq!(snap.rules[0].targets.len(), 1);
    let past = RouteExtendRequest {
        extend_days: None,
        expires_at: Some(now),
    };
    assert_eq!(
        svc.extend(id, &past, None).await.unwrap_err().code,
        ErrorCode::ValidationFailed
    );
    assert_eq!(svc.get(id).await.unwrap().expires_at, x.expires_at);
    w.close().await;
}

#[tokio::test]
async fn revision_rejects_stale_patch_but_allows_counter_changes() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let created = svc
        .create(&make_req(w.ws, w.group_in, "18101"), None)
        .await
        .unwrap();
    let id = created.id;
    svc.adjust_traffic(
        id,
        &TrafficAdjustRequest {
            delta_bytes: Some(1),
            reset_used: None,
        },
        None,
    )
    .await
    .unwrap();
    let patch = RouteUpdateRequest {
        expected_config_revision: Some(created.config_revision.clone()),
        remark: Some("first edit".to_owned()),
        ..Default::default()
    };
    let edited = svc.update(id, &patch, None).await.unwrap();
    assert_ne!(created.config_revision, edited.config_revision);
    let stale = RouteUpdateRequest {
        remark: Some("stale".to_owned()),
        ..patch
    };
    assert_eq!(
        svc.update(id, &stale, None).await.unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(svc.get(id).await.unwrap().remark, "first edit");
    w.close().await;
}

#[tokio::test]
async fn grant_events_identify_workspace_and_cycle_changes_preserve_usage() {
    use relvo_panel_core::dto::quota::QuotaPolicyUpdateRequest;
    let w = setup(PolicySpec::default()).await;
    let svc = w.quotas();
    let mut events = w.state.event_bus.subscribe();
    svc.reset_grant(w.grant_id, &QuotaGrantResetRequest {}, None)
        .await
        .unwrap();
    svc.extend_grant(
        w.grant_id,
        &QuotaGrantExtendRequest {
            extend_days: Some(60),
            expires_at: None,
        },
        None,
    )
    .await
    .unwrap();
    adjust_ok(&svc, w.grant_id, 100).await;
    for action in ["reset", "extended", "adjusted"] {
        let event = events.try_recv().unwrap();
        assert_eq!(event.event_type, "quota.grant_changed");
        assert_eq!(event.payload["workspace_id"], w.ws.to_string());
        assert_eq!(event.payload["action"], action);
    }
    let now = chrono::Utc::now();
    quota_grant::ActiveModel {
        id: Set(w.grant_id),
        reset_at: Set(Some(now - chrono::Duration::days(1))),
        ..Default::default()
    }
    .update(&w.db)
    .await
    .unwrap();
    for cycle in [ResetCycle::None, ResetCycle::Rolling30d] {
        let patch = QuotaPolicyUpdateRequest {
            reset_cycle: Some(cycle),
            ..Default::default()
        };
        svc.update_policy(w.policy_id, &patch, None).await.unwrap();
        let grant = quota_grant::Entity::find_by_id(w.grant_id)
            .one(&w.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(grant.used_bytes, 100);
        if cycle == ResetCycle::None {
            assert!(grant.reset_at.is_none());
        } else {
            assert!(grant.reset_at.unwrap() > now + chrono::Duration::days(29));
        }
    }
    w.close().await;
}

#[tokio::test]
async fn lowering_limit_closes_listener_and_usage_edits_respect_manual_pause() {
    let w = setup(PolicySpec::default()).await;
    let svc = w.routes();
    let id = svc
        .create(&make_req(w.ws, w.group_in, "18105"), None)
        .await
        .unwrap()
        .id;
    svc.adjust_traffic(
        id,
        &TrafficAdjustRequest {
            delta_bytes: Some(12),
            reset_used: None,
        },
        None,
    )
    .await
    .unwrap();
    let patch = RouteUpdateRequest {
        traffic_limit_bytes: Some(Some(10)),
        ..Default::default()
    };
    assert_eq!(
        svc.update(id, &patch, None).await.unwrap().lifecycle_state,
        RouteLifecycleState::QuotaExceeded
    );
    svc.suspend(id, None).await.unwrap();
    assert_eq!(
        svc.resume(id, None).await.unwrap_err().code,
        ErrorCode::QuotaExceeded
    );
    svc.suspend(id, None).await.unwrap();
    let zeroed = svc
        .adjust_traffic(
            id,
            &TrafficAdjustRequest {
                delta_bytes: None,
                reset_used: Some(true),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(zeroed.lifecycle_state, RouteLifecycleState::Suspended);
    assert_eq!(
        svc.resume(id, None).await.unwrap().lifecycle_state,
        RouteLifecycleState::Active
    );
    w.close().await;
}

#[tokio::test]
async fn batch_refreshes_listeners_once_in_an_uncontended_transaction() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    for mode in [BatchMode::Atomic, BatchMode::BestEffort] {
        let w = setup(PolicySpec::default()).await;
        let mut db = w.db.clone();
        let reads = Arc::new(AtomicUsize::new(0));
        let statements = Arc::new(AtomicUsize::new(0));
        let metric = (reads.clone(), statements.clone());
        db.set_metric_callback(move |info| {
            metric.1.fetch_add(1, Ordering::Relaxed);
            if info.statement.sql.contains(" FROM \"route\"")
                && !info.statement.sql.contains(" WHERE ")
            {
                metric.0.fetch_add(1, Ordering::Relaxed);
            }
        });
        let svc = RouteService::new(db);
        let count = std::env::var("RELVO_TEST_BATCH_SIZE")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(20);
        let items = (18000..19000)
            .filter(|port| *port != 18080)
            .map(|port| make_req(w.ws, w.group_in, &port.to_string()))
            .chain(std::iter::once(make_req(w.ws, w.group_hybrid, "19000")))
            .take(count)
            .collect();
        let started = std::time::Instant::now();
        let result = svc
            .batch(&BatchRoutesRequest { mode, items }, None)
            .await
            .unwrap();
        assert!(result.results.iter().all(|r| r.ok));
        let loads = reads.load(Ordering::Relaxed);
        eprintln!(
            "mode={mode:?} rows={} queries={} full_reads={loads} elapsed={:?}",
            result.results.len(),
            statements.load(Ordering::Relaxed),
            started.elapsed()
        );
        assert_eq!(loads, 1);
        drop(svc);
        w.close().await;
    }
}

#[tokio::test]
async fn best_effort_rechecks_competing_writes_between_commits() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct CreateAfterCommit {
        routes: RouteService,
        item: RouteCreateRequest,
        first: AtomicBool,
    }
    #[async_trait]
    impl EventBus for CreateAfterCommit {
        async fn publish(&self, _: PanelEvent) -> Result<(), ApiError> {
            if self.first.swap(false, Ordering::Relaxed) {
                self.routes.create(&self.item, None).await.unwrap();
            }
            Ok(())
        }
        fn subscribe(&self) -> broadcast::Receiver<PanelEvent> {
            broadcast::channel(1).1
        }
    }
    for separate_connection in [false, true] {
        let mut w = setup(PolicySpec::default()).await;
        let db = if separate_connection {
            connect_sqlite(&format!("sqlite://{}", w.path.display()))
                .await
                .unwrap()
        } else {
            w.db.clone()
        };
        let next = make_req(w.ws, w.group_in, "18102");
        w.state.event_bus = Arc::new(CreateAfterCommit {
            routes: RouteService::new(db),
            item: next.clone(),
            first: AtomicBool::new(true),
        });
        let response = w
            .routes()
            .batch(
                &BatchRoutesRequest {
                    mode: BatchMode::BestEffort,
                    items: vec![make_req(w.ws, w.group_in, "18101"), next],
                },
                None,
            )
            .await
            .unwrap();
        assert!(response.results[0].ok);
        assert_eq!(
            response.results[1].error.as_ref().unwrap().code,
            ErrorCode::Conflict
        );
        w.close().await;
    }
}
