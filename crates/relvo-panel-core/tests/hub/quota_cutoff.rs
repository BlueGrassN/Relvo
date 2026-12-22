//! Real billing commits and per-recipient signed views at the quota boundary.
use super::*;
use relvo_panel_core::dto::quota::QuotaGrantResetRequest;
use relvo_panel_core::hub::push::{delta_payload, full_payload};
use relvo_panel_core::services::{
    billing::{BillingService, IngestBatch, QueueConfig},
    lifecycle::LifecycleService,
    quota::QuotaService,
};
use relvo_proto::v1::{CutoffMode, RouteLifecycleState, rule_delta_op::Op};

struct Fixture {
    db: sea_orm::DatabaseConnection,
    path: std::path::PathBuf,
    ws: Uuid,
    group: Uuid,
    entry: Uuid,
    source: DbSnapshotSource,
}

fn key() -> String {
    public_key_to_hex(&generate_keypair().unwrap().verifying_key())
}

impl Fixture {
    async fn new() -> Self {
        let (db, path) = migrated_temp_db().await;
        let (ws, group, entry) = seed_ws_group_node(&db, &key()).await;
        let source = DbSnapshotSource::new(db.clone(), EPOCH);
        Self {
            db,
            path,
            ws,
            group,
            entry,
            source,
        }
    }

    async fn close(self) {
        drop(self.source);
        self.db.close().await.unwrap();
        std::fs::remove_file(self.path).unwrap();
    }

    async fn create(&self, extra: serde_json::Value) -> Uuid {
        let mut request = json!({
            "workspace_id": self.ws, "ingress_group_id": self.group,
            "pinned_ingress_node_id":self.entry, "protocol":"tcp", "matcher_type":"port",
            "matcher_value":"18081","targets":[{"host":"1.1.1.1","port":443}]
        });
        request
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        RouteService::new(self.db.clone())
            .create(&serde_json::from_value(request).unwrap(), None)
            .await
            .unwrap()
            .id
    }

    async fn grant(
        &self,
        mode: &str,
        total: u64,
        expires: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Uuid {
        let quota = QuotaService::new(self.db.clone());
        let policy = serde_json::from_value(json!({
            "name": Uuid::new_v4().to_string(), "traffic_limit_bytes": 0,
            "max_rules": 0, "max_ports": 0,
            "allow_direct": true, "allow_udp": true, "cutoff_mode": mode
        }))
        .unwrap();
        let policy = quota.create_policy(&policy, None).await.unwrap();
        let grant = serde_json::from_value(json!({
            "workspace_id": self.ws, "policy_id": policy.id,
            "total_bytes": total, "expires_at": expires
        }))
        .unwrap();
        quota.create_grant(&grant, None).await.unwrap().id
    }

    async fn bill(&self, route: Uuid) -> PanelEvent {
        let event = self.report(route, 1).await.unwrap();
        assert_eq!(event.event_type, "quota_exceeded");
        event
    }

    async fn report(&self, route: Uuid, sequence: u64) -> Option<PanelEvent> {
        let (tx, mut rx) = broadcast::channel(8);
        let billing = BillingService::with_parts(
            self.db.clone(),
            QueueConfig::default(),
            None,
            Some(Arc::new(CaptureBus { tx })),
        );
        let now = now_unix();
        let report = traffic_report(route, now - now.rem_euclid(3600), self.entry, sequence);
        let batch = IngestBatch::from_proto(&report).unwrap();
        billing.ingest_and_flush(self.entry, batch).await.unwrap();
        rx.try_recv().ok()
    }

    async fn view(&self, node: Uuid) -> NodeSnapshot {
        self.source
            .project(node, EPOCH, false)
            .await
            .unwrap()
            .snapshot
    }
}

fn assert_suspended(snapshot: &NodeSnapshot, id: Uuid, mode: CutoffMode) {
    // No target, tunnel credential, peer grant, or receiving authority survives.
    assert_eq!(
        snapshot.rules,
        [RuleSpec {
            rule_id: id.to_string(),
            version: snapshot.config_version,
            lifecycle_state: RouteLifecycleState::SuspendedQuota.into(),
            protocol: Protocol::Tcp.into(),
            cutoff_mode: mode.into(),
            ..Default::default()
        }]
    );
    assert_eq!(snapshot.egress_policies, [] as [EgressRulePolicy; 0]);
}

#[tokio::test]
async fn direct_route_limit_signs_the_billed_cutoff_in_full_and_delta() {
    let world = make_world(HubLimits::default());
    let hard = "hard_cut";
    let drain = "graceful_drain";
    for (policy, override_mode, expected) in [
        (None, None, hard),
        (Some(hard), None, hard),
        (Some(drain), None, drain),
        (Some(hard), Some(drain), drain),
        (Some(drain), Some(hard), hard),
    ] {
        let f = Fixture::new().await;
        let id = f
            .create(json!({"traffic_limit_bytes":100,"cutoff_mode_override":override_mode}))
            .await;
        if let Some(policy) = policy {
            f.grant(policy, 1000, None).await;
        }
        let before = f.view(f.entry).await;
        if override_mode.is_none() {
            assert_eq!(
                before.rules[0].cutoff_mode,
                i32::from(CutoffMode::Unspecified)
            );
        }
        let event = f.bill(id).await;
        assert_eq!(event.payload["cutoff_mode"], expected);
        assert_eq!(event.payload["grant_exhausted"], false);
        let after = f.view(f.entry).await;
        let mode = if expected == hard {
            CutoffMode::ForceTerminate
        } else {
            CutoffMode::KeepExisting
        };
        assert_suspended(&after, id, mode);
        assert_eq!(after.config_version, before.config_version + 1);
        let Payload::SignedDeltaBatch(delta) = delta_payload(&world.hub, &before, &after) else {
            panic!("expected delta")
        };
        verify_delta_signed(&world, &delta);
        assert!(
            delta
                .ops
                .iter()
                .any(|op| matches!(&op.op, Some(Op::Rule(rule)) if *rule == after.rules[0]))
        );
        let Payload::FullSnapshot(full) = full_payload(&world.hub, &after) else {
            panic!("expected full")
        };
        verify_full_signed(&world, &full);
        assert_eq!(full.rules, after.rules);
        f.close().await;
    }
}

#[tokio::test]
async fn exhausted_workspace_withdraws_tunnel_and_unreported_sibling_then_reopens() {
    let f = Fixture::new().await;
    let (egress, exit, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    group(&f.db, egress, "egress").await;
    seed_node_row(&f.db, exit, "exit", &key()).await;
    seed_node_row(&f.db, other, "second", &key()).await;
    add_to(&f.db, egress, exit).await;
    add_to(&f.db, f.group, other).await;
    let tunnel = f
        .create(json!({"hops":[{"hop_index":0,"node_id":exit,"scheme":"tls",
        "endpoint":"exit.example:9000"}]}))
        .await;
    let sibling = f
        .create(
            json!({"pinned_ingress_node_id":other,"matcher_value":"18082",
        "cutoff_mode_override":"hard_cut"}),
        )
        .await;
    // The expiring grant governs the cutoff even after it has been spent.
    f.grant("hard_cut", 50, None).await;
    let grant = f
        .grant(
            "graceful_drain",
            100,
            Some(chrono::Utc::now() + chrono::Duration::days(1)),
        )
        .await;
    let active = f.view(f.entry).await;
    assert!(active.rules[0].tunnel_assignment.is_some());
    assert_eq!(active.rules[0].hops[0].node_id, exit.to_string());
    assert_eq!(f.view(exit).await.egress_policies.len(), 1);
    assert_eq!(f.view(other).await.rules[0].rule_id, sibling.to_string());
    let event = f.bill(tunnel).await;
    assert_eq!(event.payload["cutoff_mode"], "graceful_drain");
    assert_eq!(event.payload["grant_exhausted"], true);
    for node in [f.entry, exit] {
        assert_suspended(&f.view(node).await, tunnel, CutoffMode::KeepExisting);
    }
    assert_suspended(&f.view(other).await, sibling, CutoffMode::ForceTerminate);
    QuotaService::new(f.db.clone())
        .reset_grant(grant, &QuotaGrantResetRequest::default(), None)
        .await
        .unwrap();
    LifecycleService::new(f.db.clone())
        .run_sweep(chrono::Utc::now())
        .await
        .unwrap();
    assert!(f.view(f.entry).await.rules[0].tunnel_assignment.is_some());
    assert_eq!(f.view(exit).await.egress_policies.len(), 1);
    assert_eq!(
        f.view(other).await.rules[0].lifecycle_state,
        i32::from(RouteLifecycleState::Active)
    );
    f.close().await;
}

#[tokio::test]
async fn spent_grant_suspends_unreported_udp_and_mixed_rules_before_the_sweep() {
    let f = Fixture::new().await;
    // No TCP-only rule should be needed to load the workspace balance.
    let reporter = f.create(json!({"protocol":"udp"})).await;
    let udp = f
        .create(json!({"protocol":"udp","matcher_value":"18082"}))
        .await;
    let mixed = f
        .create(json!({"protocol":"tcp_udp","matcher_value":"18083"}))
        .await;
    let grant = f.grant("hard_cut", 150, None).await;
    let before = f.view(f.entry).await;
    assert_eq!(before.egress_policies.len(), 3);
    let event = f.bill(reporter).await;
    assert_eq!(event.payload["grant_exhausted"], true);
    let spent = f.view(f.entry).await;
    assert_eq!(spent.egress_policies.len(), 0);
    assert_eq!(spent.rules.len(), 3);
    let world = make_world(HubLimits::default());
    let Payload::SignedDeltaBatch(delta) = delta_payload(&world.hub, &before, &spent) else {
        panic!("expected a signed update")
    };
    verify_delta_signed(&world, &delta);
    for (id, protocol) in [
        (reporter, Protocol::Udp),
        (udp, Protocol::Udp),
        (mixed, Protocol::TcpUdp),
    ] {
        let rule = spent
            .rules
            .iter()
            .find(|r| r.rule_id == id.to_string())
            .unwrap();
        assert_eq!(rule.protocol, i32::from(protocol));
        assert_eq!(
            rule.lifecycle_state,
            i32::from(RouteLifecycleState::SuspendedQuota)
        );
        assert_eq!(rule.cutoff_mode, i32::from(CutoffMode::ForceTerminate));
        assert_eq!(rule.targets.len(), 0);
        assert!(
            delta
                .ops
                .iter()
                .any(|op| matches!(&op.op, Some(Op::Rule(r)) if r == rule))
        );
    }
    QuotaService::new(f.db.clone())
        .reset_grant(grant, &QuotaGrantResetRequest::default(), None)
        .await
        .unwrap();
    LifecycleService::new(f.db.clone())
        .run_sweep(chrono::Utc::now())
        .await
        .unwrap();
    let restored = f.view(f.entry).await;
    assert_eq!(restored.egress_policies.len(), 3);
    assert!(
        restored
            .rules
            .iter()
            .all(|r| r.lifecycle_state == i32::from(RouteLifecycleState::Active))
    );
    f.close().await;
}

#[tokio::test]
async fn node_drain_keeps_sessions_but_manual_pause_and_udp_exhaustion_revoke_independently() {
    let f = Fixture::new().await;
    let tcp = f.create(json!({})).await;
    let udp = f
        .create(json!({"protocol":"udp","matcher_value":"18082","traffic_limit_bytes":100}))
        .await;
    f.grant("hard_cut", 1000, None).await;
    set_node_status(&f.db, f.entry, "drain").await;
    let drained = f.view(f.entry).await;
    assert_eq!(drained.rules.len(), 2);
    assert!(
        drained
            .rules
            .iter()
            .all(|rule| rule.cutoff_mode == i32::from(CutoffMode::Unspecified))
    );
    set_node_status(&f.db, f.entry, "online").await;
    RouteService::new(f.db.clone())
        .suspend(tcp, None)
        .await
        .unwrap();
    // The manual pause must already have withdrawn the TCP authority
    // before any UDP usage is charged. The unrelated UDP listener stays up.
    let paused = f.view(f.entry).await;
    assert_eq!(paused.rules.len(), 2);
    for rule in &paused.rules {
        if rule.rule_id == tcp.to_string() {
            assert_eq!(rule.lifecycle_state(), RouteLifecycleState::SuspendedQuota);
            assert_eq!(rule.cutoff_mode(), CutoffMode::ForceTerminate);
            assert!(rule.targets.is_empty() && rule.guard.is_none());
        } else {
            assert_eq!(rule.rule_id, udp.to_string());
            assert_eq!(rule.lifecycle_state(), RouteLifecycleState::Active);
            assert_eq!(rule.cutoff_mode(), CutoffMode::Unspecified);
        }
    }
    f.bill(udp).await;
    let view = f.view(f.entry).await;
    assert_eq!(view.rules.len(), 2);
    for rule in &view.rules {
        assert_eq!(rule.lifecycle_state(), RouteLifecycleState::SuspendedQuota);
        assert_eq!(rule.cutoff_mode(), CutoffMode::ForceTerminate);
        assert!(rule.targets.is_empty() && rule.guard.is_none());
    }
    f.close().await;
}

#[tokio::test]
async fn final_usage_from_a_paused_route_refreshes_siblings_once() {
    let f = Fixture::new().await;
    let retiring = f.create(json!({})).await;
    let live = f.create(json!({"matcher_value":"18082"})).await;
    f.grant("hard_cut", 150, None).await;
    RouteService::new(f.db.clone())
        .suspend(retiring, None)
        .await
        .unwrap();
    let event = f.report(retiring, 1).await.unwrap();
    assert_eq!(event.event_type, "config.views_changed");
    assert!(f.report(retiring, 2).await.is_none());
    let view = f.view(f.entry).await;
    let sibling = view
        .rules
        .iter()
        .find(|rule| rule.rule_id == live.to_string())
        .unwrap();
    assert_eq!(sibling.cutoff_mode, i32::from(CutoffMode::ForceTerminate));
    assert_eq!(
        sibling.lifecycle_state,
        i32::from(RouteLifecycleState::SuspendedQuota)
    );
    f.close().await;
}

#[tokio::test]
async fn expired_grants_no_longer_supply_graceful_cutoff() {
    let f = Fixture::new().await;
    let id = f.create(json!({})).await;
    f.grant(
        "graceful_drain",
        200,
        Some(chrono::Utc::now() - chrono::Duration::hours(1)),
    )
    .await;
    assert_suspended(&f.view(f.entry).await, id, CutoffMode::ForceTerminate);
    LifecycleService::new(f.db.clone())
        .run_sweep(chrono::Utc::now())
        .await
        .unwrap();
    assert_suspended(&f.view(f.entry).await, id, CutoffMode::ForceTerminate);
    f.close().await;
}

#[path = "quota_continuation.rs"]
mod continuation;
