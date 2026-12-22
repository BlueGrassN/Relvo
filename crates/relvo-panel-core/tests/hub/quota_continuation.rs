#![cfg(test)]
//! Retaining a metered route must not confer a new group permission.
use super::*;
use relvo_panel_core::{
    entity::{quota_grant, quota_policy},
    hub::flow::{Exhausted, FlowCoordinator, FlowSession, GuardBatch, GuardBindings},
};
use sea_orm::{DatabaseTransaction, IntoActiveModel};
use std::collections::HashSet;

struct Retain(Uuid);

#[async_trait]
impl FlowCoordinator for Retain {
    fn capability(&self) -> &'static str {
        "test.continued-route"
    }

    async fn bindings(&self, batch: GuardBatch<'_>) -> Result<GuardBindings, ApiError> {
        Ok(batch
            .routes
            .iter()
            .filter(|r| r.id == self.0)
            .map(|r| ((r.workspace_id, r.id), vec![1]))
            .collect())
    }

    async fn quota_overrides(
        &self,
        _: &DatabaseTransaction,
        rows: &[Exhausted],
        _: chrono::DateTime<chrono::Utc>,
    ) -> Result<HashSet<(Uuid, Uuid)>, ApiError> {
        Ok(rows
            .iter()
            .filter(|r| r.route == self.0 && r.workspace_exhausted && !r.rule_exhausted)
            .map(|r| (r.workspace, r.route))
            .collect())
    }

    async fn request(&self, _: FlowSession<'_>, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

async fn tunnels(f: &Fixture, protocol: &str) -> (Uuid, Uuid, Uuid) {
    let (relay, exit, egress) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    for (node, id, name) in [(relay, Uuid::new_v4(), "relay"), (exit, egress, "egress")] {
        group(&f.db, id, name).await;
        seed_node_row(&f.db, node, name, &key()).await;
        add_to(&f.db, id, node).await;
    }
    let route = f
        .create(json!({"protocol":protocol,"matcher_value":"18082","hops":[
            {"hop_index":0,"node_id":relay,"scheme":"tls","endpoint":"relay.example:9241"},
            {"hop_index":1,"node_id":exit,"scheme":"tls","endpoint":"exit.example:9242"}
        ]}))
        .await;
    (route, relay, exit)
}

async fn retained_after_last_byte(protocol: &str) {
    let f = Fixture::new().await;
    let reporter = f.create(json!({})).await;
    let (route, relay, exit) = tunnels(&f, protocol).await;
    let sibling = f
        .create(json!({"protocol":"udp","matcher_value":"18083"}))
        .await;
    let id = f.grant("hard_cut", 150, None).await;
    f.source
        .set_flow_coordinator(Arc::new(Retain(route)))
        .unwrap();
    f.bill(reporter).await;
    assert!(QuotaService::resolve_policy(&f.db, f.ws).await.is_err());
    let view = async |node| f.source.project(node, EPOCH, true).await.unwrap().snapshot;
    for node in [f.entry, relay, exit] {
        let snapshot = view(node).await;
        let rule = snapshot
            .rules
            .iter()
            .find(|r| r.rule_id == route.to_string())
            .unwrap();
        assert!(rule.tunnel_assignment.is_some());
        assert_eq!(rule.lifecycle_state(), RouteLifecycleState::Active);
        if node == f.entry {
            assert_eq!(
                rule.guard.as_ref().unwrap().pro_extensions["test.continued-route"],
                [1]
            );
            let other = snapshot
                .rules
                .iter()
                .find(|r| r.rule_id == sibling.to_string())
                .unwrap();
            assert_eq!(other.lifecycle_state(), RouteLifecycleState::SuspendedQuota);
        }
    }

    // An administrator's narrower ingress or exit policy still takes effect
    // immediately, independently of the route-specific continuation.
    let grant = quota_grant::Entity::find_by_id(id)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    let original = quota_policy::Entity::find_by_id(grant.policy_id)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    for ingress in [true, false] {
        let mut policy = original.clone().into_active_model();
        policy.allowed_ingress_group_ids = Set(if ingress {
            json!([Uuid::new_v4()])
        } else {
            json!([])
        });
        policy.allowed_egress_group_ids = Set(if ingress {
            json!([])
        } else {
            json!([Uuid::new_v4()])
        });
        policy.update(&f.db).await.unwrap();
        for node in [f.entry, relay, exit] {
            assert!(
                view(node)
                    .await
                    .rules
                    .iter()
                    .all(|r| r.rule_id != route.to_string())
            );
        }
    }
    let mut policy = original.into_active_model();
    policy.allowed_ingress_group_ids = Set(json!([]));
    policy.allowed_egress_group_ids = Set(json!([]));
    policy.update(&f.db).await.unwrap();
    assert_eq!(view(exit).await.egress_policies.len(), 1);
    let mut expired = grant.into_active_model();
    expired.expires_at = Set(Some(chrono::Utc::now() - chrono::Duration::seconds(1)));
    expired.update(&f.db).await.unwrap();
    assert_eq!(view(exit).await.egress_policies.len(), 0);
    assert!(
        view(f.entry)
            .await
            .rules
            .iter()
            .all(|r| r.rule_id != route.to_string())
    );
    f.close().await;
}

#[tokio::test]
async fn only_the_approved_tunnel_keeps_unexpired_permissions_after_exhaustion() {
    for protocol in ["udp", "tcp"] {
        Box::pin(retained_after_last_byte(protocol)).await;
    }
}

#[tokio::test]
async fn sweep_retains_only_authorized_active_routes_and_keeps_manual_and_expiry_stops() {
    use relvo_panel_core::dto::enums::RouteLifecycleState as State;
    let f = Fixture::new().await;
    let reporter = f.create(json!({})).await;
    let (id, _, _) = tunnels(&f, "udp").await;
    let ordinary = f.create(json!({"matcher_value":"18083"})).await;
    let manual = f.create(json!({"matcher_value":"18084"})).await;
    let expired = f.create(json!({"matcher_value":"18085"})).await;
    let grant = f.grant("hard_cut", 150, None).await;
    let row = async |id| {
        route::Entity::find_by_id(id)
            .one(&f.db)
            .await
            .unwrap()
            .unwrap()
    };
    let mut change = row(manual).await.into_active_model();
    change.lifecycle_state = Set(State::Suspended);
    change.update(&f.db).await.unwrap();
    let mut change = row(expired).await.into_active_model();
    change.expires_at = Set(Some(chrono::Utc::now()));
    change.update(&f.db).await.unwrap();

    let (tx, _events) = broadcast::channel(32);
    let mut state = AppState::new(
        f.db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus { tx }),
        "/tmp/relvo-hub-sweep",
    );
    state.flow_coordinator = Some(Arc::new(Retain(id)));
    let service = LifecycleService::from_state(&state);
    f.bill(reporter).await;
    for _ in 0..2 {
        service.run_sweep(chrono::Utc::now()).await.unwrap();
        assert_eq!(row(id).await.lifecycle_state, State::Active);
        assert_eq!(row(ordinary).await.lifecycle_state, State::QuotaExceeded);
        assert_eq!(row(reporter).await.lifecycle_state, State::QuotaExceeded);
        assert_eq!(row(manual).await.lifecycle_state, State::Suspended);
        assert_eq!(row(expired).await.lifecycle_state, State::ExpiredSuspended);
    }

    // A policy exception for exhausted workspace bytes never overrides
    // an independent hard limit on the same route.
    let mut change = row(id).await.into_active_model();
    change.traffic_limit_bytes = Set(Some(1));
    change.traffic_used_bytes = Set(1);
    change.update(&f.db).await.unwrap();
    service.run_sweep(chrono::Utc::now()).await.unwrap();
    assert_eq!(row(id).await.lifecycle_state, State::QuotaExceeded);
    QuotaService::new(f.db.clone())
        .reset_grant(grant, &QuotaGrantResetRequest::default(), None)
        .await
        .unwrap();
    service.run_sweep(chrono::Utc::now()).await.unwrap();
    assert_eq!(row(id).await.lifecycle_state, State::QuotaExceeded);
    assert_eq!(row(ordinary).await.lifecycle_state, State::Active);
    assert_eq!(row(reporter).await.lifecycle_state, State::Active);
    assert_eq!(row(manual).await.lifecycle_state, State::Suspended);
    assert_eq!(row(expired).await.lifecycle_state, State::ExpiredSuspended);
    drop((state, service));
    f.close().await;
}

#[tokio::test]
async fn deadlines_and_manual_stops_revoke_direct_and_tunnel_authority_even_with_drain() {
    use relvo_panel_core::dto::enums::{CutoffMode as Action, RouteLifecycleState as State};
    let f = Fixture::new().await;
    let direct = f.create(json!({"protocol":"tcp_udp"})).await;
    let (tunnel, relay, exit) = tunnels(&f, "tcp").await;
    for (stop, wire) in [
        (
            State::ExpiredSuspended,
            RouteLifecycleState::SuspendedExpired,
        ),
        (State::Suspended, RouteLifecycleState::SuspendedQuota),
        (State::QuotaExceeded, RouteLifecycleState::SuspendedQuota),
    ] {
        for id in [direct, tunnel] {
            let mut row = route::Entity::find_by_id(id)
                .one(&f.db)
                .await
                .unwrap()
                .unwrap()
                .into_active_model();
            row.lifecycle_state = Set(stop);
            row.cutoff_mode_override = Set(Some(Action::GracefulDrain));
            row.update(&f.db).await.unwrap();
        }
        for (node, count) in [(f.entry, 2), (relay, 1), (exit, 1)] {
            let snapshot = f.source.project(node, EPOCH, true).await.unwrap().snapshot;
            assert_eq!(snapshot.rules.len(), count);
            assert_eq!(snapshot.egress_policies.len(), 0);
            for rule in snapshot.rules {
                assert_eq!(rule.lifecycle_state(), wire);
                assert_eq!(
                    rule.cutoff_mode(),
                    if stop == State::QuotaExceeded {
                        CutoffMode::KeepExisting
                    } else {
                        CutoffMode::ForceTerminate
                    }
                );
                assert!(rule.targets.is_empty() && rule.hops.is_empty());
                assert!(rule.tunnel_assignment.is_none() && rule.guard.is_none());
                assert!(rule.pro_extensions.is_empty());
            }
        }
    }
    f.close().await;
}
