//! E2E-20: stricter of per-rule vs workspace quota wins (take-strict
//! at ingest), port-segment sum over `max_ports` rejected,
//! multi-ingress auto-assign over the port-pool intersection,
//! expired rules auto-suspend via the lifecycle sweep.
//!
//! Seeding note: SQL fixtures retained — scenarios pin node
//! UUIDs and port-pool columns directly for `RouteService`
//! asserts; REST node-create server-assigns ids and cannot
//! arrange `reserved_ports`/pool intersections (see the REST
//! coverage map in the W4 follow-up report).
#[path = "common/mod.rs"]
mod common;

use std::sync::Arc;

use common::*;
use relvo_panel_core::dto::route::RouteCreateRequest;
use relvo_panel_core::error::{ApiError, ErrorCode};
use relvo_panel_core::services::billing::BillingService;
use relvo_panel_core::services::lifecycle::LifecycleService;
use relvo_panel_core::services::route::RouteService;
use relvo_panel_core::state::AppState;
use relvo_panel_core::traits::{
    AuthAction, AuthResource, AuthSubject, ExternalAuthenticator, ExternalCredential,
    PolicyAuthorizer,
};
use serde_json::json;
use uuid::Uuid;

const PERIOD: i64 = 1_700_000_000;

struct AllowAll;
#[async_trait::async_trait]
impl PolicyAuthorizer for AllowAll {
    async fn authorize(
        &self,
        _s: &AuthSubject,
        _a: AuthAction,
        _r: AuthResource,
        _o: Option<Uuid>,
    ) -> Result<(), ApiError> {
        Ok(())
    }
}
struct NoExternal;
#[async_trait::async_trait]
impl ExternalAuthenticator for NoExternal {
    async fn authenticate(&self, _c: &ExternalCredential) -> Result<Option<AuthSubject>, ApiError> {
        Ok(None)
    }
}

struct World {
    db: sea_orm::DatabaseConnection,
    state: AppState,
    ws: Uuid,
    group: Uuid,
    node: Uuid,
}

async fn setup(dir: &TempDir, max_rules: i32, max_ports: i32) -> World {
    let db = migrated_db(&dir.path).await;
    let (ws, policy, group, node, node2) = (uid(31), uid(32), uid(33), uid(34), uid(35));
    seed_workspace(&db, ws).await;
    seed_policy(&db, policy, max_rules, max_ports, 0).await;
    seed_group(
        &db,
        group,
        "ingress",
        "both_sum",
        "ingress_only",
        10_000,
        10_000,
    )
    .await;
    seed_node(
        &db,
        node,
        "n-in",
        "aabbcc",
        "nic_bidir_rx_plus_tx",
        "alert",
        None,
        "UTC",
        "18000-18149",
        "18080",
    )
    .await;
    seed_node(
        &db,
        node2,
        "n-in2",
        "aabbcc",
        "nic_bidir_rx_plus_tx",
        "alert",
        None,
        "UTC",
        "18050-18299",
        "18120",
    )
    .await;
    seed_member(&db, group, node).await;
    seed_member(&db, group, node2).await;
    seed_grant(&db, uid(36), ws, policy, 1_000_000_000, 0, None, None).await;
    let bus: Arc<dyn relvo_panel_core::traits::EventBus> = Arc::new(CaptureBus::default());
    let state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        bus,
        "",
    );
    World {
        db,
        state,
        ws,
        group,
        node,
    }
}

fn make_req(ws: Uuid, group: Uuid, matcher: &str) -> RouteCreateRequest {
    serde_json::from_value(json!({
        "workspace_id": ws,
        "ingress_group_id": group,
        "protocol": "tcp",
        "matcher_type": "port",
        "matcher_value": matcher,
        "targets": [{"host": "origin.example", "port": 443}]
    }))
    .expect("valid create request")
}

#[tokio::test]
async fn max_ports_segment_sum_rejected() {
    let dir = temp_dir("e2e20ports");
    let w = setup(&dir, 0, 10).await;
    let svc = RouteService::from_state(&w.state);
    svc.create(&make_req(w.ws, w.group, "18100-18105"), None)
        .await
        .expect("6 ports");
    let err = svc
        .create(&make_req(w.ws, w.group, "18110-18114"), None)
        .await
        .expect_err("6+5 > max_ports=10 must reject");
    assert_eq!(err.code, ErrorCode::QuotaExceeded);
    assert_eq!(err.params.get("cap").map(String::as_str), Some("max_ports"));
    svc.create(&make_req(w.ws, w.group, "18110-18113"), None)
        .await
        .expect("6+4 = 10 ok");
}

#[tokio::test]
async fn pool_intersection_auto_assign() {
    let dir = temp_dir("e2e20pool");
    let w = setup(&dir, 0, 0).await;
    let svc = RouteService::from_state(&w.state);
    // Occupy the first intersection port, pinned to node 1.
    let mut occ = make_req(w.ws, w.group, "18050");
    occ.pinned_ingress_node_id = Some(w.node);
    svc.create(&occ, None).await.expect("occupy 18050");
    // Auto-assign must land inside the intersection of both pools
    // (18050..18149 minus reserved 18080/18120), next free = 18051.
    let auto = make_req(w.ws, w.group, "");
    let allocated = svc.create(&auto, None).await.expect("auto allocate");
    assert_eq!(allocated.listen_port_start, 18051);
    assert_eq!(allocated.listen_port_end, 18051);
    assert!(allocated.listen_port_start >= 18050 && allocated.listen_port_start <= 18149);
}

#[tokio::test]
async fn expiry_suspends_via_sweep() {
    let dir = temp_dir("e2e20expiry");
    let w = setup(&dir, 0, 0).await;
    let svc = RouteService::from_state(&w.state);
    let created = svc
        .create(&make_req(w.ws, w.group, "18130"), None)
        .await
        .expect("create");
    // Arrange DB state: the rule's expiry is now in the past.
    exec(
        &w.db,
        "UPDATE route SET expires_at = ? WHERE id = ?",
        vec![
            sea_orm::Value::ChronoDateTimeUtc(Some(dt(PERIOD))),
            vu(created.id),
        ],
    )
    .await;
    let lifecycle = LifecycleService::new(w.db.clone());
    let report = lifecycle.run_sweep(dt(PERIOD + 3600)).await.expect("sweep");
    assert_eq!(report.routes_expired, 1);
    let after = svc.get(created.id).await.expect("get route");
    assert!(matches!(
        after.lifecycle_state,
        relvo_panel_core::dto::enums::RouteLifecycleState::ExpiredSuspended
    ));
}

async fn stricter_scenario(route_limit: Option<i64>, grant_total: i64) -> String {
    let dir = temp_dir("e2e20strict");
    let db = migrated_db(&dir.path).await;
    let (ws, policy, group, node, route) = (uid(41), uid(42), uid(43), uid(44), uid(45));
    seed_workspace(&db, ws).await;
    seed_policy(&db, policy, 10, 100, 0).await;
    seed_group(
        &db,
        group,
        "ingress",
        "both_sum",
        "ingress_only",
        10_000,
        10_000,
    )
    .await;
    seed_node(
        &db,
        node,
        "n1",
        "aabbcc",
        "nic_bidir_rx_plus_tx",
        "alert",
        None,
        "UTC",
        "{}",
        "{}",
    )
    .await;
    seed_member(&db, group, node).await;
    seed_route(&db, route, ws, group, route_limit).await;
    seed_grant(&db, uid(46), ws, policy, grant_total, 0, None, None).await;
    let billing = BillingService::new(db.clone());
    billing
        .ingest_and_flush(
            node,
            ingest_batch(
                node,
                1,
                PERIOD,
                vec![ingest_item(route, "ingress", 1000, 0, 0, 0, 0, PERIOD)],
            ),
        )
        .await
        .expect("ingest 1000 billed");
    let state_str = query_i64(
        &db,
        "SELECT COUNT(*) AS v FROM route WHERE id = ? AND lifecycle_state = 'quota_exceeded'",
        vec![vu(route)],
    )
    .await;
    assert_eq!(state_str, 1, "route must be quota_exceeded");
    let lifecycle = query_i64(
        &db,
        "SELECT COUNT(*) AS v FROM route WHERE id = ?",
        vec![vu(route)],
    )
    .await;
    assert_eq!(lifecycle, 1);
    "quota_exceeded".to_owned()
}

#[tokio::test]
async fn stricter_of_rule_vs_workspace_wins() {
    // Per-rule limit is the strict one (workspace grant is huge).
    assert_eq!(
        stricter_scenario(Some(1000), 1_000_000_000).await,
        "quota_exceeded"
    );
    // Workspace grant is the strict one (no per-rule limit).
    assert_eq!(stricter_scenario(None, 1000).await, "quota_exceeded");
}
