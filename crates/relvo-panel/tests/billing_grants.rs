//! E2E-19: bps fixed-point modes (`ingress_only`/`sum`/`product`)
//! plus `overhead_factor_bps` and `applied_*` snapshots, and the
//! `QUOTA_GRANT` waterfall (earliest-expiry, periodic, permanent).
//!
//! Seeding note: SQL fixtures with fixed UUIDs are retained here
//! (REST create server-assigns ids and cannot arrange the exact
//! group/node/grant columns these `BillingService` asserts need);
//! the product-fold scenario additionally drives the real
//! `RouteService` (with its billing cache) over the same DB.
#[path = "common/mod.rs"]
mod common;

use std::sync::Arc;

use common::*;
use relvo_panel_core::dto::route::{HopDto, RouteCreateRequest};
use relvo_panel_core::error::ApiError;
use relvo_panel_core::services::billing::BillingService;
use relvo_panel_core::services::rate_calculator::{
    BillingDirection, MultiplierMode, apply_bps, billed_for_delta, combine_multiplier_bps,
};
use relvo_panel_core::services::route::RouteService;
use relvo_panel_core::state::AppState;
use relvo_panel_core::traits::{
    AuthAction, AuthResource, AuthSubject, ExternalAuthenticator, ExternalCredential,
    PolicyAuthorizer,
};
use relvo_proto::v1::LegRole;
use uuid::Uuid;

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

const PERIOD: i64 = 1_700_000_000;

#[test]
fn bps_modes_and_overhead_snapshots_pure() {
    // ingress_only: trailing factors validated then ignored.
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::IngressOnly, &[20_000, 99_999]).expect("combine"),
        20_000
    );
    // sum: 2.00x + 0.50x = 2.50x.
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::Sum, &[20_000, 5_000]).expect("combine"),
        25_000
    );
    // product: 2.00x * 2.00x = 4.00x (half-up fixed point).
    assert_eq!(
        combine_multiplier_bps(MultiplierMode::Product, &[20_000, 20_000]).expect("combine"),
        40_000
    );
    // Negative factor rejected even when ignored by ingress_only.
    assert!(combine_multiplier_bps(MultiplierMode::IngressOnly, &[10_000, -1]).is_err());
    assert!(combine_multiplier_bps(MultiplierMode::Sum, &[]).is_err());

    // billed = round_half_up(base * M * K / 1e8); base=both_sum(1000+500).
    // M=20000 (2x), K=11000 (1.1x): 1500 * 2 * 1.1 = 3300.
    let billed = billed_for_delta(
        BillingDirection::BothSum,
        &[20_000, 20_000],
        MultiplierMode::IngressOnly,
        11_000,
        LegRole::Ingress,
        1000,
        500,
    )
    .expect("billed");
    assert_eq!(billed.base_bytes, 1500);
    assert_eq!(
        billed.applied_multiplier_bps, 20_000,
        "applied_* snapshot (multiplier)"
    );
    assert_eq!(
        billed.applied_overhead_bps, 11_000,
        "applied_* snapshot (overhead)"
    );
    assert_eq!(billed.billed_bytes, 3300);
    // Non-ingress legs snapshot the same factors but bill zero.
    let relay = billed_for_delta(
        BillingDirection::BothSum,
        &[20_000],
        MultiplierMode::IngressOnly,
        11_000,
        LegRole::Relay,
        1000,
        500,
    )
    .expect("relay billed");
    assert_eq!(relay.billed_bytes, 0);
    assert_eq!(relay.applied_multiplier_bps, 20_000);
    // Half-up tie: base 1 * 1.5x * 1x = 1.5 -> 2.
    assert_eq!(apply_bps(1, 15_000, 10_000).expect("apply"), 2);
    // FREE (M=0) bills zero.
    assert_eq!(apply_bps(999, 0, 10_000).expect("free"), 0);
}

#[tokio::test]
async fn grant_waterfall_and_applied_snapshots_in_db() {
    let dir = temp_dir("e2e19");
    let db = migrated_db(&dir.path).await;
    let (ws, policy, group, node, route) = (uid(11), uid(12), uid(13), uid(14), uid(15));
    seed_workspace(&db, ws).await;
    seed_policy(&db, policy, 10, 100, 0).await;
    // Group: product mode is a group-level snapshot input here the
    // flush applies the precombined effective multiplier; use
    // sum-capable factors via multiplier 15000 + overhead 11000 so the
    // DB snapshots prove both bps values end-to-end.
    seed_group(&db, group, "ingress", "both_sum", "sum", 15_000, 11_000).await;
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
    seed_route(&db, route, ws, group, None).await;

    // Waterfall fixtures: earliest-expiry (300), periodic reset (1000),
    // permanent (1000). Billed total below is exactly 1500.
    let (g_exp, g_periodic, g_perm) = (uid(16), uid(17), uid(18));
    seed_grant(&db, g_perm, ws, policy, 1000, 0, None, None).await;
    seed_grant(
        &db,
        g_periodic,
        ws,
        policy,
        1000,
        0,
        Some(PERIOD + 400_000),
        None,
    )
    .await;
    seed_grant(&db, g_exp, ws, policy, 300, 0, None, Some(PERIOD + 100_000)).await;

    let svc = BillingService::new(db.clone());
    // base = 1000 (in) + 0 (out) = 1000; billed = 1000 * 1.5 * 1.1 = 1650.
    // Trim to the waterfall: use raw 909/.. no — assert exact 1650 split
    // 300 / 1000 / 350 instead (order is what is pinned).
    svc.ingest_and_flush(
        node,
        ingest_batch(
            node,
            1,
            PERIOD,
            vec![ingest_item(route, "ingress", 1000, 0, 0, 0, 0, PERIOD)],
        ),
    )
    .await
    .expect("ingest");

    for (grant, expected_used) in [(g_exp, 300_i64), (g_periodic, 1000), (g_perm, 350)] {
        let used = query_i64(
            &db,
            "SELECT used_bytes AS v FROM quota_grant WHERE id = ?",
            vec![vu(grant)],
        )
        .await;
        assert_eq!(used, expected_used, "waterfall grant {grant}");
    }

    // applied_* snapshots persisted on the delta row.
    let mult = query_i64(
        &db,
        "SELECT applied_multiplier_bps AS v FROM traffic_delta WHERE route_id = ?",
        vec![vu(route)],
    )
    .await;
    let overhead = query_i64(
        &db,
        "SELECT applied_overhead_bps AS v FROM traffic_delta WHERE route_id = ?",
        vec![vu(route)],
    )
    .await;
    let billed = query_i64(
        &db,
        "SELECT billed_bytes AS v FROM traffic_delta WHERE route_id = ?",
        vec![vu(route)],
    )
    .await;
    assert_eq!((mult, overhead, billed), (15_000, 11_000, 1650));
    drop(svc);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn product_mode_two_leg_factors_fold_in_route_cache_and_db_flush() {
    // TWO leg factors (ingress group 20000 product x egress-hop
    // group 20000) fold to 40000 (4.00x) in the route billing
    // cache via the real `RouteService`
    // (`services/route/helpers.rs::sync_cache` per-leg fold),
    // and the `BillingService` flush path must persist the same
    // fold: `billing/meta.rs::load_routes` derives the per-leg
    // factors the same way (ingress first, role-filtered
    // smallest eligible group id per hop) into
    // `RouteMeta.effective_multiplier_bps`, which `build`
    // trusts verbatim. So the DB `traffic_delta` snapshot is
    // applied 40000 / billed 4000 end-to-end — cache and flush
    // agree by construction (flush's cache refresh writes the
    // same precombined value, never an ingress-only clobber).
    let dir = temp_dir("e2e19prod");
    let db = migrated_db(&dir.path).await;
    let (ws, policy, group_in, group_out, node_in, node_out) =
        (uid(21), uid(22), uid(23), uid(24), uid(25), uid(26));
    seed_workspace(&db, ws).await;
    seed_policy(&db, policy, 10, 100, 0).await;
    seed_group(
        &db, group_in, "ingress", "both_sum", "product", 20_000, 10_000,
    )
    .await;
    seed_group(
        &db, group_out, "egress", "both_sum", "product", 20_000, 10_000,
    )
    .await;
    seed_node(
        &db,
        node_in,
        "n-in",
        "aabbcc",
        "nic_bidir_rx_plus_tx",
        "alert",
        None,
        "UTC",
        "18000-18999",
        "",
    )
    .await;
    seed_node(
        &db,
        node_out,
        "n-out",
        "aabbcc",
        "nic_bidir_rx_plus_tx",
        "alert",
        None,
        "UTC",
        "{}",
        "{}",
    )
    .await;
    seed_member(&db, group_in, node_in).await;
    seed_member(&db, group_out, node_out).await;
    // Register both listeners on the otherwise direct-only seed nodes.
    exec(
        &db,
        "UPDATE node SET tunnel_endpoint = ? WHERE id = ?",
        vec![vs(r#"{"addr":"n-in.example","port":9000}"#), vu(node_in)],
    )
    .await;
    exec(
        &db,
        "UPDATE node SET tunnel_endpoint = ? WHERE id = ?",
        vec![vs(r#"{"addr":"n-out.example","port":9002}"#), vu(node_out)],
    )
    .await;
    seed_grant(&db, uid(27), ws, policy, 1_000_000, 0, None, None).await;

    // Real RouteService over an AppState cache: creating the
    // one-hop route folds ingress x egress leg factors.
    let state = AppState::new(
        db.clone(),
        Arc::new(AllowAll),
        Arc::new(NoExternal),
        Arc::new(CaptureBus::default()),
        "",
    );
    let req: RouteCreateRequest = serde_json::from_value(serde_json::json!({
        "workspace_id": ws,
        "ingress_group_id": group_in,
        "protocol": "tcp",
        "matcher_type": "port",
        "matcher_value": "18100",
        "targets": [{"host": "origin.example", "port": 443}]
    }))
    .expect("route request");
    let mut req = req;
    req.hops = vec![HopDto {
        hop_index: 0,
        node_id: node_out,
        scheme: "tls".to_owned(),
        endpoint: "egress.example:9002".to_owned(),
        ..HopDto::default()
    }];
    let created = RouteService::from_state(&state)
        .create(&req, None)
        .await
        .expect("create product route");
    let route = created.id;
    let cached = state
        .rule_billing_cache
        .get(&route)
        .expect("billing cache entry after route create")
        .clone();
    assert_eq!(
        cached.applied_multiplier_bps, 40_000,
        "two leg factors 20000 x 20000 fold product-mode to 40000 (4.00x)"
    );

    // DB flush: same per-leg fold as the cache (see scope note).
    let svc = BillingService::new(db.clone());
    svc.ingest_and_flush(
        node_in,
        ingest_batch(
            node_in,
            1,
            PERIOD,
            vec![ingest_item(route, "ingress", 600, 400, 0, 0, 0, PERIOD)],
        ),
    )
    .await
    .expect("ingest");
    let applied = query_i64(
        &db,
        "SELECT applied_multiplier_bps AS v FROM traffic_delta WHERE route_id = ?",
        vec![vu(route)],
    )
    .await;
    let billed = query_i64(
        &db,
        "SELECT billed_bytes AS v FROM traffic_delta WHERE route_id = ?",
        vec![vu(route)],
    )
    .await;
    assert_eq!(
        applied, 40_000,
        "flush snapshot folds ingress x egress leg factors (20000 x 20000 product)"
    );
    assert_eq!(billed, 4000, "1000 base x 4.00x end-to-end");
    drop(svc);
}
